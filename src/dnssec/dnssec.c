/*
 * dnssec.c -- signature verification and the validation state machine.
 *
 * Verification follows RFC 4034 section 3.1.8.1 exactly: the signed data is
 * the RRSIG RDATA up to but not including the signature, followed by the
 * RRset in canonical form -- owner name downcased and fully expanded, records
 * sorted by their canonical RDATA, duplicates removed, and the original TTL
 * from the RRSIG rather than whatever TTL arrived on the wire.
 *
 * Getting any one of those wrong produces a validator that works on most
 * zones and fails mysteriously on a few, so each step is spelled out below
 * rather than folded together.
 */
#include "elpis/dnssec.h"
#include "elpis/resolver.h"
#include "elpis/crypto.h"
#include "elpis/rdata.h"
#include "elpis/log.h"
#include "elpis/util.h"
#include "elpis/simd.h"

#include <stdarg.h>
#include <stdio.h>

/* ================================================================== */
/* Algorithm policy                                                    */
/* ================================================================== */

int elpis_alg_hash(const elpis_conf_t *c, uint8_t alg)
{
    if (alg == c->alg_mldsa44 || alg == c->alg_mldsa65 || alg == c->alg_mldsa87)
        return 0;                       /* signs the message directly */

    switch (alg) {
    case ELPIS_ALG_RSASHA1:
    case ELPIS_ALG_RSASHA1_NSEC3_SHA1: return ELPIS_HASH_SHA1;
    case ELPIS_ALG_RSASHA256:          return ELPIS_HASH_SHA256;
    case ELPIS_ALG_RSASHA512:          return ELPIS_HASH_SHA512;
    case ELPIS_ALG_ECDSAP256SHA256:    return ELPIS_HASH_SHA256;
    case ELPIS_ALG_ECDSAP384SHA384:    return ELPIS_HASH_SHA384;
    case ELPIS_ALG_ED25519:            return 0;
    default:                           return -1;
    }
}

int elpis_alg_supported(const elpis_conf_t *c, uint8_t alg)
{
    if (alg == c->alg_mldsa44 || alg == c->alg_mldsa65 || alg == c->alg_mldsa87)
        return 1;
    switch (alg) {
    case ELPIS_ALG_RSASHA1:
    case ELPIS_ALG_RSASHA1_NSEC3_SHA1:
    case ELPIS_ALG_RSASHA256:
    case ELPIS_ALG_RSASHA512:
    case ELPIS_ALG_ECDSAP256SHA256:
    case ELPIS_ALG_ECDSAP384SHA384:
    case ELPIS_ALG_ED25519:
        return 1;
    /*
     * RFC 8624 says MUST NOT for these.  A zone signed only with RSAMD5 or
     * DSA is treated as insecure rather than bogus, which is the outcome the
     * RFC asks for: no false alarm, no false trust.
     */
    default:
        return 0;
    }
}

int elpis_digest_supported(uint8_t digest_type)
{
    return digest_type == ELPIS_DS_SHA256 ||
           digest_type == ELPIS_DS_SHA384 ||
           digest_type == ELPIS_DS_SHA1;
}

/* One of the ML-DSA numbers.  0 is never one: it is no algorithm at all. */
static int alg_is_pq(const elpis_conf_t *c, uint8_t alg)
{
    return alg != 0 && (alg == c->alg_mldsa44 || alg == c->alg_mldsa65 ||
                        alg == c->alg_mldsa87);
}

/*
 * A well-formed key of a supported algorithm that this build still will not
 * use: an RSA modulus outside ELPIS_RSA_MIN_BITS..ELPIS_RSA_MAX_BITS.  `key`
 * is the whole DNSKEY rdata.  A malformed key is not "unsupported", it is
 * broken, and stays bogus.
 */
static int key_size_unsupported(const uint8_t *key, size_t keylen)
{
    unsigned bits;

    if (keylen < 5)
        return 0;
    switch (key[3]) {
    case ELPIS_ALG_RSASHA1:
    case ELPIS_ALG_RSASHA1_NSEC3_SHA1:
    case ELPIS_ALG_RSASHA256:
    case ELPIS_ALG_RSASHA512:
        bits = elpis_rsa_modulus_bits(key + 4, keylen - 4);
        return bits != 0 &&
               (bits < ELPIS_RSA_MIN_BITS || bits > ELPIS_RSA_MAX_BITS);
    default:
        return 0;
    }
}

/*
 * True when the zone has signing keys and not one of them is usable: every
 * zone key without the SEP bit is of an algorithm or size this build will not
 * use.  The SEP keys are left out because they are there to sign the DNSKEY
 * set, and are already proven by the time this is asked.
 *
 * Asking about the whole key set, not just the keys an answer's signatures
 * name, is what keeps this from being a downgrade.  A zone rolling from a weak
 * key to a strong one signs with both; strip the strong signature and only
 * the weak one is left, but the strong key is still in the set, so the answer
 * stays bogus instead of becoming merely unsigned.
 */
static int signing_keys_unusable(const elpis_conf_t *conf,
                                 const elpis_rrset_buf_t *keys)
{
    unsigned j, nsigning = 0;

    for (j = 0; j < keys->count; j++) {
        const uint8_t *k = keys->data + keys->off[j];
        uint16_t kl = keys->len[j], flags;

        if (kl < 5 || k[2] != 3)
            continue;
        flags = elpis_get16(k);
        if (!(flags & ELPIS_DNSKEY_ZONE) || (flags & ELPIS_DNSKEY_REVOKE) ||
            (flags & ELPIS_DNSKEY_SEP))
            continue;
        nsigning++;
        if (elpis_alg_supported(conf, k[3]) && !key_size_unsupported(k, kl))
            return 0;
    }
    return nsigning > 0;
}

/*
 * harden-pq-downgrade: the DS set names a post-quantum algorithm this
 * resolver implements, so only that path may authenticate the zone.
 *
 * RFC 6840 section 5.11 has a validator accept any one valid path, and with
 * two algorithms on offer that means the weaker one decides.  A zone signed
 * with both P-256 and ML-DSA-44 is then exactly as strong as P-256: whoever
 * can forge P-256 signs a DNSKEY set or an answer with it and is believed,
 * the ML-DSA signatures never looked at.  downgrade.mldsa44.dnstest.dev is
 * that case, its ML-DSA path broken and its P-256 path valid, and it came
 * back with AD.  The same policy as 1.1.1.1: a DS that names a post-quantum
 * algorithm means a post-quantum key must authenticate the DNSKEY set, and
 * then only post-quantum keys sign for the zone (elpis_dnskey_signers()).  A
 * zone already has to sign every RRset with each algorithm in its DNSKEY set
 * (RFC 4035 section 2.2), so a correctly signed one loses nothing.
 */
static int ds_wants_pq(const elpis_conf_t *c, const elpis_rrset_buf_t *ds)
{
    unsigned i;

    if (!c->harden_pq_downgrade ||
        (ds->flags & (ELPIS_RRF_NXDOMAIN | ELPIS_RRF_NODATA)))
        return 0;
    for (i = 0; i < ds->count; i++) {
        const uint8_t *d = ds->data + ds->off[i];
        if (ds->len[i] >= 5 && alg_is_pq(c, d[2]) &&
            elpis_digest_supported(d[3]))
            return 1;
    }
    return 0;
}

/*
 * The keys of a DNSKEY set, authenticated against `ds`, that may sign for the
 * zone.  When ds_wants_pq(), only the post-quantum ones, so that no RRset of
 * the zone is believed on a classical signature alone; the set is trimmed in
 * place and 1 returned.  Otherwise all of them, untouched, and 0.
 */
int elpis_dnskey_signers(const elpis_conf_t *c, elpis_rrset_buf_t *keys,
                         const elpis_rrset_buf_t *ds)
{
    unsigned i, n = 0, total = (unsigned)keys->count + keys->sigcount;

    if (!ds_wants_pq(c, ds))
        return 0;
    for (i = 0; i < keys->count; i++) {
        if (keys->len[i] < 4 ||
            !alg_is_pq(c, keys->data[keys->off[i] + 3]))
            continue;
        keys->off[n] = keys->off[i];
        keys->len[n] = keys->len[i];
        n++;
    }
    /* The signatures follow the keys in the index; close the gap. */
    for (i = keys->count; i < total; i++) {
        keys->off[n + i - keys->count] = keys->off[i];
        keys->len[n + i - keys->count] = keys->len[i];
    }
    keys->count = (uint8_t)n;
    return 1;
}

/* The same for a set's signatures: only the post-quantum ones stay. */
static void sigs_pq_only(const elpis_conf_t *c, elpis_rrset_buf_t *set)
{
    unsigned i, n = set->count, total = (unsigned)set->count + set->sigcount;

    for (i = set->count; i < total; i++) {
        if (set->len[i] < 3 || !alg_is_pq(c, set->data[set->off[i] + 2]))
            continue;
        set->off[n] = set->off[i];
        set->len[n] = set->len[i];
        n++;
    }
    set->sigcount = (uint8_t)(n - set->count);
}

static int ds_hash_alg(uint8_t digest_type)
{
    switch (digest_type) {
    case ELPIS_DS_SHA1:   return ELPIS_HASH_SHA1;
    case ELPIS_DS_SHA256: return ELPIS_HASH_SHA256;
    case ELPIS_DS_SHA384: return ELPIS_HASH_SHA384;
    default:              return -1;
    }
}

/* ================================================================== */
/* Key tags and DS matching                                            */
/* ================================================================== */

uint16_t elpis_dnskey_tag(const uint8_t *rdata, size_t len)
{
    uint32_t ac = 0;
    size_t i;

    /* RFC 4034 appendix B.1: algorithm 1 uses a different rule. */
    if (len >= 4 && rdata[3] == ELPIS_ALG_RSAMD5) {
        if (len < 7)
            return 0;
        return (uint16_t)((rdata[len - 3] << 8) | rdata[len - 2]);
    }
    for (i = 0; i < len; i++)
        ac += (i & 1u) ? rdata[i] : ((uint32_t)rdata[i] << 8);
    ac += (ac >> 16) & 0xFFFFu;
    return (uint16_t)(ac & 0xFFFFu);
}

int elpis_ds_matches(const elpis_name_t *owner,
                     const uint8_t *dnskey, size_t keylen,
                     const uint8_t *ds, size_t dslen)
{
    uint16_t ds_tag;
    uint8_t  ds_alg, ds_dt;
    uint8_t  digest[64];
    int halg;
    size_t hlen;
    elpis_name_t canon;

    if (dslen < 5 || keylen < 4)
        return 0;
    ds_tag = elpis_get16(ds);
    ds_alg = ds[2];
    ds_dt  = ds[3];

    if (ds_alg != dnskey[3])
        return 0;
    if (elpis_dnskey_tag(dnskey, keylen) != ds_tag)
        return 0;

    halg = ds_hash_alg(ds_dt);
    if (halg < 0)
        return 0;
    hlen = elpis_hash_len(halg);
    if (dslen - 4u != hlen)
        return 0;

    /* digest = H(canonical owner name | DNSKEY RDATA) */
    canon = *owner;
    elpis_name_lower(&canon);

    switch (halg) {
    case ELPIS_HASH_SHA1: {
        elpis_sha1_t c;
        elpis_sha1_init(&c);
        elpis_sha1_update(&c, canon.d, canon.len);
        elpis_sha1_update(&c, dnskey, keylen);
        elpis_sha1_final(&c, digest);
        break;
    }
    case ELPIS_HASH_SHA256: {
        elpis_sha256_t c;
        elpis_sha256_init(&c);
        elpis_sha256_update(&c, canon.d, canon.len);
        elpis_sha256_update(&c, dnskey, keylen);
        elpis_sha256_final(&c, digest);
        break;
    }
    case ELPIS_HASH_SHA384: {
        elpis_sha512_t c;
        elpis_sha384_init(&c);
        elpis_sha512_update(&c, canon.d, canon.len);
        elpis_sha512_update(&c, dnskey, keylen);
        elpis_sha512_final(&c, digest);
        break;
    }
    default:
        return 0;
    }

    return elpis_ct_memcmp(digest, ds + 4, hlen) == 0;
}

/* ================================================================== */
/* Canonical RRset serialisation                                       */
/* ================================================================== */

#define SIGNBUF_MAX (512u * 1024u)

static ELPIS_TLS uint8_t *g_signbuf;

static uint8_t *signbuf(void)
{
    if (g_signbuf == NULL)
        g_signbuf = (uint8_t *)elpis_malloc(SIGNBUF_MAX);
    return g_signbuf;
}

typedef struct {
    const uint8_t *rd;
    uint16_t       len;
} rditem_t;

static int rd_cmp(const rditem_t *a, const rditem_t *b)
{
    unsigned n = a->len < b->len ? a->len : b->len;
    int c = memcmp(a->rd, b->rd, n);
    if (c != 0)
        return c;
    if (a->len == b->len)
        return 0;
    return a->len < b->len ? -1 : 1;
}

static void rd_sort(rditem_t *v, unsigned n)
{
    unsigned i, j;
    /* Insertion sort: an RRset has tens of records at most. */
    for (i = 1; i < n; i++) {
        rditem_t t = v[i];
        j = i;
        while (j > 0 && rd_cmp(&v[j - 1], &t) > 0) {
            v[j] = v[j - 1];
            j--;
        }
        v[j] = t;
    }
}

/*
 * Build the exact byte string that was signed.  Returns its length, or 0 when
 * it would not fit.
 */
static size_t build_signed_data(const elpis_name_t *owner, uint16_t type,
                                uint16_t klass,
                                const uint8_t *const *rd, const uint16_t *rdlen,
                                unsigned count,
                                const uint8_t *sig, size_t siglen,
                                size_t signer_len, uint8_t *out, size_t cap)
{
    size_t o = 0;
    uint32_t orig_ttl;
    uint8_t  labels;
    elpis_name_t canon;
    rditem_t items[ELPIS_RRSET_MAX_RR];
    unsigned i, n = 0;

    if (siglen < 18 + signer_len)
        return 0;

    /* RRSIG RDATA without the signature field. */
    if (o + 18 + signer_len > cap)
        return 0;
    memcpy(out, sig, 18 + signer_len);
    /* The signer name inside the RRSIG is canonicalised too. */
    {
        elpis_name_t sn;
        size_t used;
        if (elpis_name_parse_nocomp(&sn, sig + 18, signer_len, &used) != ELPIS_OK)
            return 0;
        elpis_name_lower(&sn);
        memcpy(out + 18, sn.d, sn.len);
    }
    o = 18 + signer_len;

    orig_ttl = elpis_get32(sig + 4);
    labels   = sig[3];

    /*
     * RFC 4035 section 5.3.2: when the RRSIG's label count is smaller than
     * the owner's, the record was synthesised from a wildcard, and the name
     * that was signed is "*." plus that many trailing labels.
     */
    canon = *owner;
    elpis_name_lower(&canon);
    if (labels < canon.labels) {
        elpis_name_t suffix;
        if (elpis_name_suffix(&canon, labels, &suffix) != 0)
            return 0;
        if (elpis_name_prepend(&canon, (const uint8_t *)"*", 1, &suffix) != ELPIS_OK)
            return 0;
    } else if (labels > canon.labels) {
        return 0;                        /* nonsensical label count */
    }

    for (i = 0; i < count && i < ELPIS_ARRAY_LEN(items); i++) {
        items[n].rd  = rd[i];
        items[n].len = rdlen[i];
        n++;
    }
    rd_sort(items, n);

    for (i = 0; i < n; i++) {
        size_t need;
        if (i > 0 && rd_cmp(&items[i - 1], &items[i]) == 0)
            continue;                    /* duplicates are removed */
        need = (size_t)canon.len + 10u + items[i].len;
        if (o + need > cap)
            return 0;
        memcpy(out + o, canon.d, canon.len);
        o += canon.len;
        elpis_put16(out + o, type);      o += 2;
        elpis_put16(out + o, klass);     o += 2;
        elpis_put32(out + o, orig_ttl);  o += 4;
        elpis_put16(out + o, items[i].len); o += 2;
        memcpy(out + o, items[i].rd, items[i].len);
        o += items[i].len;
    }
    return o;
}

/* ================================================================== */
/* Signature verification                                              */
/* ================================================================== */

/*
 * Verifications done on this thread since the worker last collected them.
 * Counted here rather than passed down because every algorithm funnels
 * through this one function, and it has neither the worker nor the task --
 * the crypto layer does not know what a query is, and should not have to.
 */
static ELPIS_TLS uint64_t g_verifies;

uint64_t elpis_dnssec_take_verifies(void)
{
    uint64_t n = g_verifies;
    g_verifies = 0;
    return n;
}

/*
 * KeyTrap (CVE-2023-50387).  One RRset may carry many signatures and one
 * DNSKEY set many keys, and nothing stops a zone from making every key tag
 * collide: the loops below then ran every signature against every key, a
 * public-key operation each time.  A DNSKEY set of 48 keys that share a tag
 * and an RRset with 48 signatures over it is 2,304 verifications for one
 * answer -- seconds of CPU for a worker, for one query, from anybody who can
 * make us resolve a name in a zone they run.
 *
 * So the work is bounded three ways, as BIND, Unbound and PowerDNS bound it
 * since: signatures tried per RRset, keys tried per signature when their
 * tags collide, and public-key operations per validation.  A legitimate
 * RRset needs one; a key rollover two or three.  Running out is a failure to
 * validate, and answered SERVFAIL -- never read as "unsigned".
 */
#define VAL_SIG_TRIES     8u     /* failed signature checks per RRset   */
#define VAL_TAG_COLLIDE   4u     /* keys tried per signature, same tag  */
#define VAL_DS_TRIES      4u     /* DS- or anchor-matched keys tried    */
#define VAL_MAX_VERIFIES  64u    /* public-key operations per validation */

/*
 * The count of the validation running on this thread, or NULL outside one:
 * set by val_run() for its own task and put back when it returns, so a
 * validation resumed from inside another's completion counts against itself.
 */
static ELPIS_TLS unsigned *g_val_spent;

static int verify_with_key(const elpis_conf_t *c, uint8_t alg,
                           const uint8_t *key, size_t keylen,
                           const uint8_t *data, size_t datalen,
                           const uint8_t *sig, size_t siglen)
{
    int halg = elpis_alg_hash(c, alg);
    uint8_t digest[64];

    if (g_val_spent != NULL) {
        if (*g_val_spent >= VAL_MAX_VERIFIES) {
            elpis_logf_rl(ELPIS_LOG_WARN, ELPIS_DROP__MAX - 1, __FILE__,
                          __LINE__, "dnssec: %u signature checks spent on one "
                          "answer, the most one may take; treating the rest "
                          "as failed (a zone with colliding key tags?)",
                          VAL_MAX_VERIFIES);
            return 0;
        }
        (*g_val_spent)++;
    }
    g_verifies++;

    if (alg == c->alg_mldsa44)
        return elpis_mldsa_verify(ELPIS_MLDSA_44, key, keylen, data, datalen,
                                  sig, siglen);
    if (alg == c->alg_mldsa65)
        return elpis_mldsa_verify(ELPIS_MLDSA_65, key, keylen, data, datalen,
                                  sig, siglen);
    if (alg == c->alg_mldsa87)
        return elpis_mldsa_verify(ELPIS_MLDSA_87, key, keylen, data, datalen,
                                  sig, siglen);

    if (alg == ELPIS_ALG_ED25519) {
        if (keylen != 32 || siglen != 64)
            return 0;
        return elpis_ed25519_verify(key, data, datalen, sig);
    }

    if (halg <= 0)
        return 0;
    if (elpis_hash(halg, data, datalen, digest) != ELPIS_OK)
        return 0;

    switch (alg) {
    case ELPIS_ALG_RSASHA1:
    case ELPIS_ALG_RSASHA1_NSEC3_SHA1:
    case ELPIS_ALG_RSASHA256:
    case ELPIS_ALG_RSASHA512:
        return elpis_rsa_verify(key, keylen, sig, siglen, digest,
                                elpis_hash_len(halg), halg);
    case ELPIS_ALG_ECDSAP256SHA256:
        return elpis_ecdsa_verify(ELPIS_CURVE_P256, key, keylen, sig, siglen,
                                  digest, elpis_hash_len(halg));
    case ELPIS_ALG_ECDSAP384SHA384:
        return elpis_ecdsa_verify(ELPIS_CURVE_P384, key, keylen, sig, siglen,
                                  digest, elpis_hash_len(halg));
    default:
        return 0;
    }
}

int elpis_rrsig_verify(const elpis_conf_t *conf,
                       const elpis_name_t *owner, uint16_t type, uint16_t klass,
                       const uint8_t *const *rd, const uint16_t *rdlen,
                       unsigned count,
                       const uint8_t *sig, size_t siglen,
                       const uint8_t *key, size_t keylen,
                       int64_t now, int *ede)
{
    elpis_name_t signer;
    size_t signer_len, datalen;
    uint8_t *buf;
    uint16_t covered, keytag;
    uint8_t alg;
    int64_t incep, expire;

    if (siglen < 19 || keylen < 5)
        return ELPIS_ENOTFOUND;

    covered = elpis_get16(sig);
    alg     = sig[2];
    expire  = (int64_t)elpis_get32(sig + 8);
    incep   = (int64_t)elpis_get32(sig + 12);
    keytag  = elpis_get16(sig + 16);

    if (covered != type)
        return ELPIS_ENOTFOUND;
    if (alg != key[3])
        return ELPIS_ENOTFOUND;
    if (elpis_dnskey_tag(key, keylen) != keytag)
        return ELPIS_ENOTFOUND;

    /* The key must be a zone key and must not be revoked (RFC 5011). */
    {
        uint16_t flags = elpis_get16(key);
        if (!(flags & ELPIS_DNSKEY_ZONE)) {
            if (ede) *ede = ELPIS_EDE_NO_ZONE_KEY_BIT;
            return ELPIS_ENOTFOUND;
        }
        if (flags & ELPIS_DNSKEY_REVOKE)
            return ELPIS_ENOTFOUND;
        if (key[2] != 3)
            return ELPIS_ENOTFOUND;      /* protocol field is always 3 */
    }

    if (!elpis_alg_supported(conf, alg) || key_size_unsupported(key, keylen)) {
        if (ede) *ede = ELPIS_EDE_UNSUPPORTED_DNSKEY;
        return ELPIS_ENOTFOUND;
    }

    {
        size_t used;
        if (elpis_name_parse_nocomp(&signer, sig + 18, siglen - 18, &used) != ELPIS_OK)
            return ELPIS_EBOGUS;
        signer_len = used;
    }

    /*
     * RFC 4034 section 3.1.5: the serial-number arithmetic of RFC 1982 makes
     * these comparisons wrap safely around 2038.
     */
    {
        int32_t d_exp = (int32_t)((uint32_t)expire - (uint32_t)now);
        int32_t d_inc = (int32_t)((uint32_t)now - (uint32_t)incep);
        if (d_exp + (int32_t)conf->sig_skew < 0) {
            if (ede) *ede = ELPIS_EDE_SIGNATURE_EXPIRED;
            return ELPIS_EBOGUS;
        }
        if (d_inc + (int32_t)conf->sig_skew < 0) {
            if (ede) *ede = ELPIS_EDE_SIGNATURE_NOT_YET;
            return ELPIS_EBOGUS;
        }
    }

    buf = signbuf();
    if (buf == NULL)
        return ELPIS_ENOMEM;

    datalen = build_signed_data(owner, type, klass, rd, rdlen, count,
                                sig, siglen, signer_len, buf, SIGNBUF_MAX);
    if (datalen == 0)
        return ELPIS_EBOGUS;

    if (verify_with_key(conf, alg, key + 4, keylen - 4, buf, datalen,
                        sig + 18 + signer_len, siglen - 18 - signer_len))
        return ELPIS_OK;

    if (ede) *ede = ELPIS_EDE_DNSSEC_BOGUS;
    return ELPIS_EBOGUS;
}

int elpis_labels_expand(const elpis_name_t *owner, unsigned labels)
{
    unsigned have = owner->labels;

    if (have > 0 && owner->d[0] == 1 && owner->d[1] == '*')
        have--;                          /* RFC 4034 section 3.1.3 */
    return labels < have;
}

int elpis_rrset_expanded(const elpis_rrset_buf_t *set)
{
    unsigned i;

    for (i = 0; i < set->sigcount; i++)
        if (set->len[set->count + i] >= 19 &&
            elpis_labels_expand(&set->name,
                                set->data[set->off[set->count + i] + 3]))
            return 1;
    return 0;
}

/*
 * None of this used to be asked.  The signer named in an RRSIG chose the keys
 * it was checked with, so the holder of any signed zone could sign a record
 * for any name anywhere, and it was secure, AD and all.  And a Labels count
 * below the signer's own rebuilds the owner as a wildcard of the parent zone:
 * the cross-zone forgery of CVE-2026-11721 (BIND) and CVE-2026-52688
 * (PowerDNS Recursor), which only the missing RFC 8198 synthesis kept from
 * working here.
 *
 * NSEC and NSEC3 because the one at a wildcard, replayed as an expansion, is
 * a genuine signature over "this name has only these types", for any name
 * under it.
 */
int elpis_rrsig_fits(const elpis_name_t *owner, uint16_t type,
                     const uint8_t *sig, size_t siglen, elpis_name_t *signer)
{
    elpis_name_t sn;
    size_t used;

    if (siglen < 19 ||
        elpis_name_parse_nocomp(&sn, sig + 18, siglen - 18u, &used) != ELPIS_OK)
        return 0;
    if (!elpis_name_is_subdomain(owner, &sn) || sig[3] < sn.labels)
        return 0;
    if ((type == ELPIS_T_NSEC || type == ELPIS_T_NSEC3) &&
        elpis_labels_expand(owner, sig[3]))
        return 0;
    if (signer != NULL) {
        elpis_name_lower(&sn);
        *signer = sn;
    }
    return 1;
}

int elpis_rrset_validate(const elpis_conf_t *conf,
                         const elpis_rrset_buf_t *set,
                         const elpis_rrset_buf_t *keys,
                         int64_t now, elpis_name_t *wildcard_out, int *ede)
{
    const uint8_t *rd[ELPIS_RRSET_MAX_RR];
    uint16_t rl[ELPIS_RRSET_MAX_RR];
    unsigned i, j, fails = 0, weak = 0;
    int saw_sig = 0;

    if (set->count == 0)
        return ELPIS_EBOGUS;
    if (set->sigcount == 0) {
        if (ede) *ede = ELPIS_EDE_RRSIGS_MISSING;
        return ELPIS_ENOTFOUND;
    }

    for (i = 0; i < set->count; i++) {
        rd[i] = set->data + set->off[i];
        rl[i] = set->len[i];
    }

    for (i = 0; i < set->sigcount && fails < VAL_SIG_TRIES; i++) {
        const uint8_t *sig = set->data + set->off[set->count + i];
        uint16_t siglen = set->len[set->count + i];
        unsigned tagged = 0;
        elpis_name_t signer;

        if (siglen < 19)
            continue;
        saw_sig = 1;
        /* Before any key is looked at: a signature that is not this zone's
         * to make must not count as one by a weak key either, below. */
        if (!elpis_rrsig_fits(&set->name, set->type, sig, siglen, &signer) ||
            !elpis_name_eq(&signer, &keys->name))
            continue;

        for (j = 0; j < keys->count && fails < VAL_SIG_TRIES; j++) {
            const uint8_t *key = keys->data + keys->off[j];
            uint16_t keylen = keys->len[j];
            int rc;

            /* The cheap part of elpis_rrsig_verify()'s own test, here so the
             * keys sharing this signature's tag can be counted. */
            if (keylen < 5 || key[3] != sig[2] ||
                elpis_dnskey_tag(key, keylen) != elpis_get16(sig + 16))
                continue;
            if (++tagged > VAL_TAG_COLLIDE)
                break;
            rc = elpis_rrsig_verify(conf, &set->name, set->type, set->klass,
                                    rd, rl, set->count, sig, siglen,
                                    key, keylen, now, ede);
            if (rc == ELPIS_EBOGUS)
                fails++;
            else if (rc == ELPIS_ENOTFOUND && key_size_unsupported(key, keylen))
                weak++;
            if (rc == ELPIS_OK) {
                if (wildcard_out != NULL) {
                    uint8_t labels = sig[3];
                    if (elpis_labels_expand(&set->name, labels)) {
                        elpis_name_t suffix;
                        if (elpis_name_suffix(&set->name, labels, &suffix) == 0)
                            elpis_name_prepend(wildcard_out,
                                               (const uint8_t *)"*", 1, &suffix);
                    } else {
                        wildcard_out->len = 0;
                    }
                }
                return ELPIS_OK;
            }
        }
    }

    /*
     * Nothing verified, nothing failed, and what stopped it was a key too
     * small or too large to use -- in a zone with no usable signing key at
     * all.  cbn.net.id signs with two 512-bit RSA keys, and this used to call
     * every answer from it bogus and SERVFAIL it, where 1.1.1.1 answers it as
     * unsigned, without AD, with EDE 1.  Answering it is the same outcome
     * RFC 4035 asks for a zone signed only with algorithms we do not support:
     * no false alarm, and no false trust in a key anyone can factor.
     */
    if (fails == 0 && weak > 0 && signing_keys_unusable(conf, keys)) {
        if (ede) *ede = ELPIS_EDE_UNSUPPORTED_DNSKEY;
        return ELPIS_EUNSUPPORTED;
    }

    if (ede && *ede < 0)
        *ede = saw_sig ? ELPIS_EDE_DNSSEC_BOGUS : ELPIS_EDE_RRSIGS_MISSING;
    return ELPIS_EBOGUS;
}

/* Is `now` inside this RRSIG's inception and expiration, with the skew? */
static int sig_in_window(const elpis_conf_t *conf, const uint8_t *sig,
                         int64_t now)
{
    int32_t d_exp = (int32_t)(elpis_get32(sig + 8) - (uint32_t)now);
    int32_t d_inc = (int32_t)((uint32_t)now - elpis_get32(sig + 12));
    int32_t skew  = (int32_t)conf->sig_skew;
    return d_exp + skew >= 0 && d_inc + skew >= 0;
}

int elpis_rrset_sigs_lapsed(const elpis_conf_t *conf,
                            const elpis_rrset_buf_t *set, int64_t now)
{
    unsigned i, seen = 0;

    if (set->flags & (ELPIS_RRF_NXDOMAIN | ELPIS_RRF_NODATA)) {
        /* Slot 0 is the SOA; the rest are type, owner length, owner,
         * rdata, as cache_negative() and cache_referral_ds() file them. */
        for (i = 1; i < set->count; i++) {
            const uint8_t *p = set->data + set->off[i];
            unsigned olen;

            if (set->len[i] < 3u || elpis_get16(p) != ELPIS_T_RRSIG)
                continue;
            olen = p[2];
            if (3u + olen + 19u > set->len[i])
                continue;
            seen++;
            if (sig_in_window(conf, p + 3 + olen, now))
                return 0;
        }
        return seen > 0;
    }

    for (i = 0; i < set->sigcount; i++) {
        if (set->len[set->count + i] < 19u)
            continue;
        seen++;
        if (sig_in_window(conf, set->data + set->off[set->count + i], now))
            return 0;
    }
    return seen > 0;
}

/* ------------------------------------------------------------------ */
/* Saying why                                                          */
/* ------------------------------------------------------------------ */

static void why_add(char *out, size_t cap, size_t *len, const char *fmt, ...)
{
    va_list ap;
    int n;

    if (*len + 1 >= cap)
        return;
    va_start(ap, fmt);
    n = vsnprintf(out + *len, cap - *len, fmt, ap);
    va_end(ap);
    if (n < 0)
        return;
    *len += ((size_t)n < cap - *len) ? (size_t)n : cap - *len - 1u;
}

/* "keys example.: 61899 28146 24236", at most eight tags. */
static void why_key_tags(const elpis_rrset_buf_t *keys, char *out, size_t cap,
                         size_t *len)
{
    char nb[ELPIS_MAX_NAME * 4];
    unsigned i;

    if (keys == NULL || keys->count == 0) {
        why_add(out, cap, len, "; no keys");
        return;
    }
    why_add(out, cap, len, "; keys %s:",
            elpis_name_str(&keys->name, nb, sizeof nb));
    for (i = 0; i < keys->count && i < 8u; i++)
        why_add(out, cap, len, " %u",
                elpis_dnskey_tag(keys->data + keys->off[i], keys->len[i]));
    if (keys->count > 8u)
        why_add(out, cap, len, " and %u more", keys->count - 8u);
}

/*
 * The questions elpis_rrsig_verify() asks before any arithmetic, asked again
 * to say which one stopped each signature.  What passes all of them failed
 * the arithmetic itself -- or never got to it because the validation had
 * spent its signature budget, which the caller reports separately.
 */
size_t elpis_rrset_why(const elpis_conf_t *conf,
                       const elpis_rrset_buf_t *set,
                       const elpis_rrset_buf_t *keys,
                       int64_t now, char *out, size_t cap)
{
    char nb[ELPIS_MAX_NAME * 4];
    size_t len = 0;
    unsigned i, shown = 0;

    if (cap == 0)
        return 0;
    out[0] = '\0';
    why_add(out, cap, &len, "%s %s, %u record%s",
            elpis_name_str(&set->name, nb, sizeof nb),
            elpis_type_name(set->type), set->count,
            set->count == 1 ? "" : "s");
    if (set->sigcount == 0) {
        why_add(out, cap, &len, ", no signature");
        why_key_tags(keys, out, cap, &len);
        return len;
    }

    for (i = 0; i < set->sigcount && shown < 4u; i++) {
        const uint8_t *sig = set->data + set->off[set->count + i];
        uint16_t siglen = set->len[set->count + i];
        const uint8_t *key = NULL;
        elpis_name_t signer;
        size_t used;
        uint16_t tag, flags = 0;
        uint8_t alg;
        int32_t d_exp, d_inc, skew = (int32_t)conf->sig_skew;
        unsigned j;

        if (siglen < 19)
            continue;
        shown++;
        alg = sig[2];
        tag = elpis_get16(sig + 16);
        why_add(out, cap, &len, "; RRSIG %u/%s", tag, elpis_alg_name(alg));
        if (elpis_name_parse_nocomp(&signer, sig + 18, siglen - 18u,
                                    &used) != ELPIS_OK) {
            why_add(out, cap, &len, ": unreadable signer name");
            continue;
        }
        elpis_name_lower(&signer);
        why_add(out, cap, &len, " by %s: ",
                elpis_name_str(&signer, nb, sizeof nb));

        for (j = 0; keys != NULL && j < keys->count; j++) {
            const uint8_t *k = keys->data + keys->off[j];
            if (keys->len[j] >= 5 && k[3] == alg &&
                elpis_dnskey_tag(k, keys->len[j]) == tag) {
                key = k;
                flags = elpis_get16(k);
                break;
            }
        }
        d_exp = (int32_t)(elpis_get32(sig + 8) - (uint32_t)now);
        d_inc = (int32_t)((uint32_t)now - elpis_get32(sig + 12));

        if (keys != NULL && !elpis_name_eq(&signer, &keys->name))
            why_add(out, cap, &len, "not the key set's zone");
        else if (!elpis_rrsig_fits(&set->name, set->type, sig, siglen, NULL))
            why_add(out, cap, &len, "%u labels signed, which is not that "
                    "zone's to sign for this name", sig[3]);
        else if (key == NULL)
            why_add(out, cap, &len, "no key with that tag");
        else if (!(flags & ELPIS_DNSKEY_ZONE))
            why_add(out, cap, &len, "the key is not a zone key");
        else if (flags & ELPIS_DNSKEY_REVOKE)
            why_add(out, cap, &len, "the key is revoked");
        else if (key[2] != 3)
            why_add(out, cap, &len, "the key's protocol is %u, not 3", key[2]);
        else if (!elpis_alg_supported(conf, alg))
            why_add(out, cap, &len, "algorithm not supported here");
        else if (key_size_unsupported(key, keys->len[j]))
            why_add(out, cap, &len, "a %u-bit RSA key, outside the %u to %u "
                    "bits used here",
                    elpis_rsa_modulus_bits(key + 4, keys->len[j] - 4u),
                    ELPIS_RSA_MIN_BITS, ELPIS_RSA_MAX_BITS);
        else if (d_exp + skew < 0)
            why_add(out, cap, &len, "expired %ld s ago", -(long)d_exp);
        else if (d_inc + skew < 0)
            why_add(out, cap, &len, "not valid for another %ld s",
                    -(long)d_inc);
        else if (sig[3] > set->name.labels)
            why_add(out, cap, &len, "label count %u is more than the "
                    "owner's %u", sig[3], set->name.labels);
        else
            why_add(out, cap, &len, "failed the signature check");
    }
    if (set->sigcount > shown && shown == 4u)
        why_add(out, cap, &len, "; and %u more signatures",
                set->sigcount - shown);
    why_key_tags(keys, out, cap, &len);
    return len;
}

/*
 * The one-key "set" a DS or anchor match is checked with.  It is an RRset
 * buffer -- 21 KiB -- and it used to be built on the stack and zeroed whole for
 * every matching key, on a path already deep inside a worker's callbacks.
 * Only the header fields and one key are ever read.
 */
static ELPIS_TLS elpis_rrset_buf_t g_one_key;

static const elpis_rrset_buf_t *one_key(const elpis_rrset_buf_t *keys,
                                        const uint8_t *key, uint16_t keylen)
{
    elpis_rrset_buf_t *one = &g_one_key;

    one->name     = keys->name;
    one->type     = ELPIS_T_DNSKEY;
    one->klass    = keys->klass;
    one->ttl      = keys->ttl;
    one->orig_ttl = keys->orig_ttl;
    one->sec      = 0;
    one->count    = 1;
    one->sigcount = 0;
    one->flags    = 0;
    one->zone_labels = 0;
    one->off[0]   = 0;
    one->len[0]   = keylen;
    one->used     = keylen;
    memcpy(one->data, key, keylen);
    return one;
}

int elpis_dnskey_validate_ds(const elpis_conf_t *conf,
                             const elpis_rrset_buf_t *keys,
                             const elpis_rrset_buf_t *ds,
                             int64_t now, int *ede)
{
    unsigned i, j, tried = 0;
    int any_supported = 0;
    int pq = ds_wants_pq(conf, ds);

    /*
     * At least one DS must match a DNSKEY, and that DNSKEY must then verify
     * the whole DNSKEY RRset's own signature.  Checking the DS alone is not
     * enough: it only authenticates one key, not the set.  Matched keys are
     * tried VAL_DS_TRIES at most, for the reason at VAL_SIG_TRIES.  When the
     * DS names a post-quantum algorithm, only those DS count: see
     * ds_wants_pq().
     */
    for (i = 0; i < ds->count && tried < VAL_DS_TRIES; i++) {
        const uint8_t *dsr = ds->data + ds->off[i];
        uint16_t dslen = ds->len[i];

        if (dslen < 5)
            continue;
        if (!elpis_digest_supported(dsr[3]))
            continue;
        if (!elpis_alg_supported(conf, dsr[2]))
            continue;
        if (pq && !alg_is_pq(conf, dsr[2]))
            continue;
        any_supported = 1;

        for (j = 0; j < keys->count && tried < VAL_DS_TRIES; j++) {
            const uint8_t *key = keys->data + keys->off[j];
            uint16_t keylen = keys->len[j];

            if (!elpis_ds_matches(&keys->name, key, keylen, dsr, dslen))
                continue;
            /* This key is authenticated; use it on the DNSKEY RRset itself. */
            tried++;
            if (elpis_rrset_validate(conf, keys, one_key(keys, key, keylen),
                                     now, NULL, ede) == ELPIS_OK)
                return ELPIS_OK;
        }
    }

    if (!any_supported) {
        /*
         * Every DS uses an algorithm or digest we do not implement.  RFC 4035
         * says treat the zone as unsigned rather than broken.
         */
        if (ede) *ede = ELPIS_EDE_UNSUPPORTED_DS_DIGEST;
        return ELPIS_ENOTFOUND;
    }
    if (ede && *ede < 0)
        *ede = ELPIS_EDE_DNSKEY_MISSING;
    return ELPIS_EBOGUS;
}

int elpis_dnskey_validate_ta(const elpis_conf_t *conf,
                             const elpis_ta_store_t *store,
                             const elpis_rrset_buf_t *keys,
                             int64_t now, int *ede)
{
    const elpis_ta_t *tas[16];
    unsigned n, i, j, tried = 0;
    int any_supported = 0;

    n = elpis_ta_for(store, &keys->name, tas, (unsigned)ELPIS_ARRAY_LEN(tas));
    if (n == 0) {
        if (ede) *ede = ELPIS_EDE_DNSKEY_MISSING;
        return ELPIS_ENOTFOUND;
    }

    for (i = 0; i < n && tried < VAL_DS_TRIES; i++) {
        uint8_t dsr[4 + 64];
        if (!elpis_digest_supported(tas[i]->digest_type))
            continue;
        if (!elpis_alg_supported(conf, tas[i]->alg))
            continue;
        any_supported = 1;

        elpis_put16(dsr, tas[i]->keytag);
        dsr[2] = tas[i]->alg;
        dsr[3] = tas[i]->digest_type;
        memcpy(dsr + 4, tas[i]->digest, tas[i]->digest_len);

        for (j = 0; j < keys->count && tried < VAL_DS_TRIES; j++) {
            const uint8_t *key = keys->data + keys->off[j];
            uint16_t keylen = keys->len[j];
            if (!elpis_ds_matches(&keys->name, key, keylen, dsr,
                                  (size_t)tas[i]->digest_len + 4u))
                continue;
            tried++;
            if (elpis_rrset_validate(conf, keys, one_key(keys, key, keylen),
                                     now, NULL, ede) == ELPIS_OK)
                return ELPIS_OK;
        }
    }

    if (!any_supported) {
        if (ede) *ede = ELPIS_EDE_UNSUPPORTED_DS_DIGEST;
        return ELPIS_ENOTFOUND;
    }
    if (ede && *ede < 0)
        *ede = ELPIS_EDE_DNSKEY_MISSING;
    return ELPIS_EBOGUS;
}

/*
 * RFC 8509 root key sentinels.  root-key-sentinel-is-ta-NNNNN asks "do you
 * trust the root key with tag NNNNN?", and not-ta- asks the opposite; the
 * answer is the signed reply or SERVFAIL.  This is how anyone outside can
 * see which root keys a resolver trusts, and so whether it will survive a
 * key rollover -- KSK-2024 (38696) signs the root from 2026-10-11.  Without
 * it, every sentinel name resolved, and a check such as dnstest.dev's could
 * not tell that Elpis trusts KSK-2024 (both root keys are compiled in).
 *
 * Only the name is judged here: the label must be the whole leftmost label,
 * the tag exactly five decimal digits, as section 2.1 insists.  The other
 * preconditions -- a Secure answer, CD clear, A or AAAA -- are the caller's.
 */
int elpis_root_sentinel(const elpis_ta_store_t *ta, const elpis_name_t *qname)
{
    static const uint8_t is_ta[]  = "root-key-sentinel-is-ta-";
    static const uint8_t not_ta[] = "root-key-sentinel-not-ta-";
    const elpis_ta_t *tas[16];
    const uint8_t *lab;
    unsigned len, plen, i, n, tag = 0;
    int is, trusted = 0;

    if (qname->len < 1 || qname->d[0] == 0)
        return 0;
    len = qname->d[0];
    lab = qname->d + 1;
    if (len == sizeof is_ta - 1u + 5u &&
        elpis_eq_ci(lab, is_ta, sizeof is_ta - 1u)) {
        is = 1;
        plen = sizeof is_ta - 1u;
    } else if (len == sizeof not_ta - 1u + 5u &&
               elpis_eq_ci(lab, not_ta, sizeof not_ta - 1u)) {
        is = 0;
        plen = sizeof not_ta - 1u;
    } else {
        return 0;
    }
    for (i = plen; i < len; i++) {
        if (lab[i] < '0' || lab[i] > '9')
            return 0;
        tag = tag * 10u + (unsigned)(lab[i] - '0');
    }

    /* Revoked keys never become anchors (trustanchor.c), so every anchor
     * held for the root is an active one in the RFC's sense. */
    n = elpis_ta_for(ta, &elpis_name_root, tas, (unsigned)ELPIS_ARRAY_LEN(tas));
    for (i = 0; i < n; i++)
        if (tas[i]->keytag == tag)
            trusted = 1;
    return (is == trusted) ? 1 : -1;
}

/* ================================================================== */
/* The validation state machine                                        */
/* ================================================================== */

/*
 * Validation needs data the resolver may not have yet -- DNSKEY and DS
 * records up the chain -- so it runs as a state machine that can suspend on a
 * child lookup and resume when it lands.  elpis_val_start() returns 0 once it
 * has a verdict and non-zero while it is waiting.
 *
 * One answer can legitimately carry records signed by several different
 * zones: a CNAME chain that crosses a zone boundary is signed by the zone
 * that held each link.  The machine therefore walks a chain of trust per
 * distinct signer and records a verdict per RRset, rather than assuming the
 * whole message came from one place.
 */

enum {
    VS_START = 0,
    VS_ANCHOR_KEYS,
    VS_DESCEND,
    VS_VERIFY,
    VS_TALLY
};

#define VAL_MAX_SIGNERS 12

/*
 * Hard ceiling on the lookups one validation may make.
 *
 * A chain walk is bounded in principle -- a DS and a DNSKEY for each zone
 * between the trust anchor and each signer -- but nothing enforced it, and a
 * validation that failed to converge simply kept asking.  Measured on a
 * resolver taking real traffic, that reached 84,684 child tasks for a single
 * client query, at nearly two million task allocations a second: the process
 * was not slow, it was looping.
 *
 * The legitimate worst case is roughly signers * depth * 2, which for twelve
 * signers and a ten-label name is under 250.  Past this the answer is called
 * unverifiable rather than insecure: running out of budget says nothing about
 * the data, so it must not be mistaken for proof that a zone is unsigned.
 */
#define VAL_MAX_STEPS 384
#define VAL_MAX_SETS    256

/* Distinct lookups whose failures are counted within one validation.  A chain
 * walk touches a DS and a DNSKEY per zone; eight covers a deep one. */
#define VAL_FAILED      8
#define VAL_FAIL_TRIES  2

typedef struct {
    uint64_t key;                 /* hash of (name, type); 0 when unused */
    unsigned tries;
} val_fail_t;

#define SS_UNKNOWN  0
#define SS_SECURE   1
#define SS_INSECURE 2
#define SS_BOGUS    3

/*
 * A DNSKEY, DS or denial that came with TTL 0, which the cache will not
 * keep, shared by the validations that waited on the lookup that fetched it.
 * Each holds a reference until its verdict is in.  See cache_rrset() in
 * resolver.c and val_child_done().
 */
typedef struct {
    unsigned           refs;
    elpis_rrset_buf_t *set;
} val_kept_t;

/* TTL-0 sets one validation can hold: a DS and a DNSKEY per zone, as
 * VAL_FAILED counts them. */
#define VAL_KEPT 8

/* Zones whose DNSKEY set one validation may fetch again for a key it lacks,
 * and how long a set must have been cached before that is worth doing. */
#define VAL_REKEYS     4
#define VAL_REKEY_AGE 30u

typedef struct {
    int               stage;
    elpis_name_t      signers[VAL_MAX_SIGNERS];
    /*
     * A signers[] entry is normally a zone that signed something here.  An
     * entry may additionally -- or instead -- be a zone we walk the chain to
     * purely to find out whether it is signed at all, because some RRset it
     * serves arrived with no signature.  That is the only way to tell an
     * unsigned zone from one whose signatures were stripped in flight.
     */
    uint8_t           probe[VAL_MAX_SIGNERS];
    /* Set when the descent proved an unsigned delegation on the way down.
     * Everything below such a cut is insecure, so an unsigned record from
     * there is unsigned -- not a signed record stripped of its signatures. */
    uint8_t           cut[VAL_MAX_SIGNERS];
    unsigned          nsigners, si;
    /*
     * One past the signers[] entry for a target denied without so much as an
     * SOA (denied_bare()), or 0.  There is no record to judge it by, only
     * whether the target is in an unsigned zone: bare_insecure, once walked.
     */
    unsigned          bare;
    unsigned          bare_insecure : 1;

    elpis_name_t      anchor;     /* trust anchor covering signers[si]   */
    elpis_name_t      cur;        /* deepest zone with validated keys    */
    elpis_name_t      walk;       /* how far down we have probed for DS  */
    elpis_name_t      pending;    /* name of the outstanding lookup      */
    uint16_t          pending_type;
    unsigned          waiting : 1;
    unsigned          pending_tries;
    unsigned          steps;
    unsigned          verifies;   /* public-key operations, VAL_MAX_VERIFIES */
    /* The walk reached a signer with keys proven from the anchor down: that
     * zone is signed, and whatever it says must carry proof. */
    unsigned          keyed : 1;
    /*
     * How many times each distinct lookup has come back empty.  This has to
     * be per (name, type) and not a single counter for "the last thing we
     * asked for": the descent asks for a zone's DS and then its DNSKEY, over
     * and over, restarting from the top every time one of them suspends.  A
     * single counter was reset by the cached DS landing between two failed
     * DNSKEY fetches, so it never reached the limit and the lookup repeated
     * until the whole query timed out twenty seconds later.
     */
    val_fail_t        failed[VAL_FAILED];
    /* Validation material that came with TTL 0; see val_kept_t. */
    val_kept_t       *kept[VAL_KEPT];
    unsigned          nkept;
    /* `keys` holds only the post-quantum keys of its zone, by
     * elpis_dnskey_signers(). */
    unsigned          pq_only : 1;
    /* A signature named a key its zone's cached DNSKEY set lacks; see
     * rekey().  want_rekey is raised by verify_for_current(), proof_rekey
     * by denial_proves(). */
    unsigned          want_rekey : 1;
    unsigned          proof_rekey : 1;
    uint64_t          rekeyed[VAL_REKEYS];   /* inflight_hash() of each */
    unsigned          nrekeyed;

    uint8_t           status[VAL_MAX_SETS];   /* per leading record index */
    /*
     * Last, and by far the largest: everything above is reset when a pooled
     * state is reused, and this one is written before it is read.
     */
    elpis_rrset_buf_t keys;
} val_t;

/*
 * Validator state is recycled per thread.
 *
 * val_t is about 26 KiB, nearly all of it the DNSKEY buffer, and it was
 * calloc'd and freed for every answer validated -- so every validation began
 * by zeroing 26 KiB it was about to overwrite.  Reusing it costs a pointer
 * swap and a memset of the four kilobytes that genuinely must start empty.
 */
#define VAL_POOL_MAX 32

static ELPIS_TLS val_t   *g_val_pool;
static ELPIS_TLS unsigned g_val_pooled;

static val_t *val_alloc(void)
{
    val_t *v = g_val_pool;

    if (v != NULL) {
        g_val_pool = *(val_t **)v;      /* the free list threads through it */
        g_val_pooled--;
        memset(v, 0, offsetof(val_t, keys));
        v->keys.count = v->keys.sigcount = 0;
        v->keys.used  = 0;
        return v;
    }
    return (val_t *)elpis_calloc(1, sizeof(val_t));
}

static void kept_drop(val_kept_t *k)
{
    if (k == NULL || --k->refs != 0)
        return;
    elpis_free(k->set);
    elpis_free(k);
}

static void val_release(val_t *v)
{
    unsigned i;

    if (v == NULL)
        return;
    /* The verdict is in, so the transaction a TTL-0 set was for is over. */
    for (i = 0; i < v->nkept; i++)
        kept_drop(v->kept[i]);
    v->nkept = 0;
    if (g_val_pooled >= VAL_POOL_MAX) {
        elpis_free(v);
        return;
    }
    *(val_t **)v = g_val_pool;
    g_val_pool = v;
    g_val_pooled++;
}

/*
 * Both are kept for the life of the thread, which is the point of them -- and
 * so, when the thread ends, they are the only memory the validator still
 * holds.  Nothing grows: one buffer and at most VAL_POOL_MAX states a worker.
 * But left behind they are what a leak checker reports at every shutdown,
 * burying anything that really is lost.
 */
void elpis_dnssec_thread_done(void)
{
    elpis_free(g_signbuf);
    g_signbuf = NULL;
    while (g_val_pool != NULL) {
        val_t *v = g_val_pool;
        g_val_pool = *(val_t **)v;
        elpis_free(v);
    }
    g_val_pooled = 0;
}

static void val_run(elpis_task_t *t);
static void inflight_forget(elpis_task_t *t);

void elpis_val_free(elpis_task_t *t)
{
    inflight_forget(t);
    if (t->val != NULL) {
        val_release((val_t *)t->val);
        t->val = NULL;
    }
}

static uint64_t inflight_hash(const elpis_name_t *n, uint16_t type);

static val_fail_t *fail_slot(val_t *v, const elpis_name_t *n, uint16_t type)
{
    uint64_t key = inflight_hash(n, type);
    unsigned i, weakest = 0;

    for (i = 0; i < VAL_FAILED; i++)
        if (v->failed[i].key == key)
            return &v->failed[i];
    for (i = 0; i < VAL_FAILED; i++)
        if (v->failed[i].key == 0) {
            v->failed[i].key = key;
            v->failed[i].tries = 0;
            return &v->failed[i];
        }
    /* Full: take the slot with the fewest failures, which is the one whose
     * count matters least. */
    for (i = 1; i < VAL_FAILED; i++)
        if (v->failed[i].tries < v->failed[weakest].tries)
            weakest = i;
    v->failed[weakest].key = key;
    v->failed[weakest].tries = 0;
    return &v->failed[weakest];
}

/*
 * Validation material out of the cache, stale included.
 *
 * Whether a DNSKEY or a DS is still good is decided by the inception and
 * expiration on the signature over it, not by how long it has sat in the
 * cache -- elpis_rrset_validate() checks those dates either way, so a stale
 * record that is still in its signature's validity window proves exactly what
 * a fresh copy of the same record proves.
 *
 * Refusing stale material here meant validation collapsed the moment
 * serve-stale started doing its job: the answer path handed out the stale
 * answer, the validator could not see the stale DS behind it, and every
 * signed zone failed with "no DS for x after 2 attempts" -- a quarter of an
 * hour after start, which is simply how long a DS TTL lasts.  The one moment
 * the resolver is meant to keep working is the one where this made it stop.
 *
 * Then what this validation was handed because the cache would not keep it:
 * a set that came with TTL 0 (val_kept_t).  This used to be the cache alone,
 * so the walk could never see such a set, however often it was fetched.
 *
 * But not a stale record whose signatures have all run out: that proves
 * nothing, and nothing ever replaced it.  A DNSKEY or DS read this way failed
 * every validation under its zone, and a denial's proof failed to show an
 * unsigned cut, until serve-stale finally let it go -- a day, by default --
 * while a fresh copy was one query away.  Missing, it is fetched again.  A
 * fresh copy whose signatures have run out is still used, and judged bogus
 * as it should be.
 *
 * A stale DNSKEY or DS that is used is also asked for again, in the
 * background (elpis_refresh_material()).  Used and never refreshed, it was
 * kept for the whole serve-stale day whatever its TTL, and a zone that rolled
 * its keys in that time was bogus here alone.  A DS denial is filed under the
 * name's NXDOMAIN marker, so a stale one of those refreshes the DS.
 */
static int val_cached(elpis_task_t *t, const elpis_name_t *n, uint16_t type,
                      elpis_rrset_buf_t *out)
{
    const val_t *v = (const val_t *)t->val;
    const elpis_conf_t *c = &t->w->ctx->conf;
    unsigned i;

    if (elpis_rcache_get(t->w->ctx->rcache, n, type, ELPIS_CLASS_IN,
                         elpis_cached_now_s(), c->serve_stale,
                         out) == ELPIS_OK &&
        !(out->ttl == 0 && elpis_rrset_sigs_lapsed(c, out, elpis_wall_s()))) {
        if (out->ttl == 0 && (type == ELPIS_T_DNSKEY || type == ELPIS_T_DS ||
                              type == ELPIS_T_NXNAME))
            elpis_refresh_material(t->w, n, type == ELPIS_T_DNSKEY
                                            ? (uint16_t)ELPIS_T_DNSKEY
                                            : (uint16_t)ELPIS_T_DS);
        return 1;
    }
    for (i = 0; v != NULL && i < v->nkept; i++) {
        const elpis_rrset_buf_t *s = v->kept[i]->set;
        if (s->type != type || !elpis_name_eq(&s->name, n))
            continue;
        elpis_rrset_buf_copy(out, s);
        out->name = *n;                 /* folded, as the cache returns it */
        return 1;
    }
    return 0;
}

/*
 * One lookup, however many validations are waiting on it.
 *
 * A chain walk fetches the DS and DNSKEY of every zone from the trust anchor
 * down, and the walk is repeated for each signer and each unsigned zone being
 * probed -- as many as a dozen times for one answer, over the same root and
 * TLD.  While those records are cached the repeats are free, but the moment
 * they expire every repeat misses together and each one spawned its own child
 * task: an allocation, a zero-millisecond timer, a deadline timer and a pass
 * of the state machine, all to fetch a record eleven siblings were already
 * fetching.  That is what turned a TTL expiring into a burst of work.
 *
 * Now the first one to ask launches the lookup and the rest wait on it.
 */
#define VAL_INFLIGHT 64
#define VAL_WAITERS  24

typedef struct {
    uint64_t      hash;          /* of (name, type); 0 when the slot is free */
    elpis_name_t  name;
    uint16_t      type;
    elpis_task_t *waiter[VAL_WAITERS];
    unsigned      nwait;
    /*
     * The task whose child feeds this slot.  When it goes, the child goes
     * with it and val_child_done() never runs, so the slot has to be retired
     * here or it stays occupied for the life of the process -- and every
     * later lookup of that name joins a child that is already dead.  From
     * outside that reads as "no DS for google.com after 2 attempts" on a
     * resolver that was answering perfectly ten minutes earlier.
     */
    elpis_task_t *owner;
} val_inflight_t;

/* Case-folded already: every name reaching the validator is lowered. */
static uint64_t inflight_hash(const elpis_name_t *n, uint16_t type)
{
    uint64_t h = 1469598103934665603ull;
    unsigned i;
    for (i = 0; i < n->len; i++) {
        h ^= n->d[i];
        h *= 1099511628211ull;
    }
    h ^= type;
    h *= 1099511628211ull;
    return h ? h : 1u;
}

static ELPIS_TLS val_inflight_t g_inflight[VAL_INFLIGHT];

static val_inflight_t *inflight_find(const elpis_name_t *n, uint16_t type)
{
    uint64_t h = inflight_hash(n, type);
    unsigned i;

    /* Compare the hash first: this runs on every lookup the validator makes,
     * and comparing sixty-four names outright cost more than it saved. */
    for (i = 0; i < VAL_INFLIGHT; i++)
        if (g_inflight[i].hash == h && g_inflight[i].type == type &&
            elpis_name_eq(&g_inflight[i].name, n))
            return &g_inflight[i];
    return NULL;
}

static val_inflight_t *inflight_new(const elpis_name_t *n, uint16_t type)
{
    unsigned i;
    for (i = 0; i < VAL_INFLIGHT; i++) {
        if (g_inflight[i].hash != 0)
            continue;
        g_inflight[i].hash  = inflight_hash(n, type);
        g_inflight[i].name  = *n;
        g_inflight[i].type  = type;
        g_inflight[i].nwait = 0;
        g_inflight[i].owner = NULL;
        return &g_inflight[i];
    }
    return NULL;                        /* table full: fall back to our own */
}

static int inflight_join(val_inflight_t *f, elpis_task_t *t)
{
    unsigned i;
    for (i = 0; i < f->nwait; i++)
        if (f->waiter[i] == t)
            return 1;                   /* already waiting on this one */
    if (f->nwait >= VAL_WAITERS)
        return 0;
    f->waiter[f->nwait++] = t;
    return 1;
}

/* A task that is going away must not be resumed afterwards. */
static void inflight_forget(elpis_task_t *t)
{
    unsigned i, j;
    for (i = 0; i < VAL_INFLIGHT; i++) {
        if (g_inflight[i].hash == 0)
            continue;
        for (j = 0; j < g_inflight[i].nwait; j++) {
            if (g_inflight[i].waiter[j] != t)
                continue;
            g_inflight[i].waiter[j] = g_inflight[i].waiter[--g_inflight[i].nwait];
            break;
        }
        /*
         * Retire the slot once the lookup behind it can no longer finish:
         * either the task that owns the child has gone, or nobody is left
         * waiting.  A slot kept past that point advertises a child that will
         * never call back, and everything joining it waits for nothing.
         */
        if (g_inflight[i].owner == t || g_inflight[i].nwait == 0) {
            g_inflight[i].hash  = 0;
            g_inflight[i].nwait = 0;
            g_inflight[i].owner = NULL;
        }
    }
}

/* Carry one waiting validation forward now its lookup has landed. */
static void val_resume(elpis_task_t *p)
{
    val_t *v;

    if (p == NULL)
        return;
    if (p->nchild)
        p->nchild--;

    v = (val_t *)p->val;
    if (v == NULL)
        return;                         /* the verdict is already in */
    v->waiting = 0;

    val_run(p);

    if (p->val != NULL && ((val_t *)p->val)->waiting)
        return;                         /* suspended on the next link */
    if (p->state == ELPIS_TS_VALIDATE) {
        p->state = ELPIS_TS_FINISH;
        elpis_task_step(p);
    }
}

/*
 * What a finished lookup held back because it came with TTL 0 (cache_rrset()
 * in resolver.c), taken off the child before the child is freed.  The
 * reference it starts with is val_child_done()'s own.
 */
static val_kept_t *kept_take(elpis_task_t *child)
{
    val_kept_t *k;

    if (child->held == NULL)
        return NULL;
    k = (val_kept_t *)elpis_malloc(sizeof *k);
    if (k == NULL)
        return NULL;                    /* freed with the child */
    k->refs = 1;
    k->set  = child->held;
    child->held = NULL;
    return k;
}

/* One reference to `k` for a validation that waited on the lookup. */
static void kept_give(elpis_task_t *p, val_kept_t *k)
{
    val_t *v;
    unsigned i;

    if (p == NULL || k == NULL || (v = (val_t *)p->val) == NULL)
        return;                         /* no validation left to give it to */
    for (i = 0; i < v->nkept; i++) {
        val_kept_t *old = v->kept[i];
        if (old == k)
            return;
        if (old->set->type == k->set->type &&
            elpis_name_eq(&old->set->name, &k->set->name)) {
            v->kept[i] = k;             /* a newer copy of the same lookup */
            k->refs++;
            kept_drop(old);
            return;
        }
    }
    if (v->nkept >= VAL_KEPT)
        return;
    v->kept[v->nkept++] = k;
    k->refs++;
}

static void val_child_done(elpis_task_t *child, void *ctxp)
{
    val_inflight_t *f = (val_inflight_t *)ctxp;
    elpis_task_t *w[VAL_WAITERS];
    val_kept_t *k;
    unsigned n, i;

    /*
     * A set that came with TTL 0 is in no cache, so it goes straight to the
     * validations waiting on this lookup.  That is what TTL 0 allows: use for
     * the transaction in progress, here the validation that asked.  Each one
     * lets go of it when its verdict is in (val_release()), so no later
     * question is answered from it.
     *
     * Caching TTL-0 sets for one second instead also made the ML-DSA-44
     * test zone validate.  But they were then cache entries like any other,
     * and the next query for the name was answered from them stale (EDE 3),
     * which TTL 0 rules out.
     */
    k = kept_take(child);

    if (f == NULL) {                    /* no slot: the old one-to-one path */
        kept_give(child->parent, k);
        kept_drop(k);
        val_resume(child->parent);
        return;
    }

    /*
     * Retiring a slot means it can be handed to a different lookup before
     * this child reports back.  Resuming that lookup's waiters here would
     * wake them for an answer to a question they did not ask, so make sure
     * the slot is still ours before touching it; if it is not, this child
     * still owes its own parent a resume.
     */
    if (f->owner != child->parent || f->hash == 0) {
        kept_give(child->parent, k);
        kept_drop(k);
        val_resume(child->parent);
        return;
    }

    /*
     * Take the list before resuming anyone: a resumed validation runs to its
     * next suspend inside val_resume(), and may register itself here again.
     */
    n = f->nwait;
    for (i = 0; i < n; i++)
        w[i] = f->waiter[i];
    f->nwait = 0;
    f->hash  = 0;
    f->owner = NULL;

    /* Every waiter has its reference before any of them runs: one that
     * settles inside val_resume() lets go of its own there and then. */
    for (i = 0; i < n; i++)
        kept_give(w[i], k);
    kept_drop(k);

    for (i = 0; i < n; i++)
        val_resume(w[i]);
}

/* Returns 1 when the data is in hand, 0 when a lookup was launched. */
static int val_need(elpis_task_t *t, const elpis_name_t *n, uint16_t type,
                    elpis_rrset_buf_t *out)
{
    val_t *v = (val_t *)t->val;

    {
        val_fail_t *slot = fail_slot(v, n, type);

        /*
         * A DS lookup that came back NXDOMAIN is cached under the name's
         * NXDOMAIN marker, not under DS.  Looking only for DS meant it was
         * never found: the lookup was repeated, and the validation given up
         * as unfetchable, for an answer that had arrived and said something
         * definite.
         */
        if (val_cached(t, n, type, out) ||
            (type == ELPIS_T_DS &&
             val_cached(t, n, ELPIS_T_NXNAME, out) &&
             (out->flags & ELPIS_RRF_NXDOMAIN)) ||
            /* A DS asked of a name that owns a CNAME is answered with the
             * CNAME, and the chain behind it is cached under other names. */
            (type == ELPIS_T_DS &&
             val_cached(t, n, ELPIS_T_CNAME, out) && out->count > 0)) {
            slot->tries = 0;            /* this one landed; forget its misses */
            v->pending_tries = 0;
            return 1;
        }
        /*
         * The child ran and left nothing behind.  One retry, because the
         * usual cause is a timeout on a cold cache rather than a missing
         * record -- but only one, or a zone that genuinely has no DNSKEY
         * becomes a loop that runs until the query times out.
         */
        if (slot->tries >= VAL_FAIL_TRIES) {
            /*
             * Say which record could not be had.  "Could not fetch validation
             * material for www.example.com A" names the question the client
             * asked, which is never the thing that actually failed -- the
             * thing that failed is a DNSKEY or DS somewhere up the chain, and
             * without naming it there is nothing to go and look at.
             */
            char nb[ELPIS_MAX_NAME * 4];
            elpis_logf_rl(ELPIS_LOG_WARN, ELPIS_DROP__MAX - 1, __FILE__,
                          __LINE__,
                          "dnssec: no %s for %s after %u attempts",
                          elpis_type_name(type),
                          elpis_name_str(n, nb, sizeof nb), slot->tries);
            elpis_rrset_buf_init(out, n, type, ELPIS_CLASS_IN, 0);
            return 1;
        }
        slot->tries++;
    }

    v->pending = *n;
    v->pending_type = type;
    v->pending_tries++;
    v->waiting = 1;
    v->steps++;

    /*
     * Someone is already fetching exactly this; wait for them instead.
     *
     * A child of ours holds its answer back if it comes with TTL 0, which
     * the cache would drop (val_child_done()).  It starts on the next turn
     * of the loop, never inside elpis_task_child(), so it is marked before
     * it has seen any reply.
     */
    {
        val_inflight_t *f = inflight_find(n, type);
        elpis_task_t *c;

        if (f != NULL && inflight_join(f, t)) {
            t->nchild++;                /* released again by val_resume() */
            return 0;
        }

        f = inflight_new(n, type);
        if (f != NULL && inflight_join(f, t)) {
            f->owner = t;               /* whose child this slot waits on */
            c = elpis_task_child(t, n, type, val_child_done, f);
            if (c != NULL) {
                c->hold_uncached = 1;
                return 0;
            }
            f->hash  = 0;
            f->nwait = 0;
            f->owner = NULL;
        }

        /* Table full, or the child could not be started: the plain way. */
        c = elpis_task_child(t, n, type, val_child_done, NULL);
        if (c == NULL) {
            v->waiting = 0;
            elpis_rrset_buf_init(out, n, type, ELPIS_CLASS_IN, 0);
            return 1;
        }
        c->hold_uncached = 1;
    }
    return 0;
}

static void val_done(elpis_task_t *t, elpis_sec_t sec, int ede)
{
    t->sec = sec;
    if (ede >= 0 && t->ede < 0)
        t->ede = ede;
    if (sec == ELPIS_SEC_SECURE)
        elpis_stat_inc(&t->w->stats.dnssec_secure, 1);
    else if (sec == ELPIS_SEC_INSECURE)
        elpis_stat_inc(&t->w->stats.dnssec_insecure, 1);
    else if (sec == ELPIS_SEC_BOGUS)
        elpis_stat_inc(&t->w->stats.dnssec_bogus, 1);
    elpis_val_free(t);
}

/* ------------------------------------------------------------------ */
/* A key set that is out of date                                       */
/* ------------------------------------------------------------------ */

/* Does `keys` hold a key of this algorithm and tag? */
static int keys_have(const elpis_rrset_buf_t *keys, uint8_t alg, uint16_t tag)
{
    unsigned j;

    for (j = 0; j < keys->count; j++) {
        const uint8_t *k = keys->data + keys->off[j];
        if (keys->len[j] >= 5 && k[3] == alg &&
            elpis_dnskey_tag(k, keys->len[j]) == tag)
            return 1;
    }
    return 0;
}

/* Is some signature on `set` by the zone `keys` belongs to, made with a key
 * that `keys` does not hold? */
static int sig_key_absent(const elpis_rrset_buf_t *set,
                          const elpis_rrset_buf_t *keys)
{
    unsigned i;

    for (i = 0; i < set->sigcount; i++) {
        const uint8_t *sig = set->data + set->off[set->count + i];
        uint16_t siglen = set->len[set->count + i];
        elpis_name_t signer;
        size_t used;

        if (siglen < 19 ||
            elpis_name_parse_nocomp(&signer, sig + 18, siglen - 18u,
                                    &used) != ELPIS_OK)
            continue;
        elpis_name_lower(&signer);
        if (elpis_name_eq(&signer, &keys->name) &&
            !keys_have(keys, sig[2], elpis_get16(sig + 16)))
            return 1;
    }
    return 0;
}

/* Does a DS we can read name a key that `keys` does not hold? */
static int ds_key_absent(const elpis_rrset_buf_t *ds,
                         const elpis_rrset_buf_t *keys)
{
    unsigned i;

    for (i = 0; i < ds->count; i++) {
        const uint8_t *d = ds->data + ds->off[i];
        if (ds->len[i] >= 5 && elpis_digest_supported(d[3]) &&
            !keys_have(keys, d[2], elpis_get16(d)))
            return 1;
    }
    return 0;
}

/*
 * Fetch the DNSKEY set of `keys`' zone again, and walk the chain again from
 * the anchor, because something signed in that zone names a key the cached
 * set does not have.
 *
 * A zone rolling its ZSK publishes the new key and signs with it later, and
 * a resolver that cached the key set before the new key went in is left with
 * signatures by a key it has never seen.  The zone did nothing wrong; the
 * copy here is simply older than the signatures.  This is what happened to
 * outlook.com. on 2026-11-30 -- answers signed by 23993, keys cached as
 * 43591 and 4872 -- and it was SERVFAIL until the old set left the cache,
 * which serve-stale stretched to a day.  1.1.1.1 had the new set and
 * answered.  Signatures by an unknown key are judged again on a fresh set
 * before they are called forged.
 *
 * Once per zone per validation, so a forged answer naming an invented key
 * costs at most one extra lookup per zone.  Not for a set cached less than
 * VAL_REKEY_AGE seconds ago, or one that came with TTL 0, which is as fresh
 * as it gets: asking again would fetch the same keys.  What is fetched is
 * proven against the DS like any other key set; nothing here relaxes a
 * check, it only makes sure the check is made against current keys.
 */
static int rekey_allowed(const val_t *v, const elpis_rrset_buf_t *keys)
{
    uint64_t h;
    unsigned i;

    if (keys->count == 0 || keys->orig_ttl == 0)
        return 0;
    if (keys->ttl > 0 && keys->orig_ttl - keys->ttl < VAL_REKEY_AGE)
        return 0;
    if (v->nrekeyed >= VAL_REKEYS)
        return 0;
    h = inflight_hash(&keys->name, ELPIS_T_DNSKEY);
    for (i = 0; i < v->nrekeyed; i++)
        if (v->rekeyed[i] == h)
            return 0;
    return 1;
}

static int rekey(elpis_task_t *t, val_t *v, const elpis_rrset_buf_t *keys)
{
    char nb[ELPIS_MAX_NAME * 4];

    if (!rekey_allowed(v, keys))
        return 0;
    v->rekeyed[v->nrekeyed++] = inflight_hash(&keys->name, ELPIS_T_DNSKEY);
    elpis_logf_rl(ELPIS_LOG_INFO, ELPIS_DROP__MAX - 1, __FILE__, __LINE__,
                  "dnssec: %s DNSKEY cached here lacks a key it signs with; "
                  "asking for it again",
                  elpis_name_str(&keys->name, nb, sizeof nb));
    elpis_rcache_del(t->w->ctx->rcache, &keys->name, ELPIS_T_DNSKEY,
                     ELPIS_CLASS_IN);
    v->cur      = v->anchor;
    v->walk     = v->anchor;
    v->cut[v->si] = 0;
    v->stage    = VS_ANCHOR_KEYS;
    return 1;
}

/*
 * Say why, for the warning task_finish() logs.  It used to read "bogus answer
 * for outlook.office365.com. A (alg ECDSAP256SHA256)" and nothing more: not
 * which RRset of the chain failed, not what was wrong with it, and the
 * algorithm was only that of the first signature anywhere in the answer.
 * A resolver in production logged bursts of those for Microsoft names whose
 * signatures, fetched again, all verified -- and the log gave nothing to tell
 * why.
 *
 * Only the first reason is kept, since it is the one that settled the
 * verdict, and the buffer is allocated only when a verdict fails.
 */
#define VAL_WHY_MAX 640u

static char *why_buf(elpis_task_t *t)
{
    if (t->val_why != NULL)
        return NULL;                    /* the first reason stands */
    t->val_why = (char *)elpis_malloc(VAL_WHY_MAX);
    if (t->val_why != NULL)
        t->val_why[0] = '\0';
    return t->val_why;
}

static void note_why(elpis_task_t *t, const char *fmt, ...)
{
    char *b = why_buf(t);
    va_list ap;

    if (b == NULL)
        return;
    va_start(ap, fmt);
    vsnprintf(b, VAL_WHY_MAX, fmt, ap);
    va_end(ap);
}

/* An RRset no signature of which checked out against `keys`. */
static void note_why_set(elpis_task_t *t, const val_t *v, const char *lead,
                         const elpis_rrset_buf_t *set,
                         const elpis_rrset_buf_t *keys, int64_t now)
{
    char *b = why_buf(t);
    size_t len;

    if (b == NULL)
        return;
    len = (size_t)snprintf(b, VAL_WHY_MAX, "%s", lead);
    if (len >= VAL_WHY_MAX)
        return;
    len += elpis_rrset_why(&t->w->ctx->conf, set, keys, now, b + len,
                           VAL_WHY_MAX - len);
    if (len + 1u < VAL_WHY_MAX)
        snprintf(b + len, VAL_WHY_MAX - len, "; %u of %u signature checks "
                 "spent", v->verifies, VAL_MAX_VERIFIES);
}

/* A DNSKEY set that none of its DS records vouches for. */
/*
 * A set refused under harden-pq-downgrade.  Described as usual, every
 * signature on it would be listed as failing -- a P-256 signature that
 * verifies included, set aside by the policy and never checked -- or, once
 * the keys are trimmed to the post-quantum ones, as made by a key the zone
 * does not have.  So only the post-quantum signatures are described, and the
 * reason the others did not count goes first.
 */
static void note_why_pq(elpis_task_t *t, const val_t *v, const char *lead,
                        const elpis_rrset_buf_t *set,
                        const elpis_rrset_buf_t *keys, int64_t now)
{
    char l2[288], zb[ELPIS_MAX_NAME * 4];
    elpis_rrset_buf_t *pq;

    if (t->val_why != NULL)
        return;
    snprintf(l2, sizeof l2, "%sthe DS of %s names a post-quantum algorithm, so "
             "only post-quantum signatures count (harden-pq-downgrade) -- ",
             lead, elpis_name_str(&keys->name, zb, sizeof zb));
    pq = (elpis_rrset_buf_t *)elpis_malloc(sizeof *pq);
    if (pq == NULL) {
        note_why_set(t, v, l2, set, keys, now);
        return;
    }
    elpis_rrset_buf_copy(pq, set);
    sigs_pq_only(&t->w->ctx->conf, pq);
    note_why_set(t, v, l2, pq, keys, now);
    elpis_free(pq);
}

static void note_why_dnskey(elpis_task_t *t, const val_t *v,
                            const elpis_rrset_buf_t *keys,
                            const elpis_rrset_buf_t *ds, int64_t now)
{
    char lead[224];
    size_t len = 0;
    unsigned i, j;

    if (t->val_why != NULL)
        return;
    why_add(lead, sizeof lead, &len, "DS says");
    for (i = 0; i < ds->count && i < 4u; i++) {
        const uint8_t *d = ds->data + ds->off[i];
        const char *what = "no key with that tag";
        if (ds->len[i] < 5)
            continue;
        if (!elpis_digest_supported(d[3]))
            what = "digest type not supported";
        else
            for (j = 0; j < keys->count; j++) {
                const uint8_t *k = keys->data + keys->off[j];
                if (keys->len[j] < 5 ||
                    elpis_dnskey_tag(k, keys->len[j]) != elpis_get16(d))
                    continue;
                what = elpis_ds_matches(&keys->name, k, keys->len[j], d,
                                        ds->len[i]) == 1
                     ? "matches" : "digest does not match";
                break;
            }
        why_add(lead, sizeof lead, &len, "%s %u/%s/%u %s", i ? ";" : "",
                elpis_get16(d), elpis_alg_name(d[2]), d[3], what);
    }
    if (ds_wants_pq(&t->w->ctx->conf, ds)) {
        why_add(lead, sizeof lead, &len, " -- ");
        note_why_pq(t, v, lead, keys, keys, now);
        return;
    }
    why_add(lead, sizeof lead, &len, " -- ");
    note_why_set(t, v, lead, keys, keys, now);
}

/* ------------------------------------------------------------------ */
/* RRset grouping                                                      */
/* ------------------------------------------------------------------ */

/*
 * Whether this record's RRset has to carry a signature.
 *
 * Answer data does.  So do the SOA and NSEC/NSEC3 records that prove a
 * negative answer.  Delegation NS records and glue in the authority and
 * additional sections do not: the parent side of a zone cut is unsigned by
 * design, and demanding a signature there would make every referral bogus.
 */
static int set_must_be_signed(const elpis_task_t *t, const elpis_trr_t *rr)
{
    if (rr->type == ELPIS_T_RRSIG || rr->type == ELPIS_T_OPT)
        return 0;
    if (rr->section == (uint8_t)ELPIS_SEC_ANSWER)
        return 1;
    if (rr->section == (uint8_t)ELPIS_SEC_AUTHORITY)
        return rr->type == ELPIS_T_SOA || rr->type == ELPIS_T_NSEC ||
               rr->type == ELPIS_T_NSEC3;
    (void)t;
    return 0;
}

/* Is index `i` the first record of its (owner, type) group? */
static int set_leader(const elpis_task_t *t, unsigned i)
{
    elpis_name_t a, b;
    unsigned j;

    if (elpis_trr_get_name(&t->ans, i, &a) != ELPIS_OK)
        return 0;
    for (j = 0; j < i; j++) {
        if (t->ans.rr[j].type != t->ans.rr[i].type ||
            t->ans.rr[j].klass != t->ans.rr[i].klass)
            continue;
        if (elpis_trr_get_name(&t->ans, j, &b) != ELPIS_OK)
            continue;
        if (elpis_name_eq(&a, &b))
            return 0;
    }
    return 1;
}

/* Gather the RRset led by index `i`, plus the RRSIGs that cover it. */
static int build_set(elpis_task_t *t, unsigned i, elpis_rrset_buf_t *set)
{
    const elpis_trr_t *rr = &t->ans.rr[i];
    elpis_name_t owner, o2;
    unsigned j;

    if (elpis_trr_get_name(&t->ans, i, &owner) != ELPIS_OK)
        return 0;
    elpis_rrset_buf_init(set, &owner, rr->type, rr->klass, rr->ttl);
    set->zone_labels = rr->zone_labels;     /* kept through the write-back */

    /*
     * Two passes: all the data, then all the signatures.  The buffer stores
     * signatures after the records they cover, so an interleaved single pass
     * would drop any data record that came after the first RRSIG.
     */
    for (j = 0; j < t->ans.n; j++) {
        const elpis_trr_t *r2 = &t->ans.rr[j];
        if (r2->klass != rr->klass || r2->type != rr->type)
            continue;
        if (elpis_trr_get_name(&t->ans, j, &o2) != ELPIS_OK)
            continue;
        if (!elpis_name_eq(&o2, &owner))
            continue;
        elpis_rrset_buf_add(set, elpis_trr_rd(&t->ans, j), r2->rdlen);
        if (r2->ttl < set->ttl)
            set->ttl = r2->ttl;
    }
    for (j = 0; j < t->ans.n; j++) {
        const elpis_trr_t *r2 = &t->ans.rr[j];
        if (r2->klass != rr->klass || r2->type != ELPIS_T_RRSIG)
            continue;
        if (r2->rdlen < 19 || elpis_get16(elpis_trr_rd(&t->ans, j)) != rr->type)
            continue;
        if (elpis_trr_get_name(&t->ans, j, &o2) != ELPIS_OK)
            continue;
        if (!elpis_name_eq(&o2, &owner))
            continue;
        elpis_rrset_buf_add_sig(set, elpis_trr_rd(&t->ans, j), r2->rdlen);
    }
    return set->count > 0;
}

/*
 * Write the verdict on the RRset led by `i` back into the RRset cache.  Not
 * for records an authority tailored to one client subnet: the shared cache
 * never held them and must not start now.  And marked as the view from here
 * when that is what the answer was (see ELPIS_RRF_ECS_LOCAL).
 */
static void put_verdict(elpis_task_t *t, unsigned i, elpis_rrset_buf_t *set)
{
    if (t->ans.rr[i].tailored)
        return;
    if (t->ecs_local)
        set->flags |= ELPIS_RRF_ECS_LOCAL;
    elpis_rcache_put_buf(t->w->ctx->rcache, set, t->w->ctx->conf.serve_stale, 0);
}

/*
 * The same for a DS, DNSKEY or denial the chain walk judged.  The cache drops
 * one that came with TTL 0, so the copy this validation holds (val_kept_t)
 * takes the verdict too; otherwise each walk back down from the anchor checked
 * its signatures again.  Only a copy of the very records judged: by now the
 * cache could have another.
 */
static void put_material(elpis_task_t *t, const elpis_rrset_buf_t *set)
{
    val_t *v = (val_t *)t->val;
    unsigned i, n = (unsigned)set->count + set->sigcount;

    elpis_rcache_put_buf(t->w->ctx->rcache, set, t->w->ctx->conf.serve_stale, 0);
    for (i = 0; v != NULL && i < v->nkept; i++) {
        elpis_rrset_buf_t *s = v->kept[i]->set;
        if (s->type != set->type || s->count != set->count ||
            s->sigcount != set->sigcount || s->used != set->used ||
            !elpis_name_eq(&s->name, &set->name) ||
            memcmp(s->len, set->len, n * sizeof set->len[0]) != 0 ||
            memcmp(s->data, set->data, set->used) != 0)
            continue;
        s->sec = set->sec;
    }
}

/*
 * The signer of the RRset led by index `i`, if it has one.  A signature that
 * cannot be this RRset's (elpis_rrsig_fits()) is passed over, so a set with
 * nothing else on it is an unsigned one and is judged as such.  Taken at its
 * word, one naming some unsigned zone made the set insecure instead: any
 * signed name could be forged by adding a junk signature.
 */
static int set_signer(elpis_task_t *t, unsigned i, elpis_name_t *out)
{
    const elpis_trr_t *rr = &t->ans.rr[i];
    elpis_name_t owner, o2;
    unsigned j;

    if (elpis_trr_get_name(&t->ans, i, &owner) != ELPIS_OK)
        return 0;

    for (j = 0; j < t->ans.n; j++) {
        const elpis_trr_t *r2 = &t->ans.rr[j];
        if (r2->type != ELPIS_T_RRSIG || r2->rdlen < 19)
            continue;
        if (elpis_get16(elpis_trr_rd(&t->ans, j)) != rr->type)
            continue;
        if (elpis_trr_get_name(&t->ans, j, &o2) != ELPIS_OK)
            continue;
        if (!elpis_name_eq(&o2, &owner))
            continue;
        if (!elpis_rrsig_fits(&owner, rr->type, elpis_trr_rd(&t->ans, j),
                              r2->rdlen, out))
            continue;
        return 1;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Denial of existence                                                 */
/* ------------------------------------------------------------------ */

/* Does the answer section hold anything at the name the chain ended at? */
static int target_answered(const elpis_task_t *t)
{
    elpis_name_t owner;
    unsigned i;

    if (t->rcode == ELPIS_RC_NXDOMAIN)
        return 0;
    for (i = 0; i < t->ans.n; i++) {
        if (t->ans.rr[i].section != (uint8_t)ELPIS_SEC_ANSWER ||
            t->ans.rr[i].type == ELPIS_T_RRSIG)
            continue;
        if (elpis_trr_get_name(&t->ans, i, &owner) == ELPIS_OK &&
            elpis_name_eq(&owner, &t->qname))
            return 1;
    }
    return 0;
}

/* The SOA of the denial, by index. */
static int denial_soa(const elpis_task_t *t, unsigned *idx)
{
    elpis_name_t owner;
    unsigned i;

    for (i = 0; i < t->ans.n; i++) {
        if (t->ans.rr[i].section != (uint8_t)ELPIS_SEC_AUTHORITY ||
            t->ans.rr[i].type != ELPIS_T_SOA)
            continue;
        if (elpis_trr_get_name(&t->ans, i, &owner) == ELPIS_OK &&
            elpis_name_is_subdomain(&t->qname, &owner)) {
            *idx = i;
            return 1;
        }
    }
    return 0;
}

/*
 * A CNAME, and then a target denied with no SOA.  An unsigned zone may do
 * that, badly, and so does an answer the resolver made up for a server that
 * sends nothing (synth_nodata()).  From a signed zone it is a forgery.  The
 * records at hand are all the CNAME's, so the target needs a walk of its own.
 */
static int denied_bare(const elpis_task_t *t)
{
    unsigned i;
    return t->ans.n > 0 && !target_answered(t) && !denial_soa(t, &i);
}

/*
 * Signatures only prove the NSEC/NSEC3 records are genuine.  Replaying a
 * genuine record from elsewhere in the zone would otherwise turn any name
 * into an NXDOMAIN, so the proof has to be checked against the question.
 *
 * The question is t->qname: after a CNAME, its target.  A CNAME in the answer
 * section used to pass for an answer and end the check, so behind any signed
 * CNAME a target could be denied by an NSEC from elsewhere, or by the rcode
 * alone, and the client got it with AD.
 *
 * A chain crosses zones, and an earlier link may have brought NSEC records of
 * its own (copy_wildcard_proof()).  Only those signed by the zone whose SOA
 * came with the denial are its proof; `zone` is for a denial with no SOA.
 *
 * 0 when the denial is not proven, 1 when it is, ELPIS_NSEC3_OPTOUT_PROOF
 * when it rests on an opt-out span and so may not carry AD.
 */
static int check_denial(elpis_task_t *t, const elpis_name_t *zone)
{
    elpis_name_t apex;
    elpis_denial_rr_t rrs[32];
    unsigned n = 0;
    unsigned i;
    int have_nsec3 = 0, have_nsec = 0;

    if (target_answered(t))
        return 1;                       /* not a negative answer */
    if (denial_soa(t, &i) && set_signer(t, i, &apex))
        zone = &apex;

    for (i = 0; i < t->ans.n; i++) {
        const elpis_trr_t *rr = &t->ans.rr[i];
        elpis_name_t sn;
        if (rr->section != (uint8_t)ELPIS_SEC_AUTHORITY)
            continue;
        if (rr->type != ELPIS_T_NSEC && rr->type != ELPIS_T_NSEC3)
            continue;
        if (!set_signer(t, i, &sn) || !elpis_name_eq(&sn, zone))
            continue;
        if (n >= ELPIS_ARRAY_LEN(rrs))
            break;
        if (elpis_trr_get_name(&t->ans, i, &rrs[n].owner) != ELPIS_OK)
            continue;
        rrs[n].rd    = elpis_trr_rd(&t->ans, i);
        rrs[n].rdlen = rr->rdlen;
        if (rr->type == ELPIS_T_NSEC3) have_nsec3 = 1;
        else                            have_nsec  = 1;
        n++;
    }

    if (n == 0) {
        /*
         * A signed zone must supply a proof.  Without one there is no way to
         * tell an honest empty answer from a suppressed one -- but a cached
         * negative entry legitimately has no NSEC attached, so only insist
         * when hardening is on and the data came off the wire.
         */
        return (t->w->ctx->conf.harden_dnssec_stripped && !t->from_cache) ? 0 : 1;
    }

    if (t->rcode == ELPIS_RC_NXDOMAIN) {
        int r;
        if (have_nsec3 &&
            (r = elpis_nsec3_proves_nxdomain(rrs, n, &t->qname, zone)) != 0)
            return r;
        if (have_nsec && elpis_nsec_proves_nxdomain(rrs, n, &t->qname))
            return 1;
        return 0;
    }
    if (t->qtype == ELPIS_T_DS) {
        int r;
        if (have_nsec3 &&
            (r = elpis_nsec3_proves_no_ds(rrs, n, &t->qname, zone)) != 0)
            return r;
        if (have_nsec && elpis_nsec_proves_no_ds(rrs, n, &t->qname))
            return 1;
        return 0;
    }
    {
        int r;
        if (have_nsec3 &&
            (r = elpis_nsec3_proves_nodata(rrs, n, &t->qname, t->qtype,
                                           zone)) != 0)
            return r;
    }
    if (have_nsec && elpis_nsec_proves_nodata(rrs, n, &t->qname, t->qtype))
        return 1;
    return 0;
}

/* ------------------------------------------------------------------ */
/* The machine                                                         */
/* ------------------------------------------------------------------ */

static void collect_signers(elpis_task_t *t, val_t *v)
{
    unsigned i, j;

    v->nsigners = 0;
    for (i = 0; i < t->ans.n && i < VAL_MAX_SETS; i++) {
        elpis_name_t sn;
        int dup = 0;

        if (!set_must_be_signed(t, &t->ans.rr[i]) || !set_leader(t, i))
            continue;
        if (!set_signer(t, i, &sn))
            continue;
        for (j = 0; j < v->nsigners; j++)
            if (elpis_name_eq(&v->signers[j], &sn)) { dup = 1; break; }
        if (dup || v->nsigners >= VAL_MAX_SIGNERS)
            continue;
        v->signers[v->nsigners++] = sn;
    }
}

/*
 * Which zone served the RRset led by record `i`?
 *
 * For an RRset that arrived with no signature at all, this is the question
 * that separates "the zone is not signed" from "someone stripped the
 * signatures".  Comparing against the other RRsets in the same message cannot
 * answer it: a CNAME crossing a zone cut legitimately puts a signed set and an
 * unsigned set side by side, while a wholly stripped answer has nothing signed
 * left to compare against.
 *
 * The answer has to be exact.  Guessing from the deepest cached delegation is
 * not good enough -- the cache holds the cuts we happen to have walked, so a
 * name in an unsigned zone we have not visited reads as belonging to its
 * signed grandparent, and a legitimate answer gets called forged.  So the
 * resolver stamps each record with the zone that produced it, and a record
 * that carries no stamp is one we decline to judge.
 *
 * Data from a forwarder is stamped with the configured zone -- the root, for
 * "forward-zone: ." -- since that is the delegation it was asked under, though
 * the forwarder may have found it anywhere below.  The stamp only admits the
 * set to judgement: the walk that decides it goes to the record's own name
 * (collect_unsigned_zones), proving each cut on the way through the same
 * forwarder, as a forwarding validator has to.
 */
static int serving_zone(elpis_task_t *t, unsigned i, elpis_name_t *out)
{
    elpis_name_t owner;
    unsigned stamp = t->ans.rr[i].zone_labels;

    if (stamp == 0)
        return 0;
    if (elpis_trr_get_name(&t->ans, i, &owner) != ELPIS_OK)
        return 0;
    if (stamp - 1u > owner.labels)
        return 0;
    return elpis_name_suffix(&owner, stamp - 1u, out) == 0;
}

/* Does this leading record have no signature, in a place that needs one? */
static int set_is_unsigned(elpis_task_t *t, unsigned i)
{
    elpis_name_t sn;
    return set_must_be_signed(t, &t->ans.rr[i]) && set_leader(t, i) &&
           !set_signer(t, i, &sn);
}

/*
 * Record that `zone` has no DS, so it never has to be proven again: on its
 * delegation, and on `proof`, the cached denial that proved it.  A forwarder
 * makes no delegations -- it is asked for the whole tree and answers for all
 * of it -- so under a forward-zone the denial is the only place to keep it.
 * Without that, every new name under an unsigned zone verified the same proof
 * again.  Negative entries are cached unchecked and nothing else gives a DS
 * denial a verdict, so INSECURE on one means exactly this.
 */
static void note_unsigned_zone(elpis_task_t *t, const elpis_name_t *zone,
                               elpis_rrset_buf_t *proof)
{
    elpis_deleg_t d;

    if (proof->sec != (uint8_t)ELPIS_SEC_INSECURE) {
        proof->sec = (uint8_t)ELPIS_SEC_INSECURE;
        put_material(t, proof);
    }

    if (elpis_dcache_get(t->w->ctx->dcache, zone, elpis_cached_now_s(),
                         &d) != ELPIS_OK)
        return;
    if (d.ds_state == ELPIS_DS_ABSENT)
        return;
    d.ds_state = ELPIS_DS_ABSENT;
    elpis_dcache_put(t->w->ctx->dcache, &d, d.ttl, d.pinned);
}

/*
 * What a denial kept in the RRset cache proves about `name`, once its NSEC or
 * NSEC3 records have been verified against the keys of the zone above:
 * PROVES_CUT that it is a delegation with no DS -- the child is unsigned --
 * and PROVES_NXDOMAIN that it does not exist at all.
 */
#define PROVES_CUT      0
#define PROVES_NXDOMAIN 1
static int denial_proves(elpis_task_t *t, val_t *v,
                         const elpis_name_t *name,
                         const elpis_rrset_buf_t *b,
                         const elpis_name_t *zone, int what)
{
    static ELPIS_TLS elpis_rrset_buf_t set;
    static ELPIS_TLS uint8_t pool[8][768];
    elpis_denial_rr_t proof[8];
    elpis_name_t owners[8];
    unsigned nproof = 0;
    unsigned i, j;
    int any_nsec3 = 0, any_nsec = 0;

    for (i = 1; i < b->count && nproof < ELPIS_ARRAY_LEN(proof); i++) {
        const uint8_t *p = b->data + b->off[i];
        uint16_t ty;
        unsigned olen;
        size_t used;
        elpis_name_t owner;

        if (b->len[i] < 4) continue;
        ty   = elpis_get16(p);
        olen = p[2];
        if (ty != ELPIS_T_NSEC && ty != ELPIS_T_NSEC3) continue;
        if (3u + olen >= b->len[i]) continue;
        if (elpis_name_parse_nocomp(&owner, p + 3, olen, &used) != ELPIS_OK) continue;

        elpis_rrset_buf_init(&set, &owner, ty, b->klass, b->ttl);
        elpis_rrset_buf_add(&set, p + 3 + olen, (uint16_t)(b->len[i] - 3u - olen));
        for (j = 1; j < b->count; j++) {
            const uint8_t *q = b->data + b->off[j];
            elpis_name_t o2; unsigned ol2; size_t u2;
            if (b->len[j] < 4 || elpis_get16(q) != ELPIS_T_RRSIG) continue;
            ol2 = q[2];
            if (3u + ol2 >= b->len[j]) continue;
            if (elpis_name_parse_nocomp(&o2, q + 3, ol2, &u2) != ELPIS_OK) continue;
            if (!elpis_name_eq(&o2, &owner)) continue;
            if (b->len[j] - 3u - ol2 < 19u || elpis_get16(q + 3 + ol2) != ty) continue;
            elpis_rrset_buf_add_sig(&set, q + 3 + ol2, (uint16_t)(b->len[j] - 3u - ol2));
        }
        if (set.sigcount == 0)
            continue;
        /* Wall clock, not the cache's monotonic seconds: a signature's
         * validity window is a pair of real dates. */
        if (elpis_rrset_validate(&t->w->ctx->conf, &set, &v->keys,
                                 elpis_wall_s(), NULL, NULL) != ELPIS_OK) {
            if (sig_key_absent(&set, &v->keys))
                v->proof_rekey = 1;     /* see the descent, and rekey() */
            continue;                   /* unverified proves nothing */
        }
        if (set.len[0] > sizeof pool[0]) continue;
        memcpy(pool[nproof], set.data + set.off[0], set.len[0]);
        owners[nproof]      = owner;
        proof[nproof].owner = owners[nproof];
        proof[nproof].rd    = pool[nproof];
        proof[nproof].rdlen = set.len[0];
        if (ty == ELPIS_T_NSEC3) any_nsec3 = 1; else any_nsec = 1;
        nproof++;
    }

    if (nproof == 0)
        return 0;
    {
        /* 0x20 leaves the name mixed case; NSEC3 hashing and NSEC ordering
         * are over the canonical, lowercased form. */
        elpis_name_t qn = *name, zn = *zone;
        elpis_name_lower(&qn);
        elpis_name_lower(&zn);
        if (what == PROVES_NXDOMAIN) {
            if (any_nsec3 &&
                elpis_nsec3_proves_nxdomain(proof, nproof, &qn, &zn))
                return 1;
            if (any_nsec && elpis_nsec_proves_nxdomain(proof, nproof, &qn))
                return 1;
            return 0;
        }
        if (any_nsec3 &&
            elpis_nsec3_proves_insecure_deleg(proof, nproof, &qn, &zn))
            return 1;
        if (any_nsec && elpis_nsec_proves_insecure_deleg(proof, nproof, &qn))
            return 1;
    }
    return 0;
}

/*
 * Is this name at or below a delegation already proven unsigned?
 *
 * Everything under an unsigned cut is insecure, however deep, so the proof
 * only has to be found once per zone.  Asking about the name itself -- as this
 * used to -- found it only for a record at the zone apex: a lookup of
 * test-4f2a.null-addr.com missed, walked from the root, and verified com's
 * NSEC3 proof that null-addr.com has no DS all over again.  That is two P-256
 * signatures, five milliseconds, on every new name under every unsigned zone
 * in com and net -- which is most of the web.
 *
 * Only names below the closest trust anchor count: a zone configured as an
 * anchor of its own is secure whatever its parent says.  Both marks --
 * ELPIS_DS_ABSENT on a delegation, INSECURE on a DS denial -- are set in one
 * place, note_unsigned_zone(), and only on a denial verified against the
 * parent's keys.
 */
static int below_unsigned_cut(elpis_task_t *t, const elpis_name_t *name)
{
    const elpis_name_t *anchor = elpis_ta_closest(t->w->ctx->ta, name);
    elpis_name_t cur = *name;
    uint32_t now = elpis_cached_now_s();
    uint8_t sec, flags;

    if (anchor == NULL)
        return 0;
    while (cur.labels > anchor->labels) {
        if (elpis_dcache_ds_state(t->w->ctx->dcache, &cur, now) ==
            ELPIS_DS_ABSENT)
            return 1;
        if (elpis_rcache_state(t->w->ctx->rcache, &cur, ELPIS_T_DS,
                               ELPIS_CLASS_IN, now, &sec, &flags) == ELPIS_OK &&
            (flags & ELPIS_RRF_NODATA) && sec == (uint8_t)ELPIS_SEC_INSECURE)
            return 1;
        if (elpis_name_parent(&cur, &cur) != 0)
            break;
    }
    return 0;
}

/*
 * Add the zones behind unsigned RRsets to the list of chains to walk.
 *
 * These are not signers -- nothing here signed anything -- but each one still
 * needs the descent, because whether it turns out to be signed is precisely
 * what decides between an insecure answer and a forged one.
 */
static void collect_unsigned_zones(elpis_task_t *t, val_t *v)
{
    unsigned i, j;

    for (i = 0; i < t->ans.n && i < VAL_MAX_SETS; i++) {
        elpis_name_t zone;
        int dup = 0;

        if (!set_is_unsigned(t, i))
            continue;
        if (!serving_zone(t, i, &zone))
            continue;
        /*
         * Walk to the record's own name, not just to the delegation we
         * queried.  The cut can be below that and invisible on the wire: one
         * nameserver authoritative for both a signed parent and an unsigned
         * child answers for the child directly, AA set, no referral --
         * forums.linuxmint.com on ns1.loopiagroup.com.  Safe only because
         * the cut must now be proven.
         */
        if (elpis_trr_get_name(&t->ans, i, &zone) != ELPIS_OK)
            continue;

        /*
         * If the zone is already known to have no DS there is nothing to
         * prove: it is insecure, and so is this RRset.  Settling it here saves
         * an entire chain walk from the trust anchor, which is what made
         * unsigned answers the most expensive kind to validate.  The verdict
         * is written back as classify_unsigned_for_current() does, so a later
         * hit on the RRset cache does not come back here.
         */
        if (below_unsigned_cut(t, &zone)) {
            elpis_rrset_buf_t *set = t->w->rrbuf;
            v->status[i] = SS_INSECURE;
            if (build_set(t, i, set)) {
                set->sec = (uint8_t)ELPIS_SEC_INSECURE;
                put_verdict(t, i, set);
            }
            continue;
        }

        for (j = 0; j < v->nsigners; j++)
            if (elpis_name_eq(&v->signers[j], &zone)) {
                v->probe[j] = 1;    /* also signs here: walk it once, do both */
                dup = 1;
                break;
            }
        if (dup || v->nsigners >= VAL_MAX_SIGNERS)
            continue;
        v->probe[v->nsigners]     = 1;
        v->signers[v->nsigners++] = zone;
    }
}

/*
 * Settle the unsigned RRsets served by the zone we just walked to.
 *
 * Reaching that zone with validated keys means it is signed, so an RRset of
 * its own that carries no signature is an answer somebody tampered with.
 * Falling short of it means the chain went insecure on the way down, which is
 * the ordinary case of a CNAME pointing into an unsigned zone.
 */
static void classify_unsigned_for_current(elpis_task_t *t, val_t *v, int reached)
{
    elpis_worker_t *w = t->w;
    (void)reached;                      /* the cut decides it now */
    elpis_rrset_buf_t *set = w->rrbuf;
    unsigned i;

    for (i = 0; i < t->ans.n && i < VAL_MAX_SETS; i++) {
        elpis_name_t zone;

        if (v->status[i] != SS_UNKNOWN || !set_is_unsigned(t, i))
            continue;
        if (elpis_trr_get_name(&t->ans, i, &zone) != ELPIS_OK ||
            !elpis_name_eq(&zone, &v->signers[v->si]))
            continue;

        /*
         * Unsigned only where an unsigned delegation was proven on the way
         * down.  Anywhere else the record sits in a signed zone and arrived
         * without signatures, which is the attack this exists to catch.
         */
        if (!v->cut[v->si] && w->ctx->conf.harden_dnssec_stripped) {
            char nb[ELPIS_MAX_NAME * 4], cb[ELPIS_MAX_NAME * 4];
            v->status[i] = SS_BOGUS;
            if (t->ede < 0)
                t->ede = ELPIS_EDE_RRSIGS_MISSING;
            note_why(t, "%s %s has no signature, and no unsigned delegation "
                     "was proven between %s and it",
                     elpis_name_str(&zone, nb, sizeof nb),
                     elpis_type_name(t->ans.rr[i].type),
                     elpis_name_str(&v->cur, cb, sizeof cb));
            continue;                   /* never cache a forged verdict */
        }

        v->status[i] = SS_INSECURE;
        /*
         * Record it, for the same reason the signed path records SECURE.
         * These are the RRsets of zones that are not signed at all -- most of
         * the internet -- and leaving them unchecked meant every later hit on
         * them walked the chain from the root again, re-verifying the DS and
         * DNSKEY signature of every zone on the way down.  That is real
         * public-key work, per query, on data whose status was already known.
         */
        if (build_set(t, i, set)) {
            set->sec = (uint8_t)ELPIS_SEC_INSECURE;
            put_verdict(t, i, set);
        }
    }
}

/*
 * Do the NSEC or NSEC3 records in this answer, verified for the zone in hand,
 * show that a wildcard with a parent of `labels` labels may answer for
 * `name`?  0, 1 or ELPIS_NSEC3_OPTOUT_PROOF, as the proofs themselves say.
 */
static int wildcard_proven(elpis_task_t *t, const val_t *v,
                           const elpis_name_t *name, unsigned labels)
{
    const elpis_name_t *zone = &v->signers[v->si];
    elpis_denial_rr_t rrs[32];
    unsigned i, n = 0;
    int have_nsec3 = 0, have_nsec = 0, r;

    for (i = 0; i < t->ans.n && i < VAL_MAX_SETS; i++) {
        const elpis_trr_t *rr = &t->ans.rr[i];
        elpis_name_t sn;

        if ((rr->type != ELPIS_T_NSEC && rr->type != ELPIS_T_NSEC3) ||
            v->status[i] != SS_SECURE)
            continue;
        if (!set_signer(t, i, &sn) || !elpis_name_eq(&sn, zone))
            continue;
        if (n >= ELPIS_ARRAY_LEN(rrs))
            break;
        if (elpis_trr_get_name(&t->ans, i, &rrs[n].owner) != ELPIS_OK)
            continue;
        rrs[n].rd    = elpis_trr_rd(&t->ans, i);
        rrs[n].rdlen = rr->rdlen;
        if (rr->type == ELPIS_T_NSEC3) have_nsec3 = 1;
        else                           have_nsec  = 1;
        n++;
    }
    if (have_nsec3 &&
        (r = elpis_nsec3_proves_wildcard(rrs, n, name, labels, zone)) != 0)
        return r;
    return have_nsec && elpis_nsec_proves_wildcard(rrs, n, name, labels);
}

/*
 * Validate every RRset signed by the zone we currently hold keys for: the
 * NSEC and NSEC3 sets first, since a wildcard's answer rests on them.
 *
 * An RRset expanded from a wildcard is genuine for any name under it, so the
 * signature alone does not say it answers this one.  Nothing asked for the
 * rest, and *.example.com could be replayed over a www.example.com that
 * exists.
 */
static void verify_for_current(elpis_task_t *t, val_t *v)
{
    elpis_worker_t *w = t->w;
    elpis_rrset_buf_t *set = w->rrbuf;
    int64_t now = elpis_wall_s();
    unsigned k, nset = t->ans.n < VAL_MAX_SETS ? t->ans.n : VAL_MAX_SETS;

    for (k = 0; k < 2u * nset; k++) {
        unsigned i = k % nset;
        elpis_name_t sn, wild;
        int ede = -1;
        int rc;

        if (v->status[i] != SS_UNKNOWN)
            continue;
        if (k < nset && t->ans.rr[i].type != ELPIS_T_NSEC &&
            t->ans.rr[i].type != ELPIS_T_NSEC3)
            continue;
        if (!set_must_be_signed(t, &t->ans.rr[i]) || !set_leader(t, i))
            continue;
        if (!set_signer(t, i, &sn) || !elpis_name_eq(&sn, &v->signers[v->si]))
            continue;
        if (!build_set(t, i, set))
            continue;

        wild.len = 0;
        rc = elpis_rrset_validate(&w->ctx->conf, set, &v->keys, now, &wild, &ede);
        if (rc == ELPIS_OK && wild.len != 0 &&
            t->ans.rr[i].cached_sec != (uint8_t)ELPIS_SEC_SECURE) {
            int proof =
                t->ans.rr[i].cached_sec == (uint8_t)ELPIS_SEC_INSECURE
                    ? ELPIS_NSEC3_OPTOUT_PROOF
                    : wildcard_proven(t, v, &set->name, wild.labels - 1u);

            if (proof == 0 && v->want_rekey)
                continue;       /* the proof itself waits for newer keys */
            if (proof == 0 && w->ctx->conf.harden_dnssec_stripped) {
                char nb[ELPIS_MAX_NAME * 4], wb[ELPIS_MAX_NAME * 4];
                v->status[i] = SS_BOGUS;
                if (t->ede < 0)
                    t->ede = ELPIS_EDE_NSEC_MISSING;
                note_why(t, "%s %s came from %s, with no proof that the name "
                         "itself does not exist",
                         elpis_name_str(&set->name, nb, sizeof nb),
                         elpis_type_name(set->type),
                         elpis_name_str(&wild, wb, sizeof wb));
                continue;
            }
            if (proof != 1) {           /* opt-out: RFC 5155 section 9.2 */
                v->status[i] = SS_INSECURE;
                set->sec = (uint8_t)ELPIS_SEC_INSECURE;
                put_verdict(t, i, set);
                continue;
            }
        }
        if (rc == ELPIS_OK) {
            v->status[i] = SS_SECURE;
            /*
             * Write the verdict back into the RRset cache, so a later hit on
             * the same data carries AD without walking the chain again.
             */
            set->sec = (uint8_t)ELPIS_SEC_SECURE;
            put_verdict(t, i, set);
        } else if (rc == ELPIS_EUNSUPPORTED) {
            /* Signed only with keys we will not use: see
             * elpis_rrset_validate().  Unsigned, not forged. */
            v->status[i] = SS_INSECURE;
            set->sec = (uint8_t)ELPIS_SEC_INSECURE;
            put_verdict(t, i, set);
        } else if (sig_key_absent(set, &v->keys) &&
                   rekey_allowed(v, &v->keys)) {
            /* Signed by a key this copy of the set lacks: left unjudged,
             * for VS_VERIFY to fetch the keys again (rekey()). */
            v->want_rekey = 1;
        } else {
            v->status[i] = SS_BOGUS;
            if (t->ede < 0)
                t->ede = (ede >= 0) ? ede : ELPIS_EDE_DNSSEC_BOGUS;
            if (v->pq_only)
                note_why_pq(t, v, "", set, &v->keys, now);
            else
                note_why_set(t, v, "", set, &v->keys, now);
        }
    }
}

/* Everything still signed by this signer is insecure: the chain fell short. */
static void mark_insecure_for_current(elpis_task_t *t, val_t *v)
{
    elpis_worker_t *w = t->w;
    elpis_rrset_buf_t *set = w->rrbuf;
    unsigned i;

    for (i = 0; i < t->ans.n && i < VAL_MAX_SETS; i++) {
        elpis_name_t sn;
        if (v->status[i] != SS_UNKNOWN)
            continue;
        if (!set_must_be_signed(t, &t->ans.rr[i]) || !set_leader(t, i))
            continue;
        if (!set_signer(t, i, &sn) || !elpis_name_eq(&sn, &v->signers[v->si]))
            continue;
        v->status[i] = SS_INSECURE;

        /*
         * Record the verdict, exactly as the secure path does.  Leaving it
         * unchecked meant the answer was re-validated from the trust anchor
         * downwards every time it was served from the RRset cache -- a full
         * chain walk, on data already known to be insecure, for the majority
         * of the internet that is not signed at all.  It cost CPU in
         * proportion to traffic and said nothing in the log.
         */
        if (build_set(t, i, set)) {
            set->sec = (uint8_t)ELPIS_SEC_INSECURE;
            put_verdict(t, i, set);
        }
    }
}

/*
 * The walk ended above this signer with no unsigned delegation proven on the
 * way: there is no such zone, or it is signed and its parent's say-so was
 * kept from us.  Counted insecure, it let a forged record for any signed name
 * through by naming the record's own owner as the signer.  The same question
 * classify_unsigned_for_current() asks of a set with no signature at all.
 */
static void mark_unreached_for_current(elpis_task_t *t, val_t *v)
{
    unsigned i;

    for (i = 0; i < t->ans.n && i < VAL_MAX_SETS; i++) {
        char nb[ELPIS_MAX_NAME * 4], sb[ELPIS_MAX_NAME * 4];
        char cb[ELPIS_MAX_NAME * 4];
        elpis_name_t sn, owner;

        if (v->status[i] != SS_UNKNOWN)
            continue;
        if (!set_must_be_signed(t, &t->ans.rr[i]) || !set_leader(t, i))
            continue;
        if (!set_signer(t, i, &sn) || !elpis_name_eq(&sn, &v->signers[v->si]))
            continue;
        if (elpis_trr_get_name(&t->ans, i, &owner) != ELPIS_OK)
            continue;
        v->status[i] = SS_BOGUS;
        if (t->ede < 0)
            t->ede = ELPIS_EDE_DNSSEC_BOGUS;
        note_why(t, "%s %s is signed by %s, and neither keys nor an unsigned "
                 "delegation were proven for it below %s",
                 elpis_name_str(&owner, nb, sizeof nb),
                 elpis_type_name(t->ans.rr[i].type),
                 elpis_name_str(&sn, sb, sizeof sb),
                 elpis_name_str(&v->cur, cb, sizeof cb));
    }
}

/* At least one RRset needs a verdict, and every one of them has it. */
static int all_settled(elpis_task_t *t, val_t *v)
{
    unsigned i, n = 0;

    for (i = 0; i < t->ans.n && i < VAL_MAX_SETS; i++) {
        if (!set_must_be_signed(t, &t->ans.rr[i]) || !set_leader(t, i))
            continue;
        if (v->status[i] == SS_UNKNOWN)
            return 0;
        n++;
    }
    return n > 0;
}

/*
 * Is the denial at the end of the chain good in itself?  Asked when the
 * answer as a whole is insecure, which it is by its weakest link: an unsigned
 * CNAME says nothing of a target in a signed zone, and its denial, unproven,
 * must not be handed to someone who asks for that target directly.
 */
static int denial_stands(elpis_task_t *t, const val_t *v)
{
    unsigned i;

    if (target_answered(t) || !denial_soa(t, &i) || i >= VAL_MAX_SETS)
        return 0;
    if (v->status[i] == SS_INSECURE)
        return 1;                       /* an unsigned zone: nothing to prove */
    return v->status[i] == SS_SECURE && check_denial(t, &t->qname) != 0;
}

static void tally(elpis_task_t *t, val_t *v)
{
    unsigned i;
    unsigned nsecure = 0, ninsecure = 0, nbogus = 0;

    /*
     * Every RRset has been settled on its own merits by now, including the
     * ones that arrived without a signature: each was traced back to the zone
     * that serves it and judged against whether that zone is signed.  Counting
     * unsigned sets against the signed ones in the same message -- as this
     * used to -- cannot work in either direction.  A CNAME leaving a signed
     * zone for an unsigned one legitimately puts both side by side, and calling
     * that forged took out a large slice of the CDN-hosted internet; while an
     * answer with every signature stripped has nothing signed left to be
     * suspicious of, and calling that merely unsigned let the attack through.
     */
    for (i = 0; i < t->ans.n && i < VAL_MAX_SETS; i++) {
        if (!set_must_be_signed(t, &t->ans.rr[i]) || !set_leader(t, i))
            continue;
        switch (v->status[i]) {
        case SS_SECURE: nsecure++;   break;
        case SS_BOGUS:  nbogus++;    break;
        default:
            /*
             * Either proven insecure, or a set whose serving zone we could not
             * place at all -- and an unplaceable zone is one we cannot claim is
             * signed, so it counts the same way.
             */
            ninsecure++;
            break;
        }
    }

    if (nbogus > 0) {
        val_done(t, ELPIS_SEC_BOGUS,
                 t->ede >= 0 ? t->ede : ELPIS_EDE_DNSSEC_BOGUS);
        return;
    }
    /*
     * Nothing in the answer to judge at all -- no record, not even an SOA --
     * from a zone the walk reached with proven keys.  That zone is signed,
     * and a signed zone that says "nothing here" says it with a signed SOA
     * and an NSEC or NSEC3.  An empty reply was counted insecure, so a forged
     * one denied any name in any signed zone and was believed: the stripped
     * denial RFC 4035 section 5 exists to catch.
     */
    if (nsecure == 0 && ninsecure == 0 && v->keyed) {
        char nb[ELPIS_MAX_NAME * 4];
        note_why(t, "an empty answer, not even an SOA, from signed zone %s",
                 elpis_name_str(&v->signers[0], nb, sizeof nb));
        val_done(t, ELPIS_SEC_BOGUS, ELPIS_EDE_NSEC_MISSING);
        return;
    }
    if (ninsecure > 0 || nsecure == 0) {
        t->denial_ok = denial_stands(t, v) ? 1u : 0u;
        val_done(t, ELPIS_SEC_INSECURE, -1);
        return;
    }

    if (v->bare != 0 &&
        (v->bare_insecure || !t->w->ctx->conf.harden_dnssec_stripped)) {
        val_done(t, ELPIS_SEC_INSECURE, -1);
        return;
    }

    switch (check_denial(t, v->nsigners ? &v->signers[0] : &t->qname)) {
    case 0: {
        char nb[ELPIS_MAX_NAME * 4];
        unsigned nproof = 0;
        for (i = 0; i < t->ans.n; i++)
            if (t->ans.rr[i].section == (uint8_t)ELPIS_SEC_AUTHORITY &&
                (t->ans.rr[i].type == ELPIS_T_NSEC ||
                 t->ans.rr[i].type == ELPIS_T_NSEC3))
                nproof++;
        note_why(t, "%u NSEC/NSEC3 record%s, which do not prove that %s %s %s",
                 nproof, nproof == 1 ? "" : "s",
                 elpis_name_str(&t->qname, nb, sizeof nb),
                 t->rcode == ELPIS_RC_NXDOMAIN ? "(any type)"
                                               : elpis_type_name(t->qtype),
                 t->rcode == ELPIS_RC_NXDOMAIN ? "does not exist"
                                               : "has no such data");
        val_done(t, ELPIS_SEC_BOGUS, ELPIS_EDE_NSEC_MISSING);
        return;
    }
    case ELPIS_NSEC3_OPTOUT_PROOF:
        t->denial_ok = 1;
        val_done(t, ELPIS_SEC_INSECURE, -1);    /* RFC 5155 section 9.2 */
        return;
    default:
        t->denial_ok = 1;
        val_done(t, ELPIS_SEC_SECURE, -1);
    }
}

static void val_step(elpis_task_t *t);

/*
 * Run the machine for `t` with its own signature budget in force.  Only the
 * pointer is put back afterwards: `t` may have finished and been freed by the
 * time val_step() returns.
 */
static void val_run(elpis_task_t *t)
{
    unsigned *saved = g_val_spent;
    val_t *v = (val_t *)t->val;

    if (v == NULL)
        return;
    g_val_spent = &v->verifies;
    val_step(t);
    g_val_spent = saved;
}

static void val_step(elpis_task_t *t)
{
    val_t *v = (val_t *)t->val;
    elpis_worker_t *w = t->w;
    const elpis_conf_t *c = &w->ctx->conf;
    elpis_rrset_buf_t *scratch = w->rrbuf;
    int64_t now = elpis_wall_s();
    int ede = -1;
    unsigned guard = 0;

    if (v == NULL)
        return;

    if (v->steps > VAL_MAX_STEPS) {
        char nb[ELPIS_MAX_NAME * 4], pb[ELPIS_MAX_NAME * 4];
        elpis_logf_rl(ELPIS_LOG_WARN, ELPIS_DROP__MAX - 1, __FILE__, __LINE__,
                      "dnssec: gave up after %u lookups validating %s "
                      "(%u signers, last wanted %s %s)",
                      v->steps, elpis_name_str(&t->orig_qname, nb, sizeof nb),
                      v->nsigners, elpis_type_name(v->pending_type),
                      v->pending.len
                          ? elpis_name_str(&v->pending, pb, sizeof pb)
                          : "nothing");
        note_why(t, "gave up after %u lookups, last wanted %s %s", v->steps,
                 elpis_type_name(v->pending_type),
                 v->pending.len ? pb : "nothing");
        t->val_unavailable = 1;
        val_done(t, ELPIS_SEC_INDETERMINATE, ELPIS_EDE_NOT_READY);
        return;
    }

    while (++guard < 128) {
        switch (v->stage) {

        case VS_START: {
            const elpis_name_t *anchor;

            collect_signers(t, v);
            collect_unsigned_zones(t, v);
            /*
             * Every RRset already has its verdict -- in practice, an unsigned
             * answer from a zone proven unsigned earlier.  The fallback walk
             * below would only re-derive what below_unsigned_cut() just
             * found, public-key work included.
             */
            if (v->nsigners == 0 && all_settled(t, v)) {
                v->stage = VS_TALLY;
                continue;
            }
            if (v->nsigners > 0 && denied_bare(t)) {
                unsigned k;
                for (k = 0; k < v->nsigners; k++)
                    if (elpis_name_eq(&v->signers[k], &t->qname))
                        break;
                if (k == v->nsigners && k < VAL_MAX_SIGNERS)
                    v->signers[v->nsigners++] = t->qname;
                v->bare = k + 1u;       /* no room: never proven insecure */
            }
            if (v->nsigners == 0) {
                /*
                 * Nothing is signed.  Decide between "the zone is unsigned"
                 * and "someone removed the signatures" by walking the chain
                 * for the query name itself.
                 */
                v->signers[0] = t->have_deleg ? t->deleg.zone : t->qname;
                v->nsigners = 1;
            }
            v->si = 0;
            anchor = elpis_ta_closest(w->ctx->ta, &v->signers[0]);
            if (anchor == NULL) {
                val_done(t, ELPIS_SEC_INDETERMINATE, -1);
                return;
            }
            v->anchor = *anchor;
            v->cur    = *anchor;
            v->walk   = *anchor;
            v->stage  = VS_ANCHOR_KEYS;
            continue;
        }

        case VS_ANCHOR_KEYS: {
            int rc;
            if (!val_need(t, &v->cur, ELPIS_T_DNSKEY, &v->keys))
                return;
            v->pq_only = 0;
            if (v->keys.count == 0 || !elpis_name_eq(&v->keys.name, &v->cur)) {
                /*
                 * We could not fetch the trust anchor's DNSKEY set.  That is a
                 * failure to validate, not a detection of tampering: the
                 * client still gets SERVFAIL, but calling it bogus would be a
                 * lie in the logs and in the statistics.
                 */
                char nb[ELPIS_MAX_NAME * 4];
                note_why(t, "no DNSKEY for trust anchor %s",
                         elpis_name_str(&v->cur, nb, sizeof nb));
                t->val_unavailable = 1;
                val_done(t, ELPIS_SEC_INDETERMINATE, ELPIS_EDE_NOT_READY);
                return;
            }
            /*
             * Checked against the anchor once per copy of the key set, not
             * once per validation: the descent below already records its DS
             * and DNSKEY verdicts this way, and the anchor's own keys were
             * the one link still re-verified every time.  The stamp can only
             * come from here -- records are cached unchecked.
             */
            if (v->keys.sec == (uint8_t)ELPIS_SEC_SECURE) {
                rc = ELPIS_OK;
            } else {
                rc = elpis_dnskey_validate_ta(c, w->ctx->ta, &v->keys, now,
                                              &ede);
                if (rc == ELPIS_OK) {
                    v->keys.sec = (uint8_t)ELPIS_SEC_SECURE;
                    put_material(t, &v->keys);
                }
            }
            if (rc == ELPIS_ENOTFOUND) {
                mark_insecure_for_current(t, v);
                if (v->bare == v->si + 1u)
                    v->bare_insecure = 1;
                v->stage = VS_VERIFY;
                continue;
            }
            if (rc != ELPIS_OK) {
                note_why_set(t, v, "trust anchor: ", &v->keys, &v->keys, now);
                val_done(t, ELPIS_SEC_BOGUS, ede);
                return;
            }
            v->stage = VS_DESCEND;
            continue;
        }

        case VS_DESCEND: {
            const elpis_name_t *signer = &v->signers[v->si];
            elpis_name_t next;

            if (v->walk.labels >= signer->labels) {
                v->stage = VS_VERIFY;
                continue;
            }
            if (elpis_name_suffix(signer, v->walk.labels + 1u, &next) != 0) {
                v->stage = VS_VERIFY;
                continue;
            }

            if (!val_need(t, &next, ELPIS_T_DS, scratch))
                return;

            /*
             * An empty result with no denial on it is a lookup that failed,
             * not a zone that has no DS.  They are not the same thing and the
             * difference is the whole security property: treating "I could
             * not fetch it" as "it is not there" walks straight past the zone
             * cut, leaves the zone looking unsigned, and serves whatever
             * arrives -- forged signatures included.  Under load, when DS
             * lookups start timing out, that turns every signed zone insecure
             * at once.  Unknown must fail closed.
             */
            /*
             * A CNAME here, where a DS was asked for: this name is no zone
             * cut -- the parent side of a delegation holds NS, and a CNAME
             * shares its name with nothing -- so walk on with the keys we
             * have.  www.hasil.gov.my is a CNAME to a name delegated below
             * eservices.hasil.gov.my, itself a CNAME to Microsoft's
             * application proxy; the DS lookup for eservices came back as
             * that CNAME, was looked for under DS, never found, and the
             * answer went out SERVFAIL.  Nothing is lost by walking on:
             * data below is still judged against these keys, so a forged
             * CNAME can only turn a signed child's answers bogus, never
             * insecure.
             */
            if (scratch->type == ELPIS_T_CNAME && scratch->count > 0 &&
                elpis_name_eq(&scratch->name, &next)) {
                v->walk = next;
                continue;
            }
            if (scratch->count == 0 &&
                !(scratch->flags & (ELPIS_RRF_NXDOMAIN | ELPIS_RRF_NODATA))) {
                char nb[ELPIS_MAX_NAME * 4];
                note_why(t, "no answer for %s DS",
                         elpis_name_str(&next, nb, sizeof nb));
                t->val_unavailable = 1;
                val_done(t, ELPIS_SEC_INDETERMINATE, ELPIS_EDE_NOT_READY);
                return;
            }

            if ((scratch->flags & (ELPIS_RRF_NXDOMAIN | ELPIS_RRF_NODATA)) ||
                !elpis_name_eq(&scratch->name, &next)) {
                /*
                 * No DS here: either this name is not a zone cut, or it is an
                 * unsigned delegation.  Either way the deepest validated keys
                 * stay what they are; keep walking.
                 *
                 * Remember it on the delegation, though.  Whether a zone is
                 * signed is a fact about the zone, and re-deriving it by
                 * walking from the root -- which is what probing an unsigned
                 * zone does -- is the expensive part of validating the
                 * unsigned majority of the internet.
                 */
                v->proof_rekey = 0;
                if ((scratch->flags & (ELPIS_RRF_NXDOMAIN | ELPIS_RRF_NODATA)) &&
                    denial_proves(t, v, &next, scratch, &v->cur, PROVES_CUT)) {
                    /*
                     * A proven unsigned delegation: NS present, no SOA, no DS,
                     * on an NSEC or NSEC3 verified against the keys of the
                     * zone above.  Everything below is insecure; stop here.
                     */
                    note_unsigned_zone(t, &next, scratch);
                    v->cut[v->si] = 1;
                    v->stage = VS_VERIFY;
                    continue;
                }
                /*
                 * The signed tree proves this name does not exist, and the
                 * data being judged came from a stub-zone or forward-zone
                 * the operator configured: a private namespace -- corp.,
                 * home.arpa., a lab TLD -- which by that proof is no part of
                 * the signed tree, and so can only be insecure.  Before
                 * this, every name under such a zone was SERVFAIL with DNSSEC
                 * on, which it is by default.
                 *
                 * Only on a proof verified against the parent's keys, and
                 * only for a configured zone at or below the name proven
                 * not to exist: "corp." routed and "corp." denied.  Every
                 * name is under "forward-zone: .", and a denial of
                 * nosuchname.com. says nothing about what the operator
                 * routed -- data for x.nosuchname.com. is as forged there as
                 * anywhere.  Anywhere else, data for a name the signed tree
                 * says does not exist is refused as before.
                 */
                if ((scratch->flags & ELPIS_RRF_NXDOMAIN) &&
                    elpis_route_depth(c, &v->signers[v->si]) >=
                        (int)next.labels &&
                    denial_proves(t, v, &next, scratch, &v->cur,
                                  PROVES_NXDOMAIN)) {
                    v->cut[v->si] = 1;
                    v->stage = VS_VERIFY;
                    continue;
                }
                /*
                 * A proof signed by a key the zone's cached set lacks proves
                 * nothing yet, and walking on would take an unsigned child
                 * for a signed one stripped (protection.outlook.com., whose
                 * NSEC in outlook.com. was signed by the key it had just
                 * rolled to).  Fetch the keys and look again.
                 */
                if (v->proof_rekey) {
                    v->proof_rekey = 0;
                    if (rekey(t, v, &v->keys))
                        continue;
                }
                /*
                 * A denial kept from a referral that proves nothing here --
                 * a server that trimmed it, a proof that does not verify.
                 * Walking on would take a real cut for an ordinary name and
                 * call the unsigned child forged.  Drop it and ask the parent
                 * directly, which is what happened before referrals were
                 * kept at all.
                 */
                if (scratch->flags & ELPIS_RRF_REFERRAL) {
                    elpis_rcache_del(w->ctx->rcache, &next, ELPIS_T_DS,
                                     ELPIS_CLASS_IN);
                    continue;
                }
                v->walk = next;
                continue;
            }

            /*
             * Verify the DS against the parent's keys -- once.
             *
             * This descent is walked far more often than it looks: once per
             * signer, once per unsigned zone being probed, and again from the
             * top every time a DS or DNSKEY lookup suspends and resumes.  With
             * nothing recorded, every one of those repeated the public-key
             * work for every zone on the way down, which on a busy resolver
             * became the single largest consumer of CPU in the process --
             * 80% of it, all inside RSA verification of data that had already
             * been proven.  Recording the verdict is what makes the second
             * walk cheap, exactly as it does for the answer itself.
             */
            if (scratch->sec != (uint8_t)ELPIS_SEC_SECURE) {
                if (elpis_rrset_validate(c, scratch, &v->keys, now, NULL,
                                         &ede) != ELPIS_OK) {
                    if (sig_key_absent(scratch, &v->keys) &&
                        rekey(t, v, &v->keys))
                        continue;
                    if (v->pq_only)
                        note_why_pq(t, v, "", scratch, &v->keys, now);
                    else
                        note_why_set(t, v, "", scratch, &v->keys, now);
                    val_done(t, ELPIS_SEC_BOGUS, ede);
                    return;
                }
                scratch->sec = (uint8_t)ELPIS_SEC_SECURE;
                put_material(t, scratch);
            }

            {
                static ELPIS_TLS elpis_rrset_buf_t ds_hold;
                int rc;

                elpis_rrset_buf_copy(&ds_hold, scratch);
                if (!val_need(t, &next, ELPIS_T_DNSKEY, scratch))
                    return;
                if (scratch->count == 0) {
                    /* DS says this zone is signed but its DNSKEY is
                     * unreachable: unverifiable, not forged. */
                    char nb[ELPIS_MAX_NAME * 4];
                    note_why(t, "no answer for %s DNSKEY, which its DS says "
                             "is signed", elpis_name_str(&next, nb, sizeof nb));
                    t->val_unavailable = 1;
                    val_done(t, ELPIS_SEC_INDETERMINATE, ELPIS_EDE_DNSKEY_MISSING);
                    return;
                }
                if (scratch->sec == (uint8_t)ELPIS_SEC_SECURE) {
                    rc = ELPIS_OK;      /* already proven against this DS */
                } else {
                    rc = elpis_dnskey_validate_ds(c, scratch, &ds_hold, now, &ede);
                    if (rc == ELPIS_OK) {
                        scratch->sec = (uint8_t)ELPIS_SEC_SECURE;
                        put_material(t, scratch);
                    }
                }
                if (rc == ELPIS_ENOTFOUND) {
                    mark_insecure_for_current(t, v);
                    if (v->bare == v->si + 1u)
                        v->bare_insecure = 1;
                    v->stage = VS_VERIFY;
                    continue;
                }
                if (rc != ELPIS_OK) {
                    /* A KSK roll: the DS names a key this copy lacks. */
                    if ((ds_key_absent(&ds_hold, scratch) ||
                         sig_key_absent(scratch, scratch)) &&
                        rekey(t, v, scratch))
                        continue;
                    note_why_dnskey(t, v, scratch, &ds_hold, now);
                    val_done(t, ELPIS_SEC_BOGUS, ede);
                    return;
                }
                elpis_rrset_buf_copy(&v->keys, scratch);
                v->pq_only = elpis_dnskey_signers(c, &v->keys, &ds_hold)
                                 ? 1u : 0u;
            }
            v->cur  = next;
            v->walk = next;
            continue;
        }

        case VS_VERIFY: {
            int reached = elpis_name_eq(&v->cur, &v->signers[v->si]);

            if (reached && v->keys.sec == (uint8_t)ELPIS_SEC_SECURE &&
                !v->cut[v->si])
                v->keyed = 1;
            if (reached) {
                verify_for_current(t, v);
                if (v->want_rekey) {
                    v->want_rekey = 0;
                    if (rekey(t, v, &v->keys))
                        continue;
                    verify_for_current(t, v);   /* judged now, as it is */
                }
            } else if (v->cut[v->si] || !c->harden_dnssec_stripped)
                mark_insecure_for_current(t, v);
            else
                mark_unreached_for_current(t, v);
            if (v->probe[v->si])
                classify_unsigned_for_current(t, v, reached);
            if (v->bare == v->si + 1u && v->cut[v->si])
                v->bare_insecure = 1;

            v->si++;
            if (v->si < v->nsigners) {
                const elpis_name_t *anchor =
                    elpis_ta_closest(w->ctx->ta, &v->signers[v->si]);
                if (anchor == NULL) {
                    mark_insecure_for_current(t, v);
                    if (v->bare == v->si + 1u)
                        v->bare_insecure = 1;
                    if (v->probe[v->si])
                        classify_unsigned_for_current(t, v, 0);
                    v->stage = VS_VERIFY;   /* falls through to the next one */
                    continue;
                }
                v->anchor = *anchor;
                v->cur    = *anchor;
                v->walk   = *anchor;
                v->stage  = VS_ANCHOR_KEYS;
                continue;
            }
            v->stage = VS_TALLY;
            continue;
        }

        case VS_TALLY:
            tally(t, v);
            return;

        default:
            val_done(t, ELPIS_SEC_INDETERMINATE, -1);
            return;
        }
    }

    note_why(t, "the validator did not settle in %u steps", guard);
    val_done(t, ELPIS_SEC_BOGUS, ELPIS_EDE_OTHER);
}

int elpis_val_start(elpis_task_t *t)
{
    elpis_worker_t *w = t->w;
    const elpis_conf_t *c = &w->ctx->conf;

    if (!c->dnssec) {
        t->sec = ELPIS_SEC_UNCHECKED;
        return 0;
    }
    /*
     * The chain walk fetches DNSKEY and DS itself and checks them against the
     * anchor, so its own lookups -- child tasks -- must not re-enter the
     * validator.  A client asking for them is another matter: "dig . DNSKEY
     * +dnssec" came back without AD, because nothing ever judged the answer,
     * and the copy the walk had fetched was served out of the message cache
     * with no verdict on it.  Asked for directly, they are validated like any
     * other answer; the walk finds its keys in the cache, just fetched.
     */
    if (((t->qtype == ELPIS_T_DNSKEY || t->qtype == ELPIS_T_DS) &&
         t->depth > 0) ||
        t->qclass != ELPIS_CLASS_IN) {
        t->sec = ELPIS_SEC_UNCHECKED;
        return 0;
    }
    if (t->depth >= ELPIS_MAX_DEPTH - 1u) {
        t->sec = ELPIS_SEC_UNCHECKED;
        return 0;
    }
    if (t->client_cd && t->depth == 0) {
        t->sec = ELPIS_SEC_UNCHECKED;
        return 0;
    }
    /*
     * Priming and TLD warming produce delegation hints, not answers, and
     * validating them at startup would triple the chain lookups and crowd out
     * queries that do have a client.  Client-driven prefetches are different:
     * they replace a cache entry that will be served, so they are validated
     * like any other resolution.
     */
    if (t->warming) {
        t->sec = ELPIS_SEC_UNCHECKED;
        return 0;
    }
    if (t->rcode == ELPIS_RC_SERVFAIL) {
        t->sec = ELPIS_SEC_UNCHECKED;
        return 0;
    }

    if (t->val == NULL) {
        val_t *v = val_alloc();
        if (v == NULL) {
            t->sec = ELPIS_SEC_UNCHECKED;
            return 0;
        }
        t->val = v;
    }

    val_run(t);

    if (t->val != NULL && ((val_t *)t->val)->waiting)
        return 1;                      /* suspended on a child lookup */
    return 0;
}
