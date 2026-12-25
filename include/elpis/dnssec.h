/*
 * elpis/dnssec.h -- validation.
 */
#ifndef ELPIS_DNSSEC_H
#define ELPIS_DNSSEC_H

#include "elpis/name.h"
#include "elpis/store.h"
#include "elpis/conf.h"

/* ---- trust anchors ------------------------------------------------ */
typedef struct {
    elpis_name_t name;
    uint16_t     keytag;
    uint8_t      alg;
    uint8_t      digest_type;
    uint8_t      digest[64];
    uint8_t      digest_len;
} elpis_ta_t;

struct elpis_ta_store {
    elpis_ta_t *ta;
    unsigned    n, cap;
};

/* C99 forbids repeating a typedef; both headers need this name. */
#ifndef ELPIS_TA_STORE_TYPEDEF
#define ELPIS_TA_STORE_TYPEDEF
typedef struct elpis_ta_store elpis_ta_store_t;
#endif

elpis_ta_store_t *elpis_ta_new(void);
void elpis_ta_free(elpis_ta_store_t *s);
/* Load the built-in IANA root anchors. */
int  elpis_ta_add_builtin(elpis_ta_store_t *s);
/* Parse a file of "name IN DS tag alg digest-type hex" / DNSKEY lines. */
int  elpis_ta_load_file(elpis_ta_store_t *s, const char *path);
/* Deepest anchor at or above `name`; NULL when there is none. */
const elpis_name_t *elpis_ta_closest(const elpis_ta_store_t *s,
                                     const elpis_name_t *name);
unsigned elpis_ta_for(const elpis_ta_store_t *s, const elpis_name_t *zone,
                      const elpis_ta_t **out, unsigned max);

/* ---- primitives --------------------------------------------------- */
/* RFC 4034 appendix B. */
uint16_t elpis_dnskey_tag(const uint8_t *rdata, size_t len);
/* Map a DNSSEC algorithm number to the hash it signs with. */
int  elpis_alg_hash(const elpis_conf_t *c, uint8_t alg);
int  elpis_alg_supported(const elpis_conf_t *c, uint8_t alg);
int  elpis_digest_supported(uint8_t digest_type);

/* DS(child DNSKEY) == ds rdata? */
int  elpis_ds_matches(const elpis_name_t *owner,
                      const uint8_t *dnskey, size_t keylen,
                      const uint8_t *ds, size_t dslen);

/*
 * Verify one RRset against one RRSIG and one DNSKEY.  `rd`/`rdlen` are the
 * canonical (decompressed) rdata of each record, already owned by the caller.
 * Returns ELPIS_OK, ELPIS_EBOGUS, or ELPIS_ENOTFOUND when the signature does
 * not apply to this key at all.
 */
int elpis_rrsig_verify(const elpis_conf_t *conf,
                       const elpis_name_t *owner, uint16_t type, uint16_t klass,
                       const uint8_t *const *rd, const uint16_t *rdlen,
                       unsigned count,
                       const uint8_t *sig, size_t siglen,
                       const uint8_t *key, size_t keylen,
                       int64_t now, int *ede);

/* Verify an RRset against every key in a DNSKEY RRset. */
/* Signature verifications done on the calling thread since the last call,
 * which zeroes the count.  The worker folds it into its statistics. */
uint64_t elpis_dnssec_take_verifies(void);
/* Give back what the validator kept for this thread: its signing buffer and
 * its pool of validation states.  Called by a worker as it finishes. */
void elpis_dnssec_thread_done(void);

/*
 * Returns ELPIS_OK when a signature verified; ELPIS_ENOTFOUND when the set has
 * no signature; ELPIS_EUNSUPPORTED when every signature is by a key this build
 * will not use (an RSA modulus outside ELPIS_RSA_MIN_BITS..MAX_BITS) and so is
 * every key in `keys` that could sign data, which the caller treats as an
 * unsigned zone, as RFC 4035 section 5.2 does an unsupported algorithm;
 * ELPIS_EBOGUS otherwise.
 */
/*
 * May this RRSIG speak for (owner, type) at all?  Its signer must be the
 * owner or an ancestor of it, and its Labels field may not reach above the
 * signer's zone: RFC 4035 section 5.3.1 says the first, and nothing says the
 * second.  An NSEC or NSEC3 may not be a wildcard expansion either.  Whatever
 * fails this is no signature of this RRset, whoever's key made it.  `signer`
 * may be NULL; it is folded.
 */
int elpis_rrsig_fits(const elpis_name_t *owner, uint16_t type,
                     const uint8_t *sig, size_t siglen, elpis_name_t *signer);

/* Do `labels`, from an RRSIG, say that `owner` was expanded from a wildcard?
 * Not for the wildcard itself: Labels leaves out a leading "*". */
int elpis_labels_expand(const elpis_name_t *owner, unsigned labels);
/* The same of an RRset, by any signature on it. */
int elpis_rrset_expanded(const elpis_rrset_buf_t *set);

/*
 * `keys` are one zone's, and only signatures naming that zone count.
 * `wildcard_out`, when not NULL, gets the wildcard the set was expanded from,
 * or length 0.  An expansion still needs proof that the name itself does not
 * exist: elpis_nsec_proves_wildcard() and its NSEC3 twin.
 */
int elpis_rrset_validate(const elpis_conf_t *conf,
                         const elpis_rrset_buf_t *set,
                         const elpis_rrset_buf_t *keys,
                         int64_t now, elpis_name_t *wildcard_out, int *ede);

/*
 * 1 when `set` carries signatures and not one of them is inside its validity
 * window at `now`, signature-clock-skew allowed: nothing in it can validate
 * any more.  For a denial as the RRset cache keeps it (NXDOMAIN or NODATA),
 * the signatures kept with its proof.  Dates only, nothing is verified; 0
 * for a set with no signatures at all.
 */
int elpis_rrset_sigs_lapsed(const elpis_conf_t *conf,
                            const elpis_rrset_buf_t *set, int64_t now);

/* Validate a DNSKEY RRset against a DS RRset (or trust anchors). */
int elpis_dnskey_validate_ds(const elpis_conf_t *conf,
                             const elpis_rrset_buf_t *keys,
                             const elpis_rrset_buf_t *ds,
                             int64_t now, int *ede);
int elpis_dnskey_validate_ta(const elpis_conf_t *conf,
                             const elpis_ta_store_t *store,
                             const elpis_rrset_buf_t *keys,
                             int64_t now, int *ede);

/*
 * The keys of a DNSKEY set, already authenticated against `ds`, that may sign
 * for the zone.  With harden-pq-downgrade on and a post-quantum algorithm in
 * the DS, only the post-quantum keys: the set is trimmed in place and 1 is
 * returned.  Otherwise 0, and the set is left as it is.
 */
int elpis_dnskey_signers(const elpis_conf_t *conf, elpis_rrset_buf_t *keys,
                         const elpis_rrset_buf_t *ds);

/*
 * RFC 8509: what a root key sentinel name asks of the root anchors in
 * `ta`.  0 when the leftmost label of `qname` is no sentinel, 1 when the
 * answer goes out as it is, -1 when it must be SERVFAIL with nothing in it.
 */
int elpis_root_sentinel(const elpis_ta_store_t *ta, const elpis_name_t *qname);

/*
 * Why no signature over `set` checks out against `keys`, as one line of text
 * for a log: the RRset, then for each signature its key tag, algorithm,
 * signer and what stopped it -- no key with that tag, a key that may not
 * sign, a date outside its validity window, or a signature that failed the
 * check -- and last the tags the key set does hold.  It only looks: no
 * signature is verified, so it costs nothing against the KeyTrap budget.
 * Returns the length written, always NUL-terminated when cap > 0.
 */
size_t elpis_rrset_why(const elpis_conf_t *conf,
                       const elpis_rrset_buf_t *set,
                       const elpis_rrset_buf_t *keys,
                       int64_t now, char *out, size_t cap);

/* ---- denial of existence ------------------------------------------ */
/*
 * The proof records, already decompressed.  Passing a flat array keeps the
 * NSEC and NSEC3 logic independent of how the caller stores records.
 */
typedef struct {
    elpis_name_t   owner;
    const uint8_t *rd;
    uint16_t       rdlen;
} elpis_denial_rr_t;

/* NSEC (nsec.c) */
int elpis_nsec_covers(const elpis_denial_rr_t *r, const elpis_name_t *name);
int elpis_nsec_proves_nxdomain(const elpis_denial_rr_t *rrs, unsigned n,
                               const elpis_name_t *qname);
int elpis_nsec_proves_nodata(const elpis_denial_rr_t *rrs, unsigned n,
                             const elpis_name_t *qname, uint16_t qtype);
/* Proves the name is a zone cut the parent has no DS for: NS present, SOA
 * absent, DS absent -- or, for NSEC3, covered by an opt-out span. */
int elpis_nsec_proves_insecure_deleg(const elpis_denial_rr_t *rrs, unsigned n,
                                     const elpis_name_t *qname);
int elpis_nsec3_proves_insecure_deleg(const elpis_denial_rr_t *rrs, unsigned n,
                                      const elpis_name_t *qname,
                                      const elpis_name_t *zone);

/* That a wildcard whose parent has `labels` labels was right to answer for
 * `name`: the name does not exist, nor anything closer to it than that
 * parent (RFC 4035 section 5.3.4). */
int elpis_nsec_proves_wildcard(const elpis_denial_rr_t *rrs, unsigned n,
                               const elpis_name_t *name, unsigned labels);

int elpis_nsec_proves_no_ds(const elpis_denial_rr_t *rrs, unsigned n,
                            const elpis_name_t *qname);

/* NSEC3 (nsec3.c) */
int elpis_nsec3_hash(const elpis_name_t *name, const uint8_t *salt,
                     uint8_t saltlen, uint16_t iterations, uint8_t alg,
                     uint8_t *out, size_t *outlen);
/*
 * The NSEC3 proofs return 0 when nothing is proven, 1 when it is, and
 * ELPIS_NSEC3_OPTOUT_PROOF when it is proven only through an opt-out span:
 * the name is shown absent from the signed part of the zone, but an unsigned
 * delegation the zone chose not to sign over may be there all the same.
 * RFC 5155 section 9.2: an answer resting on such a proof MUST NOT carry AD.
 * Both are true, so callers asking only "proven?" need not care.
 */
#define ELPIS_NSEC3_OPTOUT_PROOF 2
int elpis_nsec3_proves_nxdomain(const elpis_denial_rr_t *rrs, unsigned n,
                                const elpis_name_t *qname,
                                const elpis_name_t *zone);
int elpis_nsec3_proves_nodata(const elpis_denial_rr_t *rrs, unsigned n,
                              const elpis_name_t *qname, uint16_t qtype,
                              const elpis_name_t *zone);
int elpis_nsec3_proves_no_ds(const elpis_denial_rr_t *rrs, unsigned n,
                             const elpis_name_t *qname,
                             const elpis_name_t *zone);
/* As elpis_nsec_proves_wildcard() (RFC 5155 section 8.8).  An iteration count
 * over the limit below counts as an opt-out proof: insecure, not refused. */
int elpis_nsec3_proves_wildcard(const elpis_denial_rr_t *rrs, unsigned n,
                                const elpis_name_t *name, unsigned labels,
                                const elpis_name_t *zone);
/* Largest iteration count we are willing to compute (RFC 9276). */
#define ELPIS_NSEC3_MAX_ITER 100

/* Base32hex, as NSEC3 owner names use it. */
int elpis_base32hex_encode(const uint8_t *in, size_t n, char *out, size_t cap);
int elpis_base32hex_decode(const char *in, size_t n, uint8_t *out, size_t cap,
                           size_t *outlen);

#endif /* ELPIS_DNSSEC_H */
