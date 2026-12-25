/*
 * elpis/store.h -- the two data caches.
 *
 * mcache  Whole prebuilt responses, keyed by (qname, qtype, qclass, DO|CD).
 *         A hit is answered by writing a 12-byte header, echoing the client's
 *         question verbatim and memcpy'ing one blob, then patching TTLs in
 *         place.  No record is re-encoded and no name is re-compressed.
 *
 *         The trick that makes this safe is that the key fixes the question
 *         length, so every compression pointer inside the blob still aims at
 *         the same offset it did when the blob was built.
 *
 * rcache  Individual RRsets with their RRSIGs.  This is what the resolver and
 *         the validator work on: delegations, DNSKEY/DS chains, CNAME chains.
 */
#ifndef ELPIS_STORE_H
#define ELPIS_STORE_H

#include "elpis/cache.h"
#include "elpis/name.h"
#include "elpis/msg.h"

/* ================================================================== */
/* Message cache                                                       */
/* ================================================================== */

#define ELPIS_MK_DO  0x01u      /* DNSSEC OK was set on the query  */
#define ELPIS_MK_CD  0x02u      /* checking disabled               */

typedef struct {
    const uint8_t *qname;       /* case-folded wire form           */
    uint8_t        qnamelen;
    uint8_t        kflags;
    uint16_t       qtype;
    uint16_t       qclass;
    /*
     * EDNS Client Subnet.  A family of 0 is the entry every client shares;
     * otherwise this is an answer an authority tailored to the subnet
     * ecs.addr/ecs.source (RFC 7871), which only that subnet may be given.
     * SCOPE is not part of the key.
     */
    elpis_ecs_t    ecs;
    /*
     * Lookups only, and only of the shared entry: pass over one learned
     * without a subnet from a server that may tailor its answers.  That is
     * the answer for wherever this resolver is, and a client with a subnet
     * of its own should get one for where it is.
     */
    uint8_t        shared_only;
    uint64_t       hash;        /* filled by elpis_mkey_hash()     */
} elpis_mkey_t;

/* Zero the ECS part of a key: the shared entry. */
ELPIS_INLINE void elpis_mkey_shared(elpis_mkey_t *k)
{
    memset(&k->ecs, 0, sizeof k->ecs);
    k->shared_only = 0;
}

void elpis_mkey_hash(elpis_mkey_t *k);

typedef struct {
    unsigned rcode;
    elpis_sec_t sec;
    uint32_t ttl;               /* seconds remaining               */
    unsigned stale     : 1;     /* served past expiry (RFC 8767)   */
    unsigned truncated : 1;
    unsigned dropped_ar: 1;
    unsigned dropped_ns: 1;
    unsigned want_prefetch : 1; /* nearly expired; refresh it      */
    uint16_t ancount, nscount, arcount;
    uint8_t  ecs_scope;         /* SCOPE the authority gave it     */
} elpis_mserve_t;

elpis_cache_t *elpis_mcache_new(uint64_t bytes, unsigned shards);

/*
 * Assemble a response for `k` into `out`.
 *  id          transaction id to stamp
 *  qname_wire  the client's question name, echoed byte for byte so 0x20
 *              case encoding survives
 *  base_flags  QR/RD/RA and friends; the rcode and AD bit are added here
 *  budget      largest message we may produce (UDP payload size, or 65535)
 *  serve_stale seconds past expiry we are willing to serve
 * Returns ELPIS_OK on a hit, ELPIS_ENOTFOUND on a miss.
 */
int elpis_mcache_serve(elpis_cache_t *c, const elpis_mkey_t *k,
                       uint16_t id, const uint8_t *qname_wire,
                       uint16_t base_flags, size_t budget,
                       uint32_t serve_stale, uint32_t stale_ttl,
                       unsigned prefetch_pct,
                       uint8_t *out, size_t outcap, size_t *outlen,
                       elpis_mserve_t *info);

/*
 * Store a response.  `wire`/`len` is a complete message whose question
 * matches `k`; `qend` is the offset just past the question.  Any OPT record
 * must already have been excluded from the message and from arcount.
 * `ttl_off`/`ttl_val` are the message-relative TTL field offsets recorded by
 * the builder.
 */
/*
 * How a background refresh ended, for elpis_mcache_refresh_outcome().  An
 * NXDOMAIN has to repeat `nx_confirm` times in a row before the cached answer
 * is given up, so one bad reply cannot take a live name down.
 */
#define ELPIS_REFRESH_FAILED    0
#define ELPIS_REFRESH_NXDOMAIN  1
/* Returns 1 when the cached answer was given up and should be re-resolved. */
/* The rcode of the entry held for `k`, or -1 when there is none. */
int elpis_mcache_rcode(elpis_cache_t *c, const elpis_mkey_t *k);

int elpis_mcache_refresh_outcome(elpis_cache_t *c, const elpis_mkey_t *k,
                                 int outcome, unsigned nx_confirm);

/*
 * `ecs_scope` is the SCOPE a tailored answer came back with.  `ecs_local`
 * marks a shared entry as the view from here -- learned without a subnet from
 * a server that may tailor -- which a lookup with shared_only passes over.
 */
int elpis_mcache_store(elpis_cache_t *c, const elpis_mkey_t *k,
                       const uint8_t *wire, size_t len, size_t qend,
                       const uint32_t *ttl_off, const uint32_t *ttl_val,
                       unsigned nttl, size_t ns_off, size_t ar_off,
                       unsigned rcode, uint16_t flags, elpis_sec_t sec,
                       uint32_t ttl, uint32_t max_stale,
                       uint8_t ecs_scope, int ecs_local);

/* ================================================================== */
/* RRset cache                                                         */
/* ================================================================== */

#define ELPIS_RRSET_MAX_RR  96
#define ELPIS_RRSET_BUF     20480

/* A negative marker: "this name does not exist" (RFC 8020 NXDOMAIN cut). */
#define ELPIS_T_NXNAME      0    /* type 0 is reserved, so it is free here */

typedef struct {
    elpis_name_t name;
    uint16_t     type;
    uint16_t     klass;
    uint32_t     ttl;          /* seconds remaining at lookup time */
    uint32_t     orig_ttl;
    uint8_t      sec;          /* elpis_sec_t                      */
    uint8_t      count;        /* data records                     */
    uint8_t      sigcount;     /* RRSIGs following the data        */
    uint8_t      flags;
    /*
     * The zone that served this RRset, as ELPIS_ZONE_STAMP() makes it, or 0
     * when unknown -- the same stamp elpis_trr_t carries, kept here so a
     * cached RRset can be judged as fairly as the copy that came off the wire.
     */
    uint8_t      zone_labels;
    uint16_t     len[ELPIS_RRSET_MAX_RR];
    uint32_t     off[ELPIS_RRSET_MAX_RR];
    uint32_t     used;
    uint8_t      data[ELPIS_RRSET_BUF];
} elpis_rrset_buf_t;

#define ELPIS_RRF_WILDCARD 0x01u   /* answer was synthesised from a wildcard */
#define ELPIS_RRF_GLUE     0x02u   /* learned from a delegation's additional */
#define ELPIS_RRF_AUTH     0x04u   /* came from an authoritative answer      */
/*
 * Negative entries.  The single stored "record" is the proving SOA, encoded
 * as: uint8_t owner_len, owner wire, then the SOA rdata.  Keeping the SOA
 * with the marker means a cached NXDOMAIN can be replayed with its own
 * authority section instead of an empty one.
 */
#define ELPIS_RRF_NXDOMAIN 0x08u
#define ELPIS_RRF_NODATA   0x10u
/*
 * A DS denial taken from a signed referral instead of asked for.  The proof
 * is the NSEC or NSEC3 a DS query would have returned, but a referral carries
 * no SOA, so slot 0 is a one-byte placeholder: the validator may use it, and
 * a client is never answered from it.
 */
#define ELPIS_RRF_REFERRAL 0x20u
/*
 * Learned, for want of a client subnet, from a server that would have been
 * sent one (EDNS Client Subnet): the answer for wherever this resolver is.
 * A resolution with a subnet of its own passes over it.  Tailored answers
 * never come here at all.
 */
#define ELPIS_RRF_ECS_LOCAL 0x40u
/*
 * A denial that was validated, on its own account, for a resolution that did
 * not set CD.  Without it only a client that set CD is answered from it.  A
 * flag and not a verdict in `sec`: INSECURE on a DS denial already means a
 * proven unsigned cut (note_unsigned_zone() in dnssec.c), and the proof is
 * not replayed, so no answer from here carries AD anyway.
 */
#define ELPIS_RRF_JUDGED 0x80u

elpis_cache_t *elpis_rcache_new(uint64_t bytes, unsigned shards);

int elpis_rcache_get(elpis_cache_t *c, const elpis_name_t *name,
                     uint16_t type, uint16_t klass, uint32_t now,
                     uint32_t serve_stale, elpis_rrset_buf_t *out);

int elpis_rcache_put(elpis_cache_t *c, const elpis_name_t *name,
                     uint16_t type, uint16_t klass, uint32_t ttl,
                     elpis_sec_t sec, uint8_t flags,
                     const uint8_t *const *rd, const uint16_t *rdlen,
                     unsigned count,
                     const uint8_t *const *sig, const uint16_t *siglen,
                     unsigned sigcount, uint32_t max_stale, int pinned);

/* Convenience: store straight from an elpis_rrset_buf_t. */
int elpis_rcache_put_buf(elpis_cache_t *c, const elpis_rrset_buf_t *b,
                         uint32_t max_stale, int pinned);

int elpis_rcache_del(elpis_cache_t *c, const elpis_name_t *name,
                     uint16_t type, uint16_t klass);

/*
 * Just the verdict and flags of a live entry, stale ones not counted, without
 * copying its records out: ELPIS_OK with *sec and *flags set, or
 * ELPIS_ENOTFOUND.  For a question asked of every label of every unsigned
 * answer, where elpis_rcache_get() would copy out a whole denial proof to
 * read two bytes of it.
 */
int elpis_rcache_state(elpis_cache_t *c, const elpis_name_t *name,
                       uint16_t type, uint16_t klass, uint32_t now,
                       uint8_t *sec, uint8_t *flags);

/* Helpers for assembling an elpis_rrset_buf_t. */
void elpis_rrset_buf_init(elpis_rrset_buf_t *b, const elpis_name_t *name,
                          uint16_t type, uint16_t klass, uint32_t ttl);
int  elpis_rrset_buf_add(elpis_rrset_buf_t *b, const uint8_t *rd, uint16_t len);

/*
 * Copy only the part of the buffer that holds anything.
 *
 * The struct carries a 20 KiB data area so that the largest RRset that can
 * exist fits, and plain assignment copies all of it however little is in use.
 * A DS is about a hundred bytes; copying twenty thousand to move it was the
 * single largest consumer of CPU in the validator, which does this for every
 * zone of every chain walk.
 */
void elpis_rrset_buf_copy(elpis_rrset_buf_t *dst, const elpis_rrset_buf_t *src);
int  elpis_rrset_buf_add_sig(elpis_rrset_buf_t *b, const uint8_t *rd, uint16_t len);
ELPIS_INLINE const uint8_t *elpis_rrset_rd(const elpis_rrset_buf_t *b, unsigned i)
{
    return b->data + b->off[i];
}

#endif /* ELPIS_STORE_H */
