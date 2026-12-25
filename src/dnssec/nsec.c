/*
 * nsec.c -- NSEC denial-of-existence proofs (RFC 4035 section 5.4).
 *
 * A signed NSEC record only says "nothing exists between these two names".
 * Turning that into "the name you asked for does not exist" needs two
 * separate proofs -- one covering the name, one covering the wildcard that
 * could otherwise have synthesised it -- and forgetting the second is the
 * classic way a validator ends up trusting a forged NXDOMAIN.
 */
#include "elpis/dnssec.h"
#include "elpis/rdata.h"
#include "elpis/log.h"

static int nsec_next(const elpis_denial_rr_t *r, elpis_name_t *next)
{
    size_t used;
    if (r->rdlen < 1)
        return 0;
    if (elpis_name_parse_nocomp(next, r->rd, r->rdlen, &used) != ELPIS_OK)
        return 0;
    return 1;
}

static const uint8_t *nsec_bitmap(const elpis_denial_rr_t *r, size_t *len)
{
    elpis_name_t next;
    size_t used;

    if (elpis_name_parse_nocomp(&next, r->rd, r->rdlen, &used) != ELPIS_OK)
        return NULL;
    if (used > r->rdlen)
        return NULL;
    *len = r->rdlen - used;
    return r->rd + used;
}

static int bitmap_has(const elpis_denial_rr_t *r, uint16_t type)
{
    size_t blen;
    const uint8_t *bm = nsec_bitmap(r, &blen);
    if (bm == NULL)
        return 0;
    return elpis_bitmap_has(bm, blen, type);
}

/*
 * Names below a delegation, or below a DNAME, are not this zone's to deny.
 * The NSEC there sorts just before all of them and so seems to cover them:
 * the parent's own genuine NSEC at example.se would show that no name under a
 * signed example.se exists.  RFC 6840 section 4.1.
 */
static int hands_off(const elpis_denial_rr_t *r, const elpis_name_t *name)
{
    if (name->labels <= r->owner.labels ||
        !elpis_name_is_subdomain(name, &r->owner))
        return 0;
    return bitmap_has(r, ELPIS_T_DNAME) ||
           (bitmap_has(r, ELPIS_T_NS) && !bitmap_has(r, ELPIS_T_SOA));
}

/*
 * True when `name` falls strictly between the NSEC owner and its next name.
 * The last NSEC in a zone wraps around, so owner >= next means "everything
 * after owner, plus everything before next".
 */
int elpis_nsec_covers(const elpis_denial_rr_t *r, const elpis_name_t *name)
{
    elpis_name_t next;
    int c_owner, c_next;

    if (!nsec_next(r, &next) || hands_off(r, name))
        return 0;

    c_owner = elpis_name_canon_cmp(&r->owner, name);
    c_next  = elpis_name_canon_cmp(name, &next);

    if (elpis_name_canon_cmp(&r->owner, &next) < 0)
        return c_owner < 0 && c_next < 0;
    /* Wrap-around at the end of the zone. */
    return c_owner < 0 || c_next < 0;
}

static int nsec_matches(const elpis_denial_rr_t *r, const elpis_name_t *name)
{
    return elpis_name_eq(&r->owner, name);
}

/*
 * The closest encloser is the longest ancestor of qname that provably exists;
 * with NSEC it is the longest common suffix of qname and a covering NSEC's
 * owner or next name.
 */
static unsigned closest_encloser_labels(const elpis_denial_rr_t *rrs, unsigned n,
                                        const elpis_name_t *qname)
{
    unsigned best = 0;
    unsigned i;

    for (i = 0; i < n; i++) {
        elpis_name_t next;
        unsigned a, b;

        a = elpis_name_common_labels(&rrs[i].owner, qname);
        if (a > best)
            best = a;
        if (nsec_next(&rrs[i], &next)) {
            b = elpis_name_common_labels(&next, qname);
            if (b > best)
                best = b;
        }
    }
    return best;
}

int elpis_nsec_proves_nxdomain(const elpis_denial_rr_t *rrs, unsigned n,
                               const elpis_name_t *qname)
{
    unsigned i;
    int covered = 0;
    int wildcard_denied = 0;
    unsigned ce_labels;
    elpis_name_t ce, wc;

    if (n == 0)
        return 0;

    for (i = 0; i < n; i++) {
        if (nsec_matches(&rrs[i], qname))
            return 0;                   /* the name exists after all */
        if (elpis_nsec_covers(&rrs[i], qname))
            covered = 1;
    }
    if (!covered)
        return 0;

    /* Deny the wildcard that could have covered the name. */
    ce_labels = closest_encloser_labels(rrs, n, qname);
    if (elpis_name_suffix(qname, ce_labels, &ce) != 0)
        return 0;
    if (elpis_name_prepend(&wc, (const uint8_t *)"*", 1, &ce) != ELPIS_OK)
        return 0;

    for (i = 0; i < n; i++) {
        if (nsec_matches(&rrs[i], &wc))
            return 0;                   /* the wildcard exists */
        if (elpis_nsec_covers(&rrs[i], &wc))
            wildcard_denied = 1;
    }
    return wildcard_denied;
}

/* Does this NSEC, at the name that would have answered, rule out qtype? */
static int nsec_denies_type(const elpis_denial_rr_t *r, uint16_t qtype)
{
    if (bitmap_has(r, qtype))
        return 0;
    /*
     * A CNAME at the name would have been followed instead of producing
     * NODATA, so its presence makes the proof invalid.
     */
    if (qtype != ELPIS_T_CNAME && bitmap_has(r, ELPIS_T_CNAME))
        return 0;
    /*
     * An NSEC at a delegation point proves nothing about the child zone's
     * data (RFC 4035 section 5.4, "opt-out"-like case for NS without SOA).
     */
    if (bitmap_has(r, ELPIS_T_NS) && !bitmap_has(r, ELPIS_T_SOA) &&
        qtype != ELPIS_T_DS)
        return 0;
    return 1;
}

int elpis_nsec_proves_nodata(const elpis_denial_rr_t *rrs, unsigned n,
                             const elpis_name_t *qname, uint16_t qtype)
{
    unsigned i, ce_labels;
    int covered = 0;
    elpis_name_t ce, wc;

    for (i = 0; i < n; i++) {
        if (nsec_matches(&rrs[i], qname))
            return nsec_denies_type(&rrs[i], qtype);
    }

    /*
     * No NSEC matches the name itself, which leaves two honest NODATA
     * answers, and this used to accept neither.
     *
     * An empty non-terminal (RFC 4035 section 3.1.3.2): nothing is stored at
     * the name, but names below it exist, so the NSEC that covers it has a
     * next name underneath it.
     *
     * A wildcard NODATA (RFC 4035 section 3.1.3.4): the name does not exist,
     * the wildcard at its closest encloser does, and lacks the type.  One
     * NSEC covers the name, another sits at the wildcard.  tiny-vps.com has
     * a TXT-only *.tiny-vps.com, so every A query under it is answered this
     * way, and Elpis called each of them bogus and answered SERVFAIL.
     */
    for (i = 0; i < n; i++) {
        elpis_name_t next;
        if (!elpis_nsec_covers(&rrs[i], qname))
            continue;
        covered = 1;
        if (nsec_next(&rrs[i], &next) && next.labels > qname->labels &&
            elpis_name_is_subdomain(&next, qname))
            return 1;                   /* the name is an empty non-terminal */
    }
    if (!covered)
        return 0;

    ce_labels = closest_encloser_labels(rrs, n, qname);
    if (ce_labels >= qname->labels)
        return 0;
    if (elpis_name_suffix(qname, ce_labels, &ce) != 0)
        return 0;
    if (elpis_name_prepend(&wc, (const uint8_t *)"*", 1, &ce) != ELPIS_OK)
        return 0;
    for (i = 0; i < n; i++) {
        if (nsec_matches(&rrs[i], &wc))
            return nsec_denies_type(&rrs[i], qtype);
    }
    return 0;
}

/*
 * Is this name an *insecure delegation* -- a zone cut the parent has no DS
 * for?  Stricter than proves_no_ds(), and the difference matters.
 *
 * "No DS here" is true of every ordinary name in a signed zone: www has no DS
 * and neither does an empty non-terminal.  What makes a name a zone cut is NS
 * present without SOA (RFC 4035 section 5.2) -- NS says the parent delegates
 * it, no SOA says we are looking at the parent's side of the cut.  Only then
 * does a missing DS mean the child is unsigned rather than simply that this
 * name is not a cut at all.
 *
 * Without the NS test, a record inside a signed zone whose signatures were
 * stripped is indistinguishable from an unsigned child, and treating one as
 * the other serves the forgery.
 */
int elpis_nsec_proves_insecure_deleg(const elpis_denial_rr_t *rrs, unsigned n,
                                     const elpis_name_t *qname)
{
    unsigned i;

    for (i = 0; i < n; i++) {
        if (!nsec_matches(&rrs[i], qname))
            continue;
        if (bitmap_has(&rrs[i], ELPIS_T_DS))
            return 0;                   /* signed delegation */
        if (bitmap_has(&rrs[i], ELPIS_T_SOA))
            return 0;                   /* the child's apex, not the cut */
        return bitmap_has(&rrs[i], ELPIS_T_NS);
    }
    return 0;                           /* no NSEC for the name: prove nothing */
}

/*
 * One NSEC has to do both halves: cover the name, and show through its two
 * ends that nothing closer to the name than the wildcard's parent exists.
 * An end sharing more labels with the name than that parent has is such a
 * thing -- and an end below the name makes it an empty non-terminal, which
 * exists, and which no wildcard answers for.
 */
int elpis_nsec_proves_wildcard(const elpis_denial_rr_t *rrs, unsigned n,
                               const elpis_name_t *name, unsigned labels)
{
    unsigned i;

    for (i = 0; i < n; i++) {
        elpis_name_t next;
        if (!elpis_nsec_covers(&rrs[i], name) || !nsec_next(&rrs[i], &next))
            continue;
        if (elpis_name_common_labels(&rrs[i].owner, name) <= labels &&
            elpis_name_common_labels(&next, name) <= labels)
            return 1;
    }
    return 0;
}

int elpis_nsec_proves_no_ds(const elpis_denial_rr_t *rrs, unsigned n,
                            const elpis_name_t *qname)
{
    unsigned i;

    for (i = 0; i < n; i++) {
        if (nsec_matches(&rrs[i], qname)) {
            if (bitmap_has(&rrs[i], ELPIS_T_DS))
                return 0;
            /* It must be the parent side of the cut, not the child's apex. */
            if (bitmap_has(&rrs[i], ELPIS_T_SOA))
                return 0;
            return 1;
        }
    }
    /* Or the name does not exist at all, which also means no DS. */
    return elpis_nsec_proves_nxdomain(rrs, n, qname);
}
