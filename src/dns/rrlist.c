/*
 * rrlist.c -- record accumulator.
 */
#include "elpis/rrlist.h"
#include "elpis/rdata.h"
#include "elpis/util.h"
#include "elpis/simd.h"

#define RRLIST_RR_MIN   16
#define RRLIST_POOL_MIN 512
#define RRLIST_RR_MAX   512
#define RRLIST_POOL_MAX (256u * 1024u)

void elpis_rrlist_init(elpis_rrlist_t *l)
{
    memset(l, 0, sizeof *l);
}

void elpis_rrlist_clear(elpis_rrlist_t *l)
{
    l->n = 0;
    l->plen = 0;
    l->zone_labels = 0;
    l->tailored = 0;
    l->cached_sec = 0;
}

void elpis_rrlist_free(elpis_rrlist_t *l)
{
    elpis_free(l->rr);
    elpis_free(l->pool);
    memset(l, 0, sizeof *l);
}

static int pool_reserve(elpis_rrlist_t *l, uint32_t need)
{
    uint32_t want;
    uint8_t *p;

    if (l->plen + need <= l->pcap)
        return ELPIS_OK;
    want = l->pcap ? l->pcap : RRLIST_POOL_MIN;
    while (want < l->plen + need) {
        if (want >= RRLIST_POOL_MAX)
            return ELPIS_ENOMEM;
        want *= 2u;
    }
    p = (uint8_t *)elpis_realloc(l->pool, want);
    if (p == NULL)
        return ELPIS_ENOMEM;
    l->pool = p;
    l->pcap = want;
    return ELPIS_OK;
}

int elpis_rrlist_add(elpis_rrlist_t *l, elpis_section_t sec,
                     const elpis_name_t *name, uint16_t type, uint16_t klass,
                     uint32_t ttl, const uint8_t *rd, uint16_t rdlen)
{
    elpis_trr_t *e;

    if (l->n >= RRLIST_RR_MAX)
        return ELPIS_ENOMEM;
    if (l->n == l->cap) {
        unsigned want = l->cap ? l->cap * 2u : RRLIST_RR_MIN;
        elpis_trr_t *nr = (elpis_trr_t *)elpis_realloc(l->rr, want * sizeof *nr);
        if (nr == NULL)
            return ELPIS_ENOMEM;
        l->rr = nr;
        l->cap = want;
    }
    if (pool_reserve(l, (uint32_t)name->len + rdlen) != ELPIS_OK)
        return ELPIS_ENOMEM;

    e = &l->rr[l->n];
    e->nameoff = l->plen;
    e->namelen = name->len;
    memcpy(l->pool + l->plen, name->d, name->len);
    l->plen += name->len;

    e->rdoff = l->plen;
    e->rdlen = rdlen;
    if (rdlen) {
        memcpy(l->pool + l->plen, rd, rdlen);
        l->plen += rdlen;
    }

    e->type    = type;
    e->klass   = klass;
    e->ttl     = ttl;
    e->section = (uint8_t)sec;
    /*
     * The stamp applies to exactly one record and then clears itself.  Only
     * the caller that knows which zone served the record -- the one taking it
     * off the wire, or a cache replay carrying the stamp recorded then -- may
     * set it; DNS64 synthesis and local data must leave the record marked
     * unknown rather than silently inherit whatever the previous hop set.
     * Consuming it here makes that the default.
     */
    e->zone_labels = l->zone_labels;
    l->zone_labels = 0;
    e->tailored = l->tailored;
    l->tailored = 0;
    e->cached_sec = l->cached_sec;
    l->cached_sec = 0;
    l->n++;
    return ELPIS_OK;
}

int elpis_rrlist_has(const elpis_rrlist_t *l, const elpis_name_t *name,
                     uint16_t type, const uint8_t *rd, uint16_t rdlen)
{
    unsigned i;
    for (i = 0; i < l->n; i++) {
        if (l->rr[i].type != type || l->rr[i].rdlen != rdlen)
            continue;
        if (l->rr[i].namelen != name->len)
            continue;
        if (!elpis_eq_ci(l->pool + l->rr[i].nameoff, name->d, name->len))
            continue;
        if (memcmp(l->pool + l->rr[i].rdoff, rd, rdlen) == 0)
            return 1;
    }
    return 0;
}

uint32_t elpis_rrlist_min_ttl(const elpis_rrlist_t *l, uint32_t dflt)
{
    uint32_t m = 0xFFFFFFFFu;
    unsigned i;
    if (l->n == 0)
        return dflt;
    for (i = 0; i < l->n; i++)
        if (l->rr[i].ttl < m)
            m = l->rr[i].ttl;
    return m;
}

/* Is record i owned by exactly `n`?  Owners in the pool are case-folded. */
static int owned_by(const elpis_rrlist_t *l, unsigned i, const elpis_name_t *n)
{
    return l->rr[i].namelen == n->len &&
           elpis_eq_ci(l->pool + l->rr[i].nameoff, n->d, n->len);
}

/* A DNAME, or a signature over one: what synthesises the CNAME below it. */
static int is_dname_rr(const elpis_rrlist_t *l, unsigned i)
{
    const uint8_t *rd = l->pool + l->rr[i].rdoff;
    if (l->rr[i].type == ELPIS_T_DNAME)
        return 1;
    return l->rr[i].type == ELPIS_T_RRSIG && l->rr[i].rdlen >= 2 &&
           (uint16_t)((rd[0] << 8) | rd[1]) == ELPIS_T_DNAME;
}

/*
 * The answer is gathered in the order things were learned, not the order of
 * the chain.  A server that answers a CNAME with the rest of the chain behind
 * it has every record taken off that reply -- the final A among them -- and
 * the restart at the target then adds the remaining links from the cache,
 * leaving the A in the middle:
 *
 *   apis.roblox.com            CNAME titanium.roblox.com
 *   edge-term4-sin2.roblox.com A     128.116.97.3
 *   titanium.roblox.com        CNAME edge-term4.roblox.com
 *   edge-term4.roblox.com      CNAME edge-term4-sin2.roblox.com
 *
 * Roblox's servers send that chain in order; every Elpis resolver sent it like
 * this (2.7.1, December 2026).  A stub that reads the chain from the top, as
 * Android's does, has not reached edge-term4-sin2 when it meets the A, skips
 * it, and ends with no address: the Roblox app said "Connection Error" on
 * every Elpis resolver and worked through 1.1.1.1.
 */
int elpis_rrlist_chain_order(elpis_rrlist_t *l, const elpis_name_t *qname)
{
    uint16_t slot[RRLIST_RR_MAX], order[RRLIST_RR_MAX];
    uint8_t taken[RRLIST_RR_MAX];
    elpis_trr_t *tmp;
    elpis_name_t cur;
    unsigned na = 0, no = 0, i, k, hop;

    for (i = 0; i < l->n; i++)
        if (l->rr[i].section == (uint8_t)ELPIS_SEC_ANSWER)
            slot[na++] = (uint16_t)i;
    if (na < 2)
        return ELPIS_OK;
    memset(taken, 0, na);

    cur = *qname;
    elpis_name_lower(&cur);
    /* Each hop places at least one record, so na hops is the most a chain
     * can take -- and the bound that ends a CNAME loop. */
    for (hop = 0; hop < na; hop++) {
        int have_next = 0, placed = 0;
        elpis_name_t next;

        /* RFC 6672 section 3.4.1: the DNAME, then the CNAME it implies. */
        for (k = 0; k < na; k++) {
            elpis_name_t owner;
            if (taken[k] || !is_dname_rr(l, slot[k]))
                continue;
            if (elpis_trr_get_name(l, slot[k], &owner) != ELPIS_OK)
                continue;
            elpis_name_lower(&owner);
            if (!elpis_name_eq(&owner, &cur) &&
                elpis_name_is_subdomain(&cur, &owner)) {
                taken[k] = 1;
                order[no++] = (uint16_t)k;
            }
        }
        for (k = 0; k < na; k++) {
            unsigned j = slot[k];
            if (taken[k] || is_dname_rr(l, j) || !owned_by(l, j, &cur))
                continue;
            taken[k] = 1;
            order[no++] = (uint16_t)k;
            placed = 1;
            if (l->rr[j].type == ELPIS_T_CNAME && !have_next &&
                elpis_rdata_target(ELPIS_T_CNAME, l->pool + l->rr[j].rdoff,
                                   l->rr[j].rdlen, &next) == ELPIS_OK) {
                elpis_name_lower(&next);
                have_next = 1;
            }
        }
        if (!placed || !have_next)
            break;
        cur = next;
    }
    for (k = 0; k < na; k++)
        if (!taken[k])
            order[no++] = (uint16_t)k;

    for (k = 0; k < na && order[k] == k; k++)
        ;
    if (k == na)
        return ELPIS_OK;                      /* already in order */

    tmp = (elpis_trr_t *)elpis_malloc(na * sizeof *tmp);
    if (tmp == NULL)
        return ELPIS_ENOMEM;
    for (k = 0; k < na; k++)
        tmp[k] = l->rr[slot[order[k]]];
    for (k = 0; k < na; k++)
        l->rr[slot[k]] = tmp[k];
    elpis_free(tmp);
    return ELPIS_OK;
}

int elpis_trr_get_name(const elpis_rrlist_t *l, unsigned i, elpis_name_t *out)
{
    size_t used;
    if (i >= l->n)
        return ELPIS_ERR;
    return elpis_name_parse_nocomp(out, l->pool + l->rr[i].nameoff,
                                   l->rr[i].namelen, &used);
}
