/*
 * resolver.c -- the iterative resolution state machine.
 *
 * Shape of a resolution:
 *
 *   LOOKUP  consult the caches; answer straight away when possible
 *   DELEG   find the deepest known delegation at or above the name
 *   SEND    pick the best-performing server in it and query
 *   WAIT    (network)
 *   NSADDR  a chosen nameserver has no address; resolve it with a child task
 *   FINISH  cache, then answer the client or wake the parent task
 *
 * Referrals drive the loop downwards; CNAMEs restart it at LOOKUP with a new
 * name.  Both are bounded, and every accepted record is checked against the
 * bailiwick of the zone that supplied it.
 */
#include "elpis/resolver.h"
#include "elpis/dnssec.h"
#include "elpis/rdata.h"
#include "elpis/deleg.h"
#include "elpis/forwardlist.h"
#include "elpis/infra.h"
#include "elpis/log.h"
#include "elpis/telemetry.h"
#include "elpis/crypto.h"
#include "elpis/simd.h"

static void task_finish(elpis_task_t *t);
static void cache_store_answer(elpis_task_t *t);
static void note_refresh_outcome(elpis_task_t *t);
static void stale_refresh(elpis_task_t *t);
static void stale_refresh_done(elpis_task_t *t, int usable);

/* ================================================================== */
/* Small helpers                                                       */
/* ================================================================== */

uint32_t elpis_clamp_ttl(const elpis_conf_t *c, uint32_t ttl)
{
    /* RFC 2181 section 8: the top bit set means "expired", treat as zero. */
    if (ttl & 0x80000000u)
        ttl = 0;
    if (ttl < c->cache_min_ttl)
        ttl = c->cache_min_ttl;
    if (ttl > c->cache_max_ttl)
        ttl = c->cache_max_ttl;
    return ttl;
}

uint32_t elpis_clamp_neg_ttl(const elpis_conf_t *c, uint32_t ttl)
{
    if (ttl & 0x80000000u)
        ttl = 0;
    if (ttl < c->cache_min_neg_ttl)
        ttl = c->cache_min_neg_ttl;
    if (ttl > c->cache_max_neg_ttl)
        ttl = c->cache_max_neg_ttl;
    return ttl;
}

static int in_bailiwick(const elpis_name_t *n, const elpis_name_t *zone)
{
    return elpis_name_is_subdomain(n, zone);
}

/*
 * Deepest configured forward-zone or stub-zone covering `name`.
 *
 * A stub zone is iterative: we talk to the listed servers as if they were the
 * zone's own authorities.  A forward zone is recursive: we set RD and take
 * whatever comes back as the answer, because the far side is doing the work.
 */
static const elpis_zoneroute_t *route_lookup(const elpis_conf_t *c,
                                             const elpis_name_t *name)
{
    const elpis_zoneroute_t *best = NULL;
    unsigned i;

    for (i = 0; i < c->nroute; i++) {
        const elpis_name_t *z = &c->route[i].zone;
        if (best != NULL && z->labels <= best->zone.labels)
            continue;
        if (elpis_name_is_subdomain(name, z))
            best = &c->route[i];
    }
    return best;
}

int elpis_route_depth(const elpis_conf_t *c, const elpis_name_t *name)
{
    const elpis_zoneroute_t *r;

    if (c->nroute == 0 || (r = route_lookup(c, name)) == NULL)
        return -1;
    return (int)r->zone.labels;
}

/*
 * The name of a route's k-th pseudo-nameserver: the zone itself for the
 * first, then "2.<zone>", "3.<zone>" and so on.  0 when it would not fit.
 */
static int route_ns_name(const elpis_name_t *zone, unsigned k,
                         elpis_name_t *out)
{
    if (k == 0) {
        *out = *zone;
        return 1;
    }
    if (k > 8u || (unsigned)zone->len + 2u > ELPIS_MAX_NAME)
        return 0;
    memset(out, 0, sizeof *out);
    out->d[0] = 1;
    out->d[1] = (uint8_t)('1' + k);
    memcpy(out->d + 2, zone->d, zone->len);
    out->len    = (uint8_t)(zone->len + 2u);
    out->labels = (uint8_t)(zone->labels + 1u);
    return 1;
}

/* Turn a route's zone and addresses into a delegation the send path can use. */
static int route_to_deleg(const elpis_name_t *zone, const elpis_addr_t *addr,
                          unsigned naddr, elpis_deleg_t *d)
{
    unsigned i, k;

    memset(d, 0, sizeof *d);
    d->zone = *zone;
    d->sec      = ELPIS_SEC_UNCHECKED;
    d->ds_state = ELPIS_DS_UNKNOWN;
    d->ttl      = 3600;

    /*
     * The configured addresses have no names of their own, so they are hung
     * off pseudo-nameservers, the first named for the zone.  Each address
     * goes on the first one with room for its family and with its port, or
     * no address yet: an NS record holds ELPIS_NS_MAX_A4 IPv4 and
     * ELPIS_NS_MAX_A6 IPv6 addresses and one port.  Everything used to go on
     * the one, so a forward-zone's fifth IPv4 address or third IPv6 was
     * dropped without a word, and every address was asked on the port of the
     * last one listed.  Nothing downstream looks at the names except to
     * avoid resolving them.
     */
    elpis_deleg_add_ns(d, &d->zone);
    for (i = 0; i < naddr; i++) {
        const elpis_addr_t *a = &addr[i];
        int fam = elpis_addr_family(a);
        uint16_t port = elpis_addr_port(a);
        const uint8_t *ip;

        if (port == 0)
            port = 53;
        if (fam == AF_INET)
            ip = (const uint8_t *)&a->u.v4.sin_addr;
        else if (fam == AF_INET6)
            ip = (const uint8_t *)&a->u.v6.sin6_addr;
        else
            continue;
        for (k = 0; ; k++) {
            elpis_name_t ns;
            const elpis_nsrec_t *r;

            if (!route_ns_name(&d->zone, k, &ns))
                break;              /* no room left anywhere: dropped */
            r = elpis_deleg_find_ns(d, &ns);
            if (r != NULL &&
                (fam == AF_INET ? r->n4 >= ELPIS_NS_MAX_A4
                                : r->n6 >= ELPIS_NS_MAX_A6))
                continue;
            if (r != NULL && r->n4 + r->n6 != 0 && r->port != port)
                continue;
            elpis_deleg_add_addr_port(d, &ns, ip, fam, ELPIS_NSF_RESOLVED,
                                      port);
            break;
        }
    }
    return elpis_deleg_addr_count(d) > 0;
}

int elpis_route_deleg(const elpis_conf_t *c, const elpis_name_t *name,
                      elpis_deleg_t *d)
{
    const elpis_zoneroute_t *r = route_lookup(c, name);
    const elpis_addr_t *fa;
    elpis_name_t zone;
    unsigned labels, nfa, i, usable = 0;

    if (r != NULL) {
        if (!route_to_deleg(&r->zone, r->addr, r->naddr, d))
            return ELPIS_ROUTE_NONE;
        return r->is_stub ? ELPIS_ROUTE_STUB : ELPIS_ROUTE_FORWARD;
    }
    if (!c->forwardlist || (labels = elpis_forwardlist_match(name)) == 0)
        return ELPIS_ROUTE_NONE;
    /*
     * With none of the public resolvers reachable by a family in use, the
     * zone's own servers are asked as before: a chance of an answer beats a
     * certain SERVFAIL.  A configured route is not second-guessed like this.
     */
    fa = elpis_forwardlist_servers(&nfa);
    for (i = 0; i < nfa; i++)
        usable += elpis_addr_family(&fa[i]) == AF_INET ? c->do_ipv4
                                                       : c->do_ipv6;
    if (usable == 0 || elpis_name_suffix(name, labels, &zone) != 0)
        return ELPIS_ROUTE_NONE;
    elpis_name_lower(&zone);
    if (!route_to_deleg(&zone, fa, nfa, d))
        return ELPIS_ROUTE_NONE;
    return ELPIS_ROUTE_LISTED;
}

/* ================================================================== */
/* Task lifecycle                                                      */
/* ================================================================== */

elpis_task_t *elpis_task_new(elpis_worker_t *w)
{
    elpis_task_t *t;

    /*
     * The backstop for the client intake guard: children and background
     * refreshes create tasks it never sees, so cap the whole table here.  See
     * ELPIS_TASK_CEILING_MULT.  Refused, not queued: every caller already
     * treats a NULL task as an overload to fail or degrade past.
     */
    if (w->n_tasks >= (uint64_t)w->ctx->conf.max_pending * ELPIS_TASK_CEILING_MULT) {
        elpis_stat_inc(&w->stats.overload, 1);
        return NULL;
    }

    t = (elpis_task_t *)elpis_calloc(1, sizeof *t);
    elpis_stat_inc(&w->stats.tasks, 1);
    if (t == NULL)
        return NULL;
    t->w = w;
    t->qclass = ELPIS_CLASS_IN;
    t->sec = ELPIS_SEC_UNCHECKED;
    t->ede = -1;
    t->state = ELPIS_TS_INIT;
    t->start_ms = elpis_cached_now_ms();
    elpis_rrlist_init(&t->ans);
    t->live_next = w->tasks;
    if (w->tasks != NULL)
        w->tasks->live_prev = t;
    w->tasks = t;
    w->n_tasks++;
    return t;
}

static void task_unlink(elpis_task_t *t)
{
    elpis_task_t *p = t->parent;

    if (p == NULL)
        return;
    if (t->sib_prev != NULL) t->sib_prev->sib_next = t->sib_next;
    else                     p->children = t->sib_next;
    if (t->sib_next != NULL) t->sib_next->sib_prev = t->sib_prev;
    t->sib_next = t->sib_prev = NULL;
    t->parent = NULL;
}

void elpis_task_free(elpis_task_t *t)
{
    if (t == NULL)
        return;

    /*
     * Detach any children still running.  They finish on their own and warm
     * the cache; what matters is that they no longer hold a pointer to memory
     * that is about to go away.
     */
    while (t->children != NULL) {
        elpis_task_t *c = t->children;
        t->children = c->sib_next;
        c->sib_next = c->sib_prev = NULL;
        c->parent   = NULL;
        c->done_cb  = NULL;
        c->done_ctx = NULL;
    }
    task_unlink(t);

    elpis_out_cancel(t);
    elpis_timer_del(t->w->loop, &t->deadline);
    elpis_timer_del(t->w->loop, &t->kick);
    elpis_val_free(t);
    elpis_free(t->val_why);
    elpis_free(t->held);
    elpis_rrlist_free(&t->ans);
    if (t->live_prev != NULL) t->live_prev->live_next = t->live_next;
    else                      t->w->tasks = t->live_next;
    if (t->live_next != NULL) t->live_next->live_prev = t->live_prev;
    if (t->w->n_tasks)
        t->w->n_tasks--;
    elpis_free(t);
}

/*
 * Whatever is still resolving when the worker stops.  Nothing else frees it:
 * the outbound queries go in elpis_out_fini() and the loop after them, and a
 * task waiting on either -- or on a child, a timer, the validator -- used to
 * be dropped where it stood, a leak at every shutdown that caught one mid-
 * flight.  elpis_task_free() runs no callbacks and answers no client, which
 * is what teardown wants; it detaches children, and they are on this list
 * too.  Client TCP connections are left to elpis_server_fini(), which frees
 * them whatever their count of queries pending.
 */
void elpis_resolver_fini(elpis_worker_t *w)
{
    while (w->tasks != NULL)
        elpis_task_free(w->tasks);
}

static void task_deadline(elpis_loop_t *lp, elpis_timer_t *tm)
{
    elpis_task_t *t = (elpis_task_t *)tm->data;
    (void)lp;
    elpis_debug("task deadline reached for a query");
    elpis_task_fail(t, ELPIS_RC_SERVFAIL, ELPIS_EDE_NO_REACHABLE_AUTH);
}

static void task_kick(elpis_loop_t *lp, elpis_timer_t *tm)
{
    elpis_task_t *t = (elpis_task_t *)tm->data;
    const elpis_conf_t *c = &t->w->ctx->conf;

    (void)lp;
    if (t->state != ELPIS_TS_INIT)
        return;
    t->state = ELPIS_TS_LOOKUP;
    elpis_timer_add(t->w->loop, &t->deadline, c->query_total_ms,
                    task_deadline, t);
    elpis_task_step(t);
}

/*
 * Resolution always begins on the next turn of the event loop, never inside
 * the caller.  A child that hits the cache would otherwise run to completion
 * before elpis_task_child() returned, re-entering its own parent's state
 * machine half-way through an update.
 */
void elpis_task_start(elpis_task_t *t)
{
    t->orig_qname = t->qname;
    t->orig_qtype = t->qtype;
    t->state = ELPIS_TS_INIT;
    elpis_timer_add(t->w->loop, &t->kick, 0, task_kick, t);
}

void elpis_task_fail(elpis_task_t *t, unsigned rcode, int ede)
{
    if (t->state == ELPIS_TS_DEAD)
        return;
    elpis_out_cancel(t);
    t->rcode = rcode;
    if (ede >= 0 && t->ede < 0)
        t->ede = ede;
    t->state = ELPIS_TS_FINISH;
    task_finish(t);
}

/* ================================================================== */
/* Cache consultation                                                  */
/* ================================================================== */

/* Does the answer already hold records of this owner and type? */
static int ans_has_rrset(const elpis_task_t *t, elpis_section_t sec,
                         const elpis_name_t *owner, uint16_t type)
{
    unsigned i;
    for (i = 0; i < t->ans.n; i++) {
        const elpis_trr_t *rr = &t->ans.rr[i];
        if (rr->type != type || rr->section != (uint8_t)sec ||
            rr->namelen != owner->len)
            continue;
        if (elpis_eq_ci(elpis_trr_name(&t->ans, i), owner->d, owner->len))
            return 1;
    }
    return 0;
}

/* Copy a cached RRset into the answer accumulator. */
static int add_rrset(elpis_task_t *t, elpis_section_t sec,
                     const elpis_rrset_buf_t *b)
{
    unsigned i;

    /*
     * Not over a copy the answer already has.  A CNAME off the wire keeps
     * whatever records for its target came in the same reply, and the restart
     * that follows the CNAME then found the same RRset in this cache and
     * added it again.  The same data twice is only a duplicate in the reply
     * -- b-0004.b-msedge.net A came back twice.  Different
     * data is worse: an RRset that rotates, a reply tailored to one subnet and
     * so never cached over the older copy, or another worker caching a
     * different reply in between.  The validator gathers every record of an
     * owner and type into one RRset, and a union of two replies is covered by
     * neither one's signature: bogus.  The wire copy stays; it came with its
     * own signatures and its own subnet.
     */
    if (ans_has_rrset(t, sec, &b->name, b->type))
        return ELPIS_OK;
    for (i = 0; i < b->count; i++) {
        /*
         * With the zone that served it, as the cache recorded it.  Replayed
         * without one, an RRset is one the validator declines to judge, and
         * an unjudged set counts as insecure: a copy whose signatures had
         * been stripped went out as a plain unsigned answer to anyone who
         * asked while the first copy was still being validated.
         */
        t->ans.zone_labels = b->zone_labels;
        t->ans.cached_sec = b->sec;
        if (elpis_rrlist_add(&t->ans, sec, &b->name, b->type, b->klass, b->ttl,
                             b->data + b->off[i], b->len[i]) != ELPIS_OK)
            return ELPIS_ENOMEM;
    }
    /*
     * Signatures ride along whenever validation is on, not just when the
     * client asked: the validator needs them even if the client will never
     * see them.  They are stripped again in task_finish().
     */
    if (t->client_do || t->w->ctx->conf.dnssec) {
        for (i = 0; i < b->sigcount; i++) {
            t->ans.zone_labels = b->zone_labels;
            if (elpis_rrlist_add(&t->ans, sec, &b->name, ELPIS_T_RRSIG, b->klass,
                                 b->ttl, b->data + b->off[b->count + i],
                                 b->len[b->count + i]) != ELPIS_OK)
                break;
        }
    }
    return ELPIS_OK;
}

/* Shim so add_rrset can call the rrlist API with a task. */
static int rrlist_add_t(elpis_task_t *t, elpis_section_t sec,
                        const elpis_name_t *n, uint16_t type, uint16_t klass,
                        uint32_t ttl, const uint8_t *rd, uint16_t rdlen)
{
    return elpis_rrlist_add(&t->ans, sec, n, type, klass, ttl, rd, rdlen);
}

/*
 * The same provenance stamp accept_rr() puts on an answer record, for records
 * added from the authority section.  Without it the validator cannot place
 * the record in a zone, and a record it cannot place is one it declines to
 * judge -- which for the SOA of a negative answer meant a denial with its
 * proof stripped was filed as merely unsigned rather than as an attack.
 */
static int rrlist_add_stamped(elpis_task_t *t, elpis_section_t sec,
                              const elpis_name_t *n, uint16_t type,
                              uint16_t klass, uint32_t ttl,
                              const uint8_t *rd, uint16_t rdlen)
{
    elpis_name_t owner = *n;

    /* Folded for the same reason accept_rr() folds: see there. */
    elpis_name_lower(&owner);
    t->ans.zone_labels =
        (t->have_deleg && elpis_name_covers(&t->deleg.zone, &owner))
            ? ELPIS_ZONE_STAMP(&t->deleg.zone) : 0;
    t->ans.tailored = t->resp_tailored;
    return elpis_rrlist_add(&t->ans, sec, &owner, type, klass, ttl, rd, rdlen);
}

/*
 * Reconstruct the authority section of a cached negative answer from the
 * packed (owner, SOA rdata) blob.
 */
static void add_negative_soa(elpis_task_t *t, const elpis_rrset_buf_t *b)
{
    const uint8_t *p;
    unsigned olen;
    elpis_name_t owner;
    size_t used;

    if (b->count == 0 || b->len[0] < 2)
        return;
    p = b->data + b->off[0];
    olen = p[0];
    if (1u + olen >= b->len[0])
        return;
    if (elpis_name_parse_nocomp(&owner, p + 1, olen, &used) != ELPIS_OK)
        return;
    rrlist_add_t(t, ELPIS_SEC_AUTHORITY, &owner, ELPIS_T_SOA, b->klass,
                 b->ttl, p + 1 + olen, (uint16_t)(b->len[0] - 1u - olen));
}

/*
 * The status of an answer built from more than one RRset is that of its
 * weakest link.  A secure A record at the end of a CNAME out of an unsigned
 * zone is not a secure answer: nothing proves the CNAME, so nothing proves the
 * client was sent to the right place.
 *
 * "Unchecked" is weak in its own way.  It is not a verdict to rank but the
 * absence of one, so it cannot be outranked either: one unchecked link makes
 * the whole answer unchecked, and the caller has it validated rather than
 * letting a secure link further on speak for it.  Bogus trumps everything,
 * though it should never get this far -- bogus data is taken back out of the
 * cache when it is found.
 */
elpis_sec_t elpis_sec_link(elpis_sec_t chain, elpis_sec_t link)
{
    if (chain == ELPIS_SEC_BOGUS || link == ELPIS_SEC_BOGUS)
        return ELPIS_SEC_BOGUS;
    if (chain == ELPIS_SEC_UNCHECKED || link == ELPIS_SEC_UNCHECKED)
        return ELPIS_SEC_UNCHECKED;
    return link < chain ? link : chain;
}

/*
 * Fold one cached RRset's status into the answer being assembled.
 *
 * The first RRset simply is the answer's status.  After a restart -- a CNAME
 * or DNAME followed, from this cache or off the wire -- the chain so far has a
 * status of its own, and this used to be overwritten by whatever the last link
 * said.  An unsigned zone's CNAME to a signed CDN name was answered with AD:
 * distro-gateway-prod.ol.epicgames.com, into cdn.cloudflare.net, and every
 * Epic Games Launcher name behind it.  And a CNAME that had come off the wire
 * a moment before, never validated at all, was vouched for by a secure record
 * that happened to be cached at its target.
 */
static void chain_sec(elpis_task_t *t, uint8_t link)
{
    t->sec = t->restarts == 0 ? (elpis_sec_t)link
                              : elpis_sec_link(t->sec, (elpis_sec_t)link);
}

/*
 * May this cached RRset go into this resolution's answer?  One learned for
 * want of a subnet from a server that may tailor is the answer for wherever
 * this resolver is: not for a resolution with a client subnet of its own,
 * which goes and asks for one.  A resolution without a subnet may use it,
 * and what it builds from it is then the view from here as well.
 */
static int ecs_usable(elpis_task_t *t, const elpis_rrset_buf_t *b)
{
    if (!(b->flags & ELPIS_RRF_ECS_LOCAL))
        return 1;
    if (t->ecs.family != 0)
        return 0;
    t->ecs_local = 1;
    return 1;
}

/*
 * Past its TTL, and past the end of every signature it carries: no use to
 * anyone, so the cache counts it as gone and the resolution asks again.
 *
 * Serve-stale keeps an RRset a day past its TTL, but a signature lasts as
 * long as its zone signed it for, and Route 53 signs on the fly for barely an
 * hour: accounts.pandasecurity.com is a CNAME with TTL 300 under an RRSIG
 * that expires 65 minutes after it was made.  Once a client asked only for
 * the A record -- no message-cache entry, so the answer was built here --
 * the stale CNAME went into it, the validator found its signature expired,
 * and the name was SERVFAIL with EDE 7 for a record its zone was serving
 * perfectly well.  Data inside its signatures is untouched: that is still
 * served stale, as RFC 8767 means it to be.
 */
static int stale_lapsed(const elpis_conf_t *c, const elpis_rrset_buf_t *b)
{
    return c->dnssec && b->ttl == 0 &&
           elpis_rrset_sigs_lapsed(c, b, elpis_wall_s());
}

/*
 * May this cached RRset be used, if a wildcard answered for it?  The NSEC or
 * NSEC3 that proves the name itself does not exist came with the reply and is
 * not kept with the RRset.  So a set not judged yet can no longer be, and
 * would be called bogus for a proof its zone did send: ask again, and the
 * reply brings it.  Nor can a client that set DO be answered from here, since
 * it may be validating too.  One already judged serves everyone else.
 *
 * Unless this resolution already holds the reply it came in, as after a
 * CNAME: that copy stays, with its proof beside it.
 */
static int wildcard_usable(const elpis_task_t *t, const elpis_rrset_buf_t *b)
{
    if (!elpis_rrset_expanded(b) ||
        ans_has_rrset(t, ELPIS_SEC_ANSWER, &b->name, b->type))
        return 1;
    if (t->client_do)
        return 0;
    return !t->w->ctx->conf.dnssec || t->client_cd ||
           b->sec == (uint8_t)ELPIS_SEC_SECURE ||
           b->sec == (uint8_t)ELPIS_SEC_INSECURE;
}

/*
 * May this cached denial be the answer?
 *
 * Only one that was validated (ELPIS_RRF_JUDGED).  Denials are filed as they
 * arrive, and one that arrived for a client with CD set is never judged; it
 * was then served to everybody.  "dig +cd" for any name under
 * dnssec-failed.org turned the next client's SERVFAIL into NXDOMAIN.  An
 * unjudged one is a miss: asked for again, it comes with its proof.
 *
 * And not while a link of the chain before it is still unjudged: the proof is
 * not replayed into the answer, so there is no validating the two together,
 * and the answer went out with a CNAME off the wire that nothing had checked.
 *
 * Exempt are the lookups that are never validated themselves: the
 * validator's own for DS and DNSKEY, which it proves its own way, and warming,
 * whose results go to no client.
 */
static int denial_usable(const elpis_task_t *t, const elpis_rrset_buf_t *b)
{
    const elpis_conf_t *c = &t->w->ctx->conf;

    if (!c->dnssec || c->dnssec_permissive || t->client_cd || t->warming)
        return 1;
    if (t->depth > 0 && (t->qtype == ELPIS_T_DS || t->qtype == ELPIS_T_DNSKEY))
        return 1;
    if (!(b->flags & ELPIS_RRF_JUDGED))
        return 0;
    return t->restarts == 0 || t->sec != ELPIS_SEC_UNCHECKED;
}

/* What a filed denial says, so a later look can tell it from another. */
static uint64_t denial_digest(const elpis_rrset_buf_t *b)
{
    uint8_t h[32];
    uint64_t v;

    elpis_sha256(b->data, b->used, h);
    memcpy(&v, h, sizeof v);
    return v != 0 ? v : 1;
}

/*
 * Mark the denial this resolution filed as judged.  If it is still the one
 * there: while the validator waited on a key, a client with CD set could have
 * brought another, and that one has been seen by nobody.
 */
static void denial_mark(elpis_task_t *t)
{
    elpis_worker_t *w = t->w;
    elpis_rrset_buf_t *b = w->rrbuf;

    if (t->denial_tag == 0 || t->client_cd || t->val_unavailable)
        return;
    /* With no trust anchor over the name there is nothing to judge by. */
    if (!t->denial_ok &&
        !(t->sec == ELPIS_SEC_INDETERMINATE && t->restarts == 0))
        return;
    if (elpis_rcache_get(w->ctx->rcache, &t->qname,
                         t->rcode == ELPIS_RC_NXDOMAIN
                             ? (uint16_t)ELPIS_T_NXNAME : t->qtype,
                         t->qclass, elpis_cached_now_s(), 0, b) != ELPIS_OK ||
        !(b->flags & (ELPIS_RRF_NXDOMAIN | ELPIS_RRF_NODATA)) ||
        (b->flags & ELPIS_RRF_JUDGED) || denial_digest(b) != t->denial_tag)
        return;
    b->flags |= ELPIS_RRF_JUDGED;
    elpis_rcache_put_buf(w->ctx->rcache, b, w->ctx->conf.serve_stale, 0);
}

/*
 * Returns 1 when the caches could answer outright.  CNAME chains are followed
 * here too, so a fully cached chain costs no network traffic at all.
 */
static int cache_try(elpis_task_t *t)
{
    elpis_worker_t *w = t->w;
    const elpis_conf_t *c = &w->ctx->conf;
    elpis_rrset_buf_t *b = w->rrbuf;
    uint32_t now = elpis_cached_now_s();
    unsigned guard = 0;

    for (;;) {
        if (++guard > ELPIS_MAX_CNAME_CHAIN)
            return 0;

        /* Exact type hit -- but not a referral's DS denial, which has no
         * SOA to answer with. */
        if (elpis_rcache_get(w->ctx->rcache, &t->qname, t->qtype, t->qclass,
                             now, c->serve_stale, b) == ELPIS_OK &&
            !(b->flags & ELPIS_RRF_REFERRAL) && !stale_lapsed(c, b) &&
            (!(b->flags & (ELPIS_RRF_NXDOMAIN | ELPIS_RRF_NODATA)) ||
             denial_usable(t, b)) &&
            wildcard_usable(t, b) && ecs_usable(t, b)) {
            /*
             * A negative entry is never anything but unchecked -- its proof is
             * kept for the validator's own use, not replayed into answers --
             * so after a CNAME this leaves the answer unchecked too, and so
             * without AD.  It is not sent for revalidation: with no proof in
             * the answer there is nothing to check but the SOA, and the
             * validator would only guess at which zone served it.
             */
            if (b->flags & (ELPIS_RRF_NXDOMAIN | ELPIS_RRF_NODATA)) {
                t->rcode = (b->flags & ELPIS_RRF_NXDOMAIN)
                         ? ELPIS_RC_NXDOMAIN : ELPIS_RC_NOERROR;
                add_negative_soa(t, b);
                chain_sec(t, b->sec);
                t->from_cache = 1;
                if (b->ttl == 0)
                    t->served_stale = 1;
                return 1;
            }
            if (b->count > 0) {
                add_rrset(t, ELPIS_SEC_ANSWER, b);
                if (b->ttl == 0)
                    t->served_stale = 1;
                t->rcode = ELPIS_RC_NOERROR;
                chain_sec(t, b->sec);
                t->from_cache = 1;
                /*
                 * RRsets are cached as they arrive, before the chain of trust
                 * has been walked, so their status is "unchecked".  Validate
                 * now; the result is written back so this only happens once
                 * per RRset rather than once per query.  After a CNAME it is
                 * the whole chain that is checked -- the validator walks every
                 * RRset in the answer -- whichever link was the unchecked one.
                 */
                if (c->dnssec && t->sec == ELPIS_SEC_UNCHECKED)
                    t->revalidate = 1;
                return 1;
            }
        }

        /* A CNAME at this name redirects, unless CNAME is what was asked. */
        if (t->qtype != ELPIS_T_CNAME &&
            elpis_rcache_get(w->ctx->rcache, &t->qname, ELPIS_T_CNAME,
                             t->qclass, now, c->serve_stale, b) == ELPIS_OK &&
            b->count > 0 && !(b->flags & (ELPIS_RRF_NXDOMAIN | ELPIS_RRF_NODATA)) &&
            !stale_lapsed(c, b) && wildcard_usable(t, b) &&
            ecs_usable(t, b)) {
            elpis_name_t target;
            if (elpis_rdata_target(ELPIS_T_CNAME, b->data + b->off[0],
                                   b->len[0], &target) != ELPIS_OK)
                return 0;
            add_rrset(t, ELPIS_SEC_ANSWER, b);
            chain_sec(t, b->sec);
            /*
             * A link past its TTL: the answer's smallest TTL is then 0, so
             * cache_store_answer() files it nowhere, and without a message-
             * cache entry no prefetch ever comes for it.  See
             * stale_refresh().
             */
            if (b->ttl == 0)
                t->served_stale = 1;
            elpis_name_lower(&target);
            if (elpis_name_eq(&target, &t->qname))
                return 0;                  /* self-referential CNAME */
            t->qname = target;
            t->restarts++;
            if (t->restarts > ELPIS_MAX_CNAME_CHAIN)
                return 0;
            continue;
        }

        /*
         * A cached NXDOMAIN for this very name.  cache_negative() files one
         * under the name itself, and nothing looked there: only the names
         * above it were checked, below.  So every repeat of a name that does
         * not exist went back out to its zone -- 30 ms each, for ever, for
         * the lookups a browser makes most often after the ones that work.
         * Not at or above a configured zone, for the reason that follows.
         */
        {
            int routed = elpis_route_depth(c, &t->qname);
            if ((int)t->qname.labels > routed &&
                elpis_rcache_get(w->ctx->rcache, &t->qname, ELPIS_T_NXNAME,
                                 t->qclass, now, 0, b) == ELPIS_OK &&
                (b->flags & ELPIS_RRF_NXDOMAIN) && denial_usable(t, b) &&
                ecs_usable(t, b)) {
                t->rcode = ELPIS_RC_NXDOMAIN;
                add_negative_soa(t, b);
                chain_sec(t, b->sec);
                t->from_cache = 1;
                return 1;
            }
        }

        /*
         * A cached NXDOMAIN above this name covers it too (RFC 8020) -- but
         * not one at or above a configured stub-zone or forward-zone.  The
         * public tree saying "corp." does not exist is exactly why the
         * operator routed corp. elsewhere; applying it answered NXDOMAIN for
         * the whole zone from the second query on.  One below the zone -- a
         * name its own servers denied, or anything under "forward-zone: ."
         * -- still counts.
         */
        if (c->harden_below_nxdomain) {
            elpis_name_t up = t->qname;
            unsigned lvl = 0;
            int routed = elpis_route_depth(c, &t->qname);
            while (up.len > 1 && lvl < 8u) {
                if (elpis_name_parent(&up, &up) != 0)
                    break;
                lvl++;
                if (up.len <= 1 || (int)up.labels <= routed)
                    break;
                if (elpis_rcache_get(w->ctx->rcache, &up, ELPIS_T_NXNAME,
                                     t->qclass, now, 0, b) == ELPIS_OK &&
                    (b->flags & ELPIS_RRF_NXDOMAIN) && denial_usable(t, b)) {
                    t->rcode = ELPIS_RC_NXDOMAIN;
                    add_negative_soa(t, b);
                    chain_sec(t, b->sec);
                    t->from_cache = 1;
                    return 1;
                }
            }
        }
        return 0;
    }
}

/* ================================================================== */
/* Server selection                                                    */
/* ================================================================== */

static int already_tried(const elpis_task_t *t, const elpis_addr_t *a)
{
    unsigned i;
    for (i = 0; i < t->ntried; i++)
        if (elpis_addr_eq_ip(&t->tried[i], a))
            return 1;
    return 0;
}

static void mark_tried(elpis_task_t *t, const elpis_addr_t *a)
{
    if (t->ntried < ELPIS_MAX_TRIED) {
        t->tried_answered &= ~((uint32_t)1 << t->ntried);
        t->tried[t->ntried++] = *a;
    }
}

void elpis_task_note_answered(elpis_task_t *t, const elpis_addr_t *server)
{
    unsigned i;
    for (i = 0; i < t->ntried; i++)
        if (elpis_addr_eq_ip(&t->tried[i], server))
            t->tried_answered |= (uint32_t)1 << i;
}

/*
 * Set up another round through the delegation: forget the servers that went
 * quiet, so they are asked again, and keep the ones that answered marked as
 * tried.  A server that said REFUSED or SERVFAIL a moment ago will say it
 * again; asking it every round is what made www.kemendesa.go.id, whose
 * servers refuse the question, take 15 s to fail instead of 2.  Returns 0
 * when every server answered and another round has nobody to ask.
 */
static int next_round(elpis_task_t *t)
{
    elpis_addr_t keep[ELPIS_MAX_TRIED];
    unsigned i, n = 0;

    for (i = 0; i < t->ntried; i++)
        if (t->tried_answered & ((uint32_t)1 << i))
            keep[n++] = t->tried[i];
    if (n == t->ntried)
        return 0;
    memcpy(t->tried, keep, n * sizeof keep[0]);
    t->ntried   = n;
    t->tried_answered = n ? (uint32_t)(((uint64_t)1 << n) - 1u) : 0u;
    return 1;
}

/*
 * Choose the cheapest untried address in the current delegation to ask a
 * question of type `qtype`.  "Cheapest" is the smoothed RTT plus a timeout
 * penalty, so a server that just failed is skipped without being forgotten.
 * A server held down for that type is not considered at all.  Returns 1 with
 * a choice, 0 when every address has been tried, and -1 when what was left
 * was held.
 *
 * Servers we have never measured get a little random jitter added.  Without
 * it every unmeasured delegation resolves to the same nameserver -- whichever
 * the parent happened to list first -- so one slow server in a popular zone
 * would slow down every cold lookup in it, and the load would land on one
 * machine instead of spreading.
 */
#define UNKNOWN_JITTER_MS 64u

/*
 * With authoritative-dot: on, a server that takes DoT is chosen before any
 * that does not, however much faster they are: with most answers coming
 * from the cache, a slower DoT server costs little and keeps the name out of
 * sight.  Not a server that is failing (ELPIS_RTT_BAN), and a held one is
 * not considered at all, as before.  0 sorts first.
 */
static int dot_rank(const elpis_conf_t *c, const elpis_infra_info_t *inf,
                    uint32_t cost, uint32_t now)
{
    return !(c->adot && cost < ELPIS_RTT_BAN &&
             elpis_infra_dot_mode(inf, now) == ELPIS_DOTM_USE);
}

static int choose_server(elpis_task_t *t, uint16_t qtype, elpis_addr_t *out,
                         elpis_infra_info_t *out_inf)
{
    elpis_worker_t *w = t->w;
    const elpis_conf_t *c = &w->ctx->conf;
    uint32_t best_cost = 0xFFFFFFFFu;
    uint32_t now = elpis_cached_now_s();
    int found = 0, held = 0, best_rank = 2;
    unsigned i, j;
    elpis_addr_t best;
    elpis_infra_info_t best_inf;

    memset(&best, 0, sizeof best);
    memset(&best_inf, 0, sizeof best_inf);

    for (i = 0; i < t->deleg.nns; i++) {
        const elpis_nsrec_t *r = &t->deleg.ns[i];
        if (r->flags & ELPIS_NSF_LAME)
            continue;

        for (j = 0; j < r->n6 && c->do_ipv6; j++) {
            elpis_addr_t a;
            elpis_infra_info_t inf;
            uint32_t cost;
            int rank;
            elpis_addr_from6(&a, r->a6[j], r->port ? r->port : 53);
            if (already_tried(t, &a))
                continue;
            elpis_infra_get(w->ctx->infra, &a, &inf);
            if (elpis_infra_held(&inf, qtype, now)) {
                held = 1;
                continue;
            }
            cost = elpis_infra_cost(&inf);
            if (inf.queries == 0)
                cost += elpis_random_below(UNKNOWN_JITTER_MS);
            if (!c->prefer_ipv6)
                cost += 20;      /* mild bias: v4 paths are still more reliable */
            rank = dot_rank(c, &inf, cost, now);
            if (rank < best_rank || (rank == best_rank && cost < best_cost)) {
                best_cost = cost; best_rank = rank; best = a; best_inf = inf;
                found = 1;
            }
        }
        for (j = 0; j < r->n4 && c->do_ipv4; j++) {
            elpis_addr_t a;
            elpis_infra_info_t inf;
            uint32_t cost;
            int rank;
            elpis_addr_from4(&a, r->a4[j], r->port ? r->port : 53);
            if (already_tried(t, &a))
                continue;
            elpis_infra_get(w->ctx->infra, &a, &inf);
            if (elpis_infra_held(&inf, qtype, now)) {
                held = 1;
                continue;
            }
            cost = elpis_infra_cost(&inf);
            if (inf.queries == 0)
                cost += elpis_random_below(UNKNOWN_JITTER_MS);
            if (c->prefer_ipv6)
                cost += 20;
            rank = dot_rank(c, &inf, cost, now);
            if (rank < best_rank || (rank == best_rank && cost < best_cost)) {
                best_cost = cost; best_rank = rank; best = a; best_inf = inf;
                found = 1;
            }
        }
    }

    if (!found)
        return held ? -1 : 0;
    /*
     * Everything left is banned (lame or repeatedly timed out).  Try it
     * anyway rather than give up: a ban is a heuristic, not a fact.  A hold
     * is not: the server has been silent for a while by then, and asking it
     * again is what the hold is there to stop.
     */
    *out = best;
    *out_inf = best_inf;
    return 1;
}

/*
 * A second server to ask the same question of, at the same time.
 *
 * choose_server() can only rank what it has measured, and a server it has
 * never used is ranked on a 376 ms guess -- so a zone whose one measured
 * server is slow keeps using it, and the others are never tried.  com and net
 * showed it plainly: k.gtld-servers.net at 158 ms took every query while
 * b.gtld-servers.net answered this host over IPv6 in 11, unasked.  Every cold
 * name under com paid the difference at least once, twice with DNSSEC.
 *
 * So when the best known server is not fast, the same question also goes to
 * one never-measured address in the delegation, chosen at random.  Whichever
 * answers first is used; the other is measured anyway.  Nothing waits on the
 * unknown server, so exploring costs this query nothing.
 *
 * One at a time is slow to cover a delegation the size of com's -- 26
 * addresses, and the fast one is found after a dozen queries on average.  So
 * while nothing fast is known at all, a few more are probed as well: asked
 * the same question purely to be measured.  com converges in three queries.
 *
 * Both are bounded by the addresses themselves.  Once each is measured -- or
 * has timed out, which counts -- there is nothing left to try until its infra
 * entry expires an hour after last use.  Forwarders and stub zones are left
 * alone: they are configuration, listed in the order the operator meant.
 * TLD warming is left alone too; nobody is waiting on it.
 */
#define RACE_ABOVE_MS  10u
#define SWEEP_ABOVE_MS 40u
#define SWEEP_MAX       8u
#define EXPLORE_MAX    (ELPIS_DELEG_MAX_NS * (ELPIS_NS_MAX_A4 + ELPIS_NS_MAX_A6))

/* Untried, never-measured addresses in the delegation, in random order. */
static unsigned unmeasured(elpis_task_t *t, elpis_addr_t *out, unsigned max)
{
    elpis_worker_t *w = t->w;
    const elpis_conf_t *c = &w->ctx->conf;
    unsigned i, j, n = 0;

    for (i = 0; i < t->deleg.nns; i++) {
        const elpis_nsrec_t *r = &t->deleg.ns[i];
        if (r->flags & ELPIS_NSF_LAME)
            continue;
        for (j = 0; j < (unsigned)r->n4 + r->n6 && n < max; j++) {
            elpis_addr_t a;
            elpis_infra_info_t inf;
            unsigned k;

            if (j < r->n4) {
                if (!c->do_ipv4)
                    continue;
                elpis_addr_from4(&a, r->a4[j], r->port ? r->port : 53);
            } else {
                if (!c->do_ipv6)
                    continue;
                elpis_addr_from6(&a, r->a6[j - r->n4], r->port ? r->port : 53);
            }
            if (already_tried(t, &a))
                continue;
            elpis_infra_get(w->ctx->infra, &a, &inf);
            if (inf.queries != 0 ||
                (inf.flags & (ELPIS_INF_LAME | ELPIS_INF_TCP_ONLY)))
                continue;
            /* Inside-out Fisher-Yates: a uniform shuffle as it fills. */
            k = elpis_random_below(n + 1u);
            if (k != n)
                out[n] = out[k];
            out[k] = a;
            n++;
        }
    }
    return n;
}

/* Put the question on the wire: to `server`, and to whoever explores. */
static int send_query(elpis_task_t *t, const elpis_addr_t *server,
                      const elpis_infra_info_t *sinf)
{
    elpis_addr_t cand[EXPLORE_MAX];
    unsigned n, i = 0;
    int known = sinf->queries != 0 && sinf->timeouts == 0;

    if (elpis_out_send(t, server, 0) != ELPIS_OK)
        return ELPIS_ERR;
    if (t->forwarding || t->deleg_from_route || t->warming)
        return ELPIS_OK;
    /* Over DoT: no plain copies of the question to anyone else. */
    if (t->out != NULL && t->out->over_dot)
        return ELPIS_OK;
    if (known && sinf->srtt < RACE_ABOVE_MS)
        return ELPIS_OK;

    n = unmeasured(t, cand, EXPLORE_MAX);
    if (n > 0 && elpis_out_race(t, &cand[0]) == ELPIS_OK) {
        mark_tried(t, &cand[0]);
        i = 1;
    } else if (sinf->timeouts > 0) {
        /*
         * Nothing new to try, and the best of what is known has just let us
         * down.  Ask the next best as well rather than wait out a second
         * timeout to find out it was needed.
         */
        elpis_addr_t alt;
        elpis_infra_info_t ainf;
        /* t->qtype is what went on the wire: A for a minimisation probe. */
        if (choose_server(t, t->qtype, &alt, &ainf) > 0 &&
            elpis_out_race(t, &alt) == ELPIS_OK)
            mark_tried(t, &alt);
    }
    if (known && sinf->srtt >= SWEEP_ABOVE_MS)
        for (; i < n && i <= SWEEP_MAX; i++)
            (void)elpis_out_probe(t, &cand[i]);
    return ELPIS_OK;
}

/* Pick a nameserver with no known address, for a child lookup. */
static elpis_nsrec_t *choose_nameless(elpis_task_t *t)
{
    unsigned i;
    for (i = 0; i < t->deleg.nns; i++) {
        elpis_nsrec_t *r = &t->deleg.ns[i];
        if (r->n4 == 0 && r->n6 == 0 && !(r->flags & ELPIS_NSF_NOADDR))
            return r;
    }
    return NULL;
}

/*
 * The pinned root or TLD delegation a query is about to start from, if it is
 * due to be asked about again (see elpis_dcache_refresh_due).  The query that
 * noticed carries on with what it has; the refresh goes out beside it, and
 * the root's referral replaces the entry in place.
 */
static void deleg_refresh(elpis_task_t *t)
{
    elpis_worker_t *w = t->w;
    const elpis_conf_t *c = &w->ctx->conf;
    const elpis_name_t *z = &t->deleg.zone;
    elpis_task_t *r;

    if (!t->deleg.pinned || z->labels > 1 || w->ctx->shutdown ||
        w->n_tasks >= c->max_pending / 2u)
        return;
    if (!elpis_dcache_refresh_due(w->ctx->dcache, z, elpis_cached_now_s(),
                                  z->labels == 0 ? c->root_refresh
                                                 : c->tld_refresh))
        return;
    if (z->labels == 0) {
        (void)elpis_prime_start(w);
        return;
    }
    r = elpis_task_new(w);
    if (r == NULL)
        return;
    r->qname    = *z;
    r->qtype    = ELPIS_T_NS;
    r->qclass   = ELPIS_CLASS_IN;
    r->prefetch = 1;
    r->warming  = 1;
    elpis_task_start(r);
}

/*
 * Is `p` known to be answered by the zone we are about to ask -- no cut
 * there?  A QNAME-minimisation probe for it could only say so again: the
 * first answer that is not a referral ends the minimising and the real
 * question goes to the same servers.  The cache holds the proof when anything
 * at `p` was fetched from this zone, stamped with it, and skipping the probe
 * saves a round trip on every new name below `p`.  Without it each new
 * kws1.web.telegram.org, zws3.web.telegram.org ... asked about
 * web.telegram.org first, every time.  RFC 9156 section 2.3 has resolvers
 * use what they already know.
 */
static int qmin_known_inside(elpis_task_t *t, const elpis_name_t *p)
{
    static const uint16_t types[3] = { ELPIS_T_A, ELPIS_T_AAAA, ELPIS_T_CNAME };
    elpis_rrset_buf_t *b = t->w->rrbuf;
    uint8_t stamp = ELPIS_ZONE_STAMP(&t->deleg.zone);
    uint32_t now = elpis_cached_now_s();
    unsigned k;

    for (k = 0; k < 3; k++)
        if (elpis_rcache_get(t->w->ctx->rcache, p, types[k], t->qclass, now,
                             0, b) == ELPIS_OK &&
            b->zone_labels == stamp)
            return 1;
    return 0;
}

/*
 * A nameserver name's addresses, looked up in the background for
 * deleg_fill_nameless().  Nobody waits for the answer: it lands in the RRset
 * cache, and the next query into the zone picks it up from there.  At most
 * once per NSFILL_HOLD seconds per name and worker, so a busy zone whose
 * nameserver has no address to find does not send for it on every query.
 */
#define NSFILL_SLOTS 64u
#define NSFILL_HOLD  30u

static void ns_lookup_background(elpis_worker_t *w, const elpis_name_t *ns)
{
    static ELPIS_TLS struct { uint64_t hash; uint32_t at; } recent[NSFILL_SLOTS];
    const elpis_conf_t *c = &w->ctx->conf;
    uint64_t h = elpis_name_hash(ns);
    uint32_t now = elpis_cached_now_s();
    unsigned slot = (unsigned)(h % NSFILL_SLOTS), k;
    static const uint16_t types[2] = { ELPIS_T_A, ELPIS_T_AAAA };

    if (recent[slot].hash == h && now - recent[slot].at < NSFILL_HOLD)
        return;
    recent[slot].hash = h;
    recent[slot].at   = now;

    for (k = 0; k < 2; k++) {
        elpis_task_t *r;
        if (types[k] == ELPIS_T_A ? !c->do_ipv4 : !c->do_ipv6)
            continue;
        if (w->ctx->shutdown || w->n_tasks >= c->max_pending / 2u)
            return;
        if ((r = elpis_task_new(w)) == NULL)
            return;
        r->qname   = *ns;
        elpis_name_lower(&r->qname);
        r->qtype   = types[k];
        r->qclass  = ELPIS_CLASS_IN;
        r->warming = 1;             /* no client, no validation, no race */
        elpis_task_start(r);
    }
}

/*
 * The nameservers of a delegation that came without glue, given the addresses
 * the cache has for them.
 *
 * The query that finds such a zone looks up one nameserver's address -- one,
 * not all of them -- and carries on the moment it has it, and the delegation
 * is cached with that one address.  Nothing looked up the others while it
 * kept answering, so every query to the zone went to the first nameserver
 * however far away it was: telegram.org's ns-cloud-b1 is 80 ms from here,
 * b2 and b4 are 7, and every new Telegram name cost two trips to b1.  That is
 * most zones hosted by a DNS provider -- Google Cloud DNS, Route 53, Azure
 * DNS -- whose nameservers live in the provider's own domain.
 *
 * So: fill in what the cache already knows, keep it on the cached delegation,
 * and send for the rest in the background.  From there the race and the
 * sweep in choose_server()'s callers measure the new ones, as for any other
 * server.  A pinned delegation is filled for the query but not written back:
 * writing it would reset its refresh clock.
 */
static void deleg_fill_nameless(elpis_task_t *t)
{
    elpis_worker_t *w = t->w;
    const elpis_conf_t *c = &w->ctx->conf;
    elpis_rrset_buf_t *b = w->rrbuf;
    uint32_t now = elpis_cached_now_s();
    unsigned i, j, added = 0;

    for (i = 0; i < t->deleg.nns; i++) {
        const elpis_nsrec_t *r = &t->deleg.ns[i];
        elpis_name_t ns;
        unsigned k;

        if (r->n4 != 0 || r->n6 != 0 || (r->flags & ELPIS_NSF_NOADDR))
            continue;
        ns = r->name;
        for (k = 0; k < 2; k++) {
            uint16_t type = k == 0 ? ELPIS_T_A : ELPIS_T_AAAA;
            uint16_t len  = k == 0 ? 4u : 16u;
            if (type == ELPIS_T_A ? !c->do_ipv4 : !c->do_ipv6)
                continue;
            if (elpis_rcache_get(w->ctx->rcache, &ns, type, ELPIS_CLASS_IN,
                                 now, 0, b) != ELPIS_OK ||
                (b->flags & (ELPIS_RRF_NXDOMAIN | ELPIS_RRF_NODATA)))
                continue;
            for (j = 0; j < b->count; j++)
                if (b->len[j] == len) {
                    elpis_deleg_add_addr(&t->deleg, &ns, b->data + b->off[j],
                                         k == 0 ? AF_INET : AF_INET6,
                                         ELPIS_NSF_RESOLVED);
                    added++;
                }
        }
        if (t->deleg.ns[i].n4 == 0 && t->deleg.ns[i].n6 == 0)
            ns_lookup_background(w, &ns);
    }
    if (added > 0 && !t->deleg.pinned)
        elpis_dcache_put(w->ctx->dcache, &t->deleg, t->deleg.ttl, 0);
}

/* ================================================================== */
/* Child tasks                                                         */
/* ================================================================== */

elpis_task_t *elpis_task_child(elpis_task_t *parent, const elpis_name_t *qname,
                               uint16_t qtype, elpis_task_done_fn cb, void *ctx)
{
    elpis_task_t *t;

    if (parent->depth + 1u >= ELPIS_MAX_DEPTH)
        return NULL;

    t = elpis_task_new(parent->w);
    if (t == NULL)
        return NULL;

    t->parent   = parent;
    t->depth    = parent->depth + 1u;
    t->qname    = *qname;
    elpis_name_lower(&t->qname);
    t->qtype    = qtype;
    t->qclass   = parent->qclass;
    t->done_cb  = cb;
    t->done_ctx = ctx;
    t->client_do = parent->client_do;
    /* A parent that gave up on the forward list: its resolvers would only
     * fail the child too, the same zone's keys or nameservers. */
    t->list_off = parent->list_off;

    t->sib_next = parent->children;
    if (parent->children != NULL)
        parent->children->sib_prev = t;
    parent->children = t;
    parent->nchild++;

    elpis_task_start(t);
    return t;
}

typedef struct {
    elpis_name_t ns;
} nsaddr_ctx_t;

static void nsaddr_done(elpis_task_t *child, void *ctxp)
{
    elpis_task_t *p = child->parent;
    elpis_name_t ns;
    unsigned i;
    int got = 0;

    (void)ctxp;
    if (p == NULL)
        return;

    ns = child->orig_qname;

    if (child->rcode == ELPIS_RC_NOERROR) {
        for (i = 0; i < child->ans.n; i++) {
            const elpis_trr_t *rr = &child->ans.rr[i];
            if (rr->section != (uint8_t)ELPIS_SEC_ANSWER)
                continue;
            if (rr->type == ELPIS_T_A && rr->rdlen == 4) {
                elpis_deleg_add_addr(&p->deleg, &ns, elpis_trr_rd(&child->ans, i),
                                     AF_INET, ELPIS_NSF_RESOLVED);
                got = 1;
            } else if (rr->type == ELPIS_T_AAAA && rr->rdlen == 16) {
                elpis_deleg_add_addr(&p->deleg, &ns, elpis_trr_rd(&child->ans, i),
                                     AF_INET6, ELPIS_NSF_RESOLVED);
                got = 1;
            }
        }
    }

    if (!got) {
        elpis_nsrec_t *r = elpis_deleg_find_ns(&p->deleg, &ns);
        if (r != NULL && r->n4 == 0 && r->n6 == 0)
            r->flags = (uint8_t)(r->flags | ELPIS_NSF_NOADDR);
    }

    if (p->nchild)
        p->nchild--;
    /*
     * On as soon as there is an address to send to, not when both lookups
     * are done: the A for a nameserver usually lands well before the AAAA,
     * and a zone whose own servers are slow or dead held every question to
     * it until the slower lookup gave up.  The other one still lands here
     * later and adds what it finds to the delegation in use.
     */
    if (p->state == ELPIS_TS_NSADDR &&
        (p->nchild == 0 || (got && elpis_deleg_addr_count(&p->deleg) > 0))) {
        /*
         * Now that the nameservers have addresses, the delegation is worth
         * keeping.  A referral only gets cached when the parent volunteers
         * glue, and a parent can only do that for names inside its own zone --
         * so every zone whose nameservers live elsewhere (anything on a
         * third-party DNS provider in a different TLD) was rebuilt from
         * scratch on every single lookup: the referral again, then an A and a
         * AAAA for each nameserver, before the real question could be asked.
         * Caching it here is what makes the second name under such a zone as
         * cheap as the second name under a glued one.
         */
        if (!p->deleg_from_route && elpis_deleg_addr_count(&p->deleg) > 0)
            elpis_dcache_put(p->w->ctx->dcache, &p->deleg, p->deleg.ttl,
                             p->deleg.zone.labels == 1);
        p->state = ELPIS_TS_SEND;
        elpis_task_step(p);
    }
}

/*
 * Look up one of a nameserver's addresses for `t`, as an address and nothing
 * more (addr_only).  Marked after elpis_task_child() returns, which is in
 * time: a child only starts on the next turn of the loop.
 */
static int nsaddr_child(elpis_task_t *t, const elpis_name_t *ns, uint16_t type)
{
    elpis_task_t *c = elpis_task_child(t, ns, type, nsaddr_done, NULL);

    if (c == NULL)
        return 0;
    c->addr_only = 1;
    return 1;
}

/* ================================================================== */
/* Response handling                                                   */
/* ================================================================== */

typedef enum {
    RESP_ANSWER, RESP_CNAME, RESP_DNAME, RESP_REFERRAL, RESP_NODATA,
    RESP_NXDOMAIN, RESP_UNUSABLE, RESP_LAME
} resp_kind_t;

/*
 * Keep what a signed referral says about the child's DS.
 *
 * A referral from a signed parent carries the child's DS set, or the NSEC or
 * NSEC3 proving there is none, because RFC 4035 section 3.1.4 says it must.
 * That is the same data a DS query returns -- and the validator used to ask
 * for it anyway, one zone at a time, a full round trip to the parent after
 * the answer was already in hand.  www.baidu.com crosses three unsigned com
 * zones, and waited on three sequential DS queries to com for proofs it had
 * been given on the way down.
 *
 * Nothing here is trusted yet.  The DS set is cached unchecked and verified
 * against the parent's keys when the chain is walked, exactly as a fetched
 * one is; the denial is kept in the layout cache_negative() uses, and
 * denial_proves_cut() verifies it before believing it.
 */
static void cache_referral_ds(elpis_task_t *t, const elpis_msg_t *m,
                              const elpis_name_t *child)
{
    elpis_worker_t *w = t->w;
    const elpis_conf_t *c = &w->ctx->conf;
    elpis_rrset_buf_t *b = w->rrbuf;
    elpis_rr_iter_t it;
    elpis_rr_t rr;
    int drop = 0;
    uint32_t ds_ttl = 0xFFFFFFFFu, deny_ttl = 0xFFFFFFFFu;
    size_t rdlen;
    int signed_denial = 0;

    if (!c->dnssec)
        return;

    elpis_rr_iter(&it, m, ELPIS_SEC_AUTHORITY);
    while (elpis_rr_next(&it, &rr, &drop) == ELPIS_OK) {
        if (rr.klass != t->qclass)
            continue;
        if (rr.type == ELPIS_T_DS && elpis_name_eq(&rr.name, child)) {
            if (rr.ttl < ds_ttl)
                ds_ttl = rr.ttl;
        } else if (rr.type == ELPIS_T_NSEC || rr.type == ELPIS_T_NSEC3) {
            if (rr.ttl < deny_ttl)
                deny_ttl = rr.ttl;
        }
    }

    if (ds_ttl != 0xFFFFFFFFu) {
        unsigned pass;
        elpis_rrset_buf_init(b, child, ELPIS_T_DS, t->qclass,
                             elpis_clamp_ttl(c, ds_ttl));
        b->flags = ELPIS_RRF_AUTH;
        for (pass = 0; pass < 2; pass++) {
            elpis_rr_iter(&it, m, ELPIS_SEC_AUTHORITY);
            while (elpis_rr_next(&it, &rr, &drop) == ELPIS_OK) {
                if (rr.klass != t->qclass || !elpis_name_eq(&rr.name, child))
                    continue;
                if (pass == 0 ? rr.type != ELPIS_T_DS
                              : (rr.type != ELPIS_T_RRSIG || rr.rdlen <= 18 ||
                                 elpis_get16(m->wire + rr.rdoff) != ELPIS_T_DS))
                    continue;
                if (elpis_rdata_canonical(rr.type, m->wire, m->len, rr.rdoff,
                                          rr.rdlen, w->rd2, ELPIS_MAX_MSG,
                                          &rdlen, 1) != ELPIS_OK ||
                    rdlen > 0xFFFFu)
                    continue;
                if (pass == 0)
                    elpis_rrset_buf_add(b, w->rd2, (uint16_t)rdlen);
                else
                    elpis_rrset_buf_add_sig(b, w->rd2, (uint16_t)rdlen);
            }
        }
        /* Unsigned, it could only fail verification: let the DS query
         * fetch the signatures instead. */
        if (b->count > 0 && b->sigcount > 0)
            elpis_rcache_put_buf(w->ctx->rcache, b, c->serve_stale, 0);
        return;
    }

    if (deny_ttl == 0xFFFFFFFFu)
        return;                         /* an unsigned parent: nothing to keep */
    deny_ttl = elpis_clamp_neg_ttl(c, deny_ttl);
    if (deny_ttl == 0)
        return;

    elpis_rrset_buf_init(b, child, ELPIS_T_DS, t->qclass, deny_ttl);
    b->flags = ELPIS_RRF_NODATA | ELPIS_RRF_REFERRAL;
    {
        static const uint8_t no_soa = 0;
        elpis_rrset_buf_add(b, &no_soa, 1);
    }
    elpis_rr_iter(&it, m, ELPIS_SEC_AUTHORITY);
    while (elpis_rr_next(&it, &rr, &drop) == ELPIS_OK) {
        uint8_t item[ELPIS_MAX_NAME + 1024];
        uint8_t crd[1024];
        size_t need;
        elpis_name_t owner;

        if (rr.klass != t->qclass)
            continue;
        if (rr.type != ELPIS_T_NSEC && rr.type != ELPIS_T_NSEC3 &&
            rr.type != ELPIS_T_RRSIG)
            continue;
        if (rr.type == ELPIS_T_RRSIG) {
            uint16_t covered;
            if (rr.rdlen <= 18)
                continue;
            covered = elpis_get16(m->wire + rr.rdoff);
            if (covered != ELPIS_T_NSEC && covered != ELPIS_T_NSEC3)
                continue;
            signed_denial = 1;
        }
        if (elpis_rdata_canonical(rr.type, m->wire, m->len, rr.rdoff,
                                  rr.rdlen, crd, sizeof crd, &rdlen,
                                  0) != ELPIS_OK)
            continue;
        owner = rr.name;
        elpis_name_lower(&owner);
        need = 3u + owner.len + rdlen;
        if (need > sizeof item)
            continue;
        elpis_put16(item, rr.type);
        item[2] = owner.len;
        memcpy(item + 3, owner.d, owner.len);
        memcpy(item + 3 + owner.len, crd, rdlen);
        elpis_rrset_buf_add(b, item, (uint16_t)need);
    }
    if (b->count > 1 && signed_denial)
        elpis_rcache_put_buf(w->ctx->rcache, b, c->serve_stale, 0);
}

/* Harvest a referral: NS records in the authority section plus their glue. */
static int absorb_referral(elpis_task_t *t, const elpis_msg_t *m,
                           const elpis_name_t *zone, elpis_name_t *newzone)
{
    elpis_rr_iter_t it;
    elpis_rr_t rr;
    int drop = 0;
    int have = 0;
    elpis_deleg_t nd;
    uint32_t ttl = 0xFFFFFFFFu;

    memset(&nd, 0, sizeof nd);

    elpis_rr_iter(&it, m, ELPIS_SEC_AUTHORITY);
    while (elpis_rr_next(&it, &rr, &drop) == ELPIS_OK) {
        elpis_name_t target;
        uint8_t rd[ELPIS_MAX_NAME + 8];
        size_t rdlen;

        if (rr.type != ELPIS_T_NS || rr.klass != t->qclass)
            continue;
        /* The delegation must come from inside the zone we asked. */
        if (!in_bailiwick(&rr.name, zone))
            continue;
        /* And it must be strictly below it, or it is not a referral at all. */
        if (elpis_name_eq(&rr.name, zone))
            continue;
        /*
         * And it must be a cut above the name being resolved.  An answer can
         * carry NS records for some other zone -- nic.uk answers www.gov.uk
         * with a CNAME into service.gov.uk and that zone's NS set alongside --
         * and taking those as a referral sent www.gov.uk to servers that
         * refuse it, every one of them, and the lookup ended in SERVFAIL.
         */
        if (!elpis_name_is_subdomain(&t->qname, &rr.name))
            continue;
        if (elpis_rdata_canonical(ELPIS_T_NS, m->wire, m->len, rr.rdoff,
                                  rr.rdlen, rd, sizeof rd, &rdlen, 1) != ELPIS_OK)
            continue;
        if (elpis_rdata_target(ELPIS_T_NS, rd, rdlen, &target) != ELPIS_OK)
            continue;

        if (!have) {
            nd.zone = rr.name;
            elpis_name_lower(&nd.zone);
            have = 1;
        } else if (!elpis_name_eq(&nd.zone, &rr.name)) {
            continue;              /* one zone cut per referral */
        }
        elpis_name_lower(&target);
        elpis_deleg_add_ns(&nd, &target);
        if (rr.ttl < ttl)
            ttl = rr.ttl;
    }

    if (!have || nd.nns == 0)
        return 0;

    /* Glue, accepted only for names inside the child zone. */
    elpis_rr_iter(&it, m, ELPIS_SEC_ADDITIONAL);
    while (elpis_rr_next(&it, &rr, &drop) == ELPIS_OK) {
        uint8_t ip[16];
        if (rr.klass != t->qclass)
            continue;
        if (rr.type == ELPIS_T_A && rr.rdlen == 4) {
            memcpy(ip, m->wire + rr.rdoff, 4);
            if (elpis_deleg_find_ns(&nd, &rr.name) != NULL)
                elpis_deleg_add_addr(&nd, &rr.name, ip, AF_INET, ELPIS_NSF_GLUE);
        } else if (rr.type == ELPIS_T_AAAA && rr.rdlen == 16) {
            memcpy(ip, m->wire + rr.rdoff, 16);
            if (elpis_deleg_find_ns(&nd, &rr.name) != NULL)
                elpis_deleg_add_addr(&nd, &rr.name, ip, AF_INET6, ELPIS_NSF_GLUE);
        }
    }

    if (ttl == 0xFFFFFFFFu)
        ttl = 3600;
    nd.ttl = elpis_clamp_ttl(&t->w->ctx->conf, ttl);
    nd.sec = ELPIS_SEC_UNCHECKED;

    /* Cache it, pinning the root's own children (the TLDs). */
    {
        int pin = (nd.zone.labels == 1);
        if (elpis_deleg_addr_count(&nd) > 0)
            elpis_dcache_put(t->w->ctx->dcache, &nd, nd.ttl, pin);
    }
    cache_referral_ds(t, m, &nd.zone);

    t->deleg = nd;
    t->have_deleg = 1;
    t->ntried = 0;
    t->rounds = 0;
    t->lame_nodata = 0;
    *newzone = nd.zone;
    return 1;
}

/* Copy a record out of a message into the task's accumulator. */
/*
 * Copy a record out of a message, in DNSSEC canonical form.
 *
 * The case folding matters more than it looks.  We randomise the case of the
 * question name (RFC 5452 "0x20"), and an authority is free to compress names
 * in its rdata against that question -- so a decompressed NS target can come
 * back as "a.gtld-servers.Net." purely because of our own randomisation.  The
 * signer signed the lowercase form, so anything that reaches the validator or
 * the cache has to be folded exactly as RFC 4034 section 6.2 specifies.
 *
 * The owner name needs the same treatment, for the client's sake rather than
 * the validator's.  An authority answers with the question as we sent it, so
 * the A records at the end of a CNAME chain came back owned by
 * "DIsTrO-gatEWAy-pROd.OL.EPicGAMEs.CoM.cdN.CLOudflaRE.nEt." -- a casing no
 * zone ever had, chosen by us, and then handed to the client beneath a CNAME
 * that points at the lowercase name.  The same chain served from the RRset
 * cache came out folded, so which one a client saw depended on timing.
 */
static int accept_rr(elpis_task_t *t, elpis_section_t sec,
                     const elpis_msg_t *m, const elpis_rr_t *rr)
{
    uint8_t *rd = t->w->rd1;
    size_t rdlen;
    int drop = 0;
    elpis_name_t owner = rr->name;

    elpis_name_lower(&owner);

    if (elpis_rdata_validate(rr->type, m->wire, m->len, rr->rdoff, rr->rdlen,
                             &drop) != ELPIS_OK)
        return ELPIS_EFORMAT;
    if (elpis_rdata_canonical(rr->type, m->wire, m->len, rr->rdoff, rr->rdlen,
                              rd, ELPIS_MAX_MSG, &rdlen, 1) != ELPIS_OK)
        return ELPIS_EFORMAT;
    if (rdlen > 0xFFFFu)
        return ELPIS_EFORMAT;
    if (elpis_rrlist_has(&t->ans, &owner, rr->type, rd, (uint16_t)rdlen))
        return ELPIS_OK;
    /*
     * Record which zone this came from while we still know: the delegation we
     * queried, when it covers the owner.  A CNAME chase restarts this task
     * against a new zone each hop, so by the time the validator looks at the
     * assembled answer this is the only place the provenance survives -- and
     * without it an unsigned RRset cannot be told apart from a stripped one.
     */
    t->ans.zone_labels =
        (t->have_deleg && elpis_name_covers(&t->deleg.zone, &owner))
            ? ELPIS_ZONE_STAMP(&t->deleg.zone) : 0;
    t->ans.tailored = t->resp_tailored;
    return elpis_rrlist_add(&t->ans, sec, &owner, rr->type, rr->klass,
                            elpis_clamp_ttl(&t->w->ctx->conf, rr->ttl),
                            rd, (uint16_t)rdlen);
}

/*
 * Into the RRset cache, and, when the validator asked for this lookup and the
 * set answers its question with TTL 0, onto the task as well.
 *
 * TTL 0 means use it for the transaction in progress and do not cache it
 * (RFC 1035 section 3.2.1), and elpis_rcache_put_buf() drops it.  But the
 * validator read DNSKEY and DS only out of that cache.  So a key set
 * published with TTL 0 was fetched, dropped, looked for, fetched again and
 * given up on.  mldsa44.dnstest.dev serves its DNSKEY that way, and every
 * name under it was SERVFAIL with EDE 9 (DNSKEY Missing), though the fetch
 * itself had worked.  The transaction in progress is the validation that
 * waits on this lookup, so the set is held for that and nothing else:
 * val_child_done() hands it over.  No client is answered from it, and
 * serve-stale never sees it.
 *
 * Held as the cache would have stored it, the same layout and flags, so a
 * denial marker or a CNAME reads back exactly as one from the cache would.
 */
static void cache_rrset(elpis_task_t *t, const elpis_rrset_buf_t *b)
{
    elpis_worker_t *w = t->w;

    elpis_rcache_put_buf(w->ctx->rcache, b, w->ctx->conf.serve_stale, 0);

    if (b->ttl != 0 || !t->hold_uncached ||
        !elpis_name_eq(&b->name, &t->orig_qname))
        return;
    if (b->type != t->orig_qtype && b->type != ELPIS_T_CNAME &&
        b->type != ELPIS_T_NXNAME)
        return;
    if (t->held == NULL)
        t->held = (elpis_rrset_buf_t *)elpis_malloc(sizeof *t->held);
    if (t->held != NULL)
        elpis_rrset_buf_copy(t->held, b);
}

/* Cache each RRset we just learned, grouped by (owner, type). */
static void cache_message_rrsets(elpis_task_t *t, const elpis_msg_t *m,
                                 const elpis_name_t *zone, elpis_section_t sec)
{
    elpis_worker_t *w = t->w;
    const elpis_conf_t *c = &w->ctx->conf;
    elpis_rr_iter_t it, it2;
    elpis_rr_t rr, rr2;
    int drop = 0;
    unsigned done[64];
    unsigned ndone = 0;
    unsigned idx = 0;

    /* Tailored to one client subnet: see elpis_task's ECS fields. */
    if (t->resp_tailored)
        return;

    elpis_rr_iter(&it, m, sec);
    while (elpis_rr_next(&it, &rr, &drop) == ELPIS_OK) {
        elpis_rrset_buf_t *b = w->rrbuf;
        unsigned i;
        int seen = 0;
        uint32_t ttl;

        idx++;
        for (i = 0; i < ndone; i++)
            if (done[i] == idx) { seen = 1; break; }
        if (seen)
            continue;
        if (rr.type == ELPIS_T_RRSIG || rr.type == ELPIS_T_OPT)
            continue;
        if (rr.klass != t->qclass)
            continue;
        if (!in_bailiwick(&rr.name, zone))
            continue;
        if (elpis_type_is_meta(rr.type))
            continue;

        ttl = elpis_clamp_ttl(c, rr.ttl);
        /*
         * Always unchecked.  Nothing off the wire has been validated yet, and
         * t->sec is not a verdict on it: following a cached CNAME copies that
         * CNAME's status into the task, so after a secure one every record
         * fetched from the target zone was filed as proven -- and a DS or
         * DNSKEY marked secure is one the validator takes without looking.
         * Verdicts go back into this cache from the validator, per RRset.
         */
        elpis_rrset_buf_init(b, &rr.name, rr.type, rr.klass, ttl);
        b->flags = (uint8_t)(ELPIS_RRF_AUTH |
                             (t->resp_local ? ELPIS_RRF_ECS_LOCAL : 0u));
        /* Which zone served it, as accept_rr() stamps the live copy. */
        b->zone_labels = ELPIS_ZONE_STAMP(zone);

        /*
         * Gather the RRset, then its signatures, in two passes.  The records
         * arrive in whatever order the authority chose, and the buffer keeps
         * data ahead of signatures -- a single interleaved pass would silently
         * drop every data record that followed the first RRSIG.
         */
        {
            unsigned pass;
            unsigned j = 0;
            uint8_t *rd = w->rd2;
            size_t rdlen;

            for (pass = 0; pass < 2; pass++) {
                j = 0;
                elpis_rr_iter(&it2, m, sec);
                while (elpis_rr_next(&it2, &rr2, &drop) == ELPIS_OK) {
                    j++;
                    if (rr2.klass != rr.klass)
                        continue;
                    if (!elpis_name_eq(&rr2.name, &rr.name))
                        continue;

                    if (pass == 0) {
                        if (rr2.type != rr.type)
                            continue;
                        if (elpis_rdata_canonical(rr2.type, m->wire, m->len,
                                                  rr2.rdoff, rr2.rdlen, rd,
                                                  ELPIS_MAX_MSG, &rdlen, 1) != ELPIS_OK)
                            continue;
                        if (rdlen <= 0xFFFFu)
                            elpis_rrset_buf_add(b, rd, (uint16_t)rdlen);
                        if (ndone < ELPIS_ARRAY_LEN(done))
                            done[ndone++] = j;
                        if (rr2.ttl < b->ttl)
                            b->ttl = elpis_clamp_ttl(c, rr2.ttl);
                    } else {
                        if (rr2.type != ELPIS_T_RRSIG || rr2.rdlen <= 18)
                            continue;
                        if (elpis_get16(m->wire + rr2.rdoff) != rr.type)
                            continue;
                        if (elpis_rdata_canonical(rr2.type, m->wire, m->len,
                                                  rr2.rdoff, rr2.rdlen, rd,
                                                  ELPIS_MAX_MSG, &rdlen, 1) != ELPIS_OK)
                            continue;
                        if (rdlen <= 0xFFFFu)
                            elpis_rrset_buf_add_sig(b, rd, (uint16_t)rdlen);
                    }
                }
            }
        }

        if (b->count > 0)
            cache_rrset(t, b);
    }
}

/*
 * Carry the denial itself into the task, with the signatures over it.
 *
 * Without this the validator saw a negative answer as one unsigned SOA and
 * nothing else: no NSEC, no NSEC3, and none of the authority-section RRSIGs.
 * An unsigned set makes tally() decide the answer is insecure, and it decides
 * that before check_denial() is ever called -- so the denial proof code ran
 * for nothing, no negative answer was ever validated, and none carried AD.
 *
 * That is the hole DNSSEC exists to close: a signed zone saying "that name
 * does not exist" was taken on trust, so anyone able to put a response on the
 * wire could deny any name in any signed zone and be believed.
 */
static void copy_denial_records(elpis_task_t *t, const elpis_msg_t *m)
{
    elpis_rr_iter_t it;
    elpis_rr_t rr;
    int drop = 0;

    /*
     * The worker's scratch, not the stack: this was a 64 KiB frame, deep in
     * the callbacks under a reply, and a thread stack is 128 KiB on musl.
     * Nothing else holds rd2 across this call.
     */
    uint8_t *rd = t->w->rd2;

    elpis_rr_iter(&it, m, ELPIS_SEC_AUTHORITY);
    while (elpis_rr_next(&it, &rr, &drop) == ELPIS_OK) {
        size_t rdlen;

        if (rr.klass != t->qclass)
            continue;
        if (rr.type != ELPIS_T_NSEC && rr.type != ELPIS_T_NSEC3 &&
            rr.type != ELPIS_T_RRSIG)
            continue;
        /*
         * Uncompressed and in canonical form: these are about to be verified,
         * and a name left compressed points into a message that will not be
         * there by then.
         */
        if (elpis_rdata_canonical(rr.type, m->wire, m->len, rr.rdoff,
                                  rr.rdlen, rd, ELPIS_MAX_MSG, &rdlen, 1) != ELPIS_OK)
            continue;
        if (rdlen > 0xFFFFu)
            continue;
        rrlist_add_stamped(t, ELPIS_SEC_AUTHORITY, &rr.name, rr.type,
                           rr.klass, rr.ttl, rd, (uint16_t)rdlen);
    }
}

/*
 * The other reply that needs its NSEC or NSEC3 records: a positive one, or a
 * CNAME, that a wildcard answered.  They prove that the name itself does not
 * exist, without which the validator refuses the expansion.  Only for a reply
 * with such a record in it, since every record taken in here has to validate,
 * and only the proof, not the rest of the authority section's signatures.
 *
 * Two links of one chain can bring the same NSEC twice.  A different one at
 * the same owner is left out: together they would match neither signature.
 */
static void copy_wildcard_proof(elpis_task_t *t, const elpis_msg_t *m,
                                const elpis_name_t *zone)
{
    elpis_rr_iter_t it;
    elpis_rr_t rr;
    uint8_t *rd = t->w->rd2;
    int drop = 0, expanded = 0;

    if (!t->client_do && !t->w->ctx->conf.dnssec)
        return;
    elpis_rr_iter(&it, m, ELPIS_SEC_ANSWER);
    while (!expanded && elpis_rr_next(&it, &rr, &drop) == ELPIS_OK)
        expanded = rr.type == ELPIS_T_RRSIG && rr.rdlen >= 19 &&
                   elpis_labels_expand(&rr.name, m->wire[rr.rdoff + 3]);
    if (!expanded)
        return;

    elpis_rr_iter(&it, m, ELPIS_SEC_AUTHORITY);
    while (elpis_rr_next(&it, &rr, &drop) == ELPIS_OK) {
        size_t rdlen;
        uint16_t type = rr.type;

        if (rr.klass != t->qclass || !in_bailiwick(&rr.name, zone))
            continue;
        if (type == ELPIS_T_RRSIG && rr.rdlen >= 19)
            type = elpis_get16(m->wire + rr.rdoff);
        if (type != ELPIS_T_NSEC && type != ELPIS_T_NSEC3)
            continue;
        if (elpis_rdata_canonical(rr.type, m->wire, m->len, rr.rdoff,
                                  rr.rdlen, rd, ELPIS_MAX_MSG, &rdlen, 1) != ELPIS_OK ||
            rdlen > 0xFFFFu)
            continue;
        if (elpis_rrlist_has(&t->ans, &rr.name, rr.type, rd, (uint16_t)rdlen))
            continue;
        if (rr.type != ELPIS_T_RRSIG &&
            ans_has_rrset(t, ELPIS_SEC_AUTHORITY, &rr.name, rr.type))
            continue;
        rrlist_add_stamped(t, ELPIS_SEC_AUTHORITY, &rr.name, rr.type,
                           rr.klass, elpis_clamp_ttl(&t->w->ctx->conf, rr.ttl),
                           rd, (uint16_t)rdlen);
    }
}

/* Find the SOA that proves a negative answer and cache the marker. */
static void cache_negative(elpis_task_t *t, const elpis_msg_t *m, int nxdomain)
{
    elpis_worker_t *w = t->w;
    const elpis_conf_t *c = &w->ctx->conf;
    elpis_rr_iter_t it;
    elpis_rr_t rr;
    int drop = 0;

    t->denial_tag = 0;
    elpis_rr_iter(&it, m, ELPIS_SEC_AUTHORITY);
    while (elpis_rr_next(&it, &rr, &drop) == ELPIS_OK) {
        uint8_t rd[ELPIS_MAX_NAME * 2 + 64];
        uint8_t blob[ELPIS_MAX_NAME * 3 + 96];
        size_t rdlen;
        uint32_t minimum, ttl;
        elpis_rrset_buf_t *b = w->rrbuf;
        const uint8_t *rdp;
        uint16_t rdl;

        if (rr.type != ELPIS_T_SOA || rr.klass != t->qclass)
            continue;
        if (!elpis_name_is_subdomain(&t->qname, &rr.name))
            continue;
        if (elpis_rdata_canonical(ELPIS_T_SOA, m->wire, m->len, rr.rdoff,
                                  rr.rdlen, rd, sizeof rd, &rdlen, 1) != ELPIS_OK)
            continue;
        if (rdlen < 20)
            continue;

        /* RFC 2308: negative TTL is min(SOA TTL, SOA MINIMUM). */
        minimum = elpis_get32(rd + rdlen - 4);
        ttl = rr.ttl < minimum ? rr.ttl : minimum;
        ttl = elpis_clamp_neg_ttl(c, ttl);
        /*
         * A TTL of zero means "do not cache this", not "this proves nothing".
         * It used to return here, before the SOA and the NSEC3 records went
         * into the answer, so a signed zone publishing its SOA with TTL 0 --
         * esdm.go.id does -- had every "no data" served with its proof
         * stripped: unsigned at best, and refused once an empty answer from a
         * signed zone was.  The proof goes into the answer either way; only
         * the cache entry is skipped.
         *
         * Unless the validator is waiting on this lookup.  It reads a denial
         * of DS only as this marker, so the marker is built anyway and held
         * for it (see cache_rrset()).  The cache still does not keep it.
         */
        if ((ttl == 0 && !t->hold_uncached) ||
            1u + rr.name.len + rdlen > sizeof blob || t->resp_tailored)
            goto answer;
        blob[0] = rr.name.len;
        memcpy(blob + 1, rr.name.d, rr.name.len);
        memcpy(blob + 1 + rr.name.len, rd, rdlen);
        rdp = blob;
        rdl = (uint16_t)(1u + rr.name.len + rdlen);

        /* Unchecked, for the reason cache_message_rrsets() gives. */
        elpis_rrset_buf_init(b, &t->qname,
                             nxdomain ? (uint16_t)ELPIS_T_NXNAME : t->qtype,
                             t->qclass, ttl);
        b->flags = nxdomain ? ELPIS_RRF_NXDOMAIN : ELPIS_RRF_NODATA;
        if (t->resp_local)
            b->flags |= ELPIS_RRF_ECS_LOCAL;
        elpis_rrset_buf_add(b, rdp, rdl);
        /*
         * Keep the proof with the marker, not just the SOA.  The descent
         * checks a positive DS against the parent's keys itself, because DS
         * lookups deliberately do not re-enter the validator; a negative DS
         * answer got no such treatment, and the records proving it were
         * dropped after answering the client.  Stored as type, owner length,
         * owner, rdata, after the SOA in slot 0 -- readers of the SOA are
         * unaffected.
         */
        {
            elpis_rr_iter_t it2;
            elpis_rr_t rr2;
            int d2 = 0;
            elpis_rr_iter(&it2, m, ELPIS_SEC_AUTHORITY);
            while (elpis_rr_next(&it2, &rr2, &d2) == ELPIS_OK) {
                uint8_t item[ELPIS_MAX_NAME + 1024];
                uint8_t crd[1024];
                size_t  crdlen, need;

                if (rr2.klass != t->qclass)
                    continue;
                if (rr2.type != ELPIS_T_NSEC && rr2.type != ELPIS_T_NSEC3 &&
                    rr2.type != ELPIS_T_RRSIG)
                    continue;
                if (elpis_rdata_canonical(rr2.type, m->wire, m->len, rr2.rdoff,
                                          rr2.rdlen, crd, sizeof crd,
                                          &crdlen, 0) != ELPIS_OK)
                    continue;
                need = 3u + rr2.name.len + crdlen;
                if (need > sizeof item)
                    continue;
                elpis_put16(item, rr2.type);
                item[2] = rr2.name.len;
                memcpy(item + 3, rr2.name.d, rr2.name.len);
                memcpy(item + 3 + rr2.name.len, crd, crdlen);
                elpis_rrset_buf_add(b, item, (uint16_t)need);
            }
        }
        cache_rrset(t, b);
        t->denial_tag = ttl != 0 ? denial_digest(b) : 0;

answer:
        /* Carry the SOA into the reply so the client sees the proof, and the
         * denial records with it so the validator can check that proof. */
        rrlist_add_stamped(t, ELPIS_SEC_AUTHORITY, &rr.name, ELPIS_T_SOA,
                           rr.klass, ttl, rd, (uint16_t)rdlen);
        copy_denial_records(t, m);
        return;
    }
}

static resp_kind_t classify(elpis_task_t *t, const elpis_msg_t *m,
                            const elpis_name_t *zone)
{
    elpis_rr_iter_t it;
    elpis_rr_t rr;
    int drop = 0;
    int saw_answer = 0, saw_cname = 0, saw_ns = 0, saw_soa = 0;
    unsigned rcode = elpis_msg_rcode(m);

    elpis_rr_iter(&it, m, ELPIS_SEC_ANSWER);
    while (elpis_rr_next(&it, &rr, &drop) == ELPIS_OK) {
        if (rr.klass != t->qclass)
            continue;
        if (!in_bailiwick(&rr.name, zone))
            continue;
        if (!elpis_name_eq(&rr.name, &t->qname))
            continue;
        if (rr.type == t->qtype)
            saw_answer = 1;
        else if (rr.type == ELPIS_T_CNAME && t->qtype != ELPIS_T_CNAME)
            saw_cname = 1;
    }

    /*
     * A DNAME whose owner is a proper ancestor of the question rewrites the
     * whole subtree (RFC 6672).  It is checked before anything else because a
     * conforming server sends the DNAME and the synthesised CNAME together,
     * and we want to follow the DNAME rather than trust the CNAME.
     */
    elpis_rr_iter(&it, m, ELPIS_SEC_ANSWER);
    while (elpis_rr_next(&it, &rr, &drop) == ELPIS_OK) {
        if (rr.klass != t->qclass || rr.type != ELPIS_T_DNAME)
            continue;
        if (!in_bailiwick(&rr.name, zone))
            continue;
        if (elpis_name_eq(&rr.name, &t->qname))
            continue;                   /* a DNAME does not cover its owner */
        if (elpis_name_is_subdomain(&t->qname, &rr.name))
            return RESP_DNAME;
    }

    elpis_rr_iter(&it, m, ELPIS_SEC_AUTHORITY);
    while (elpis_rr_next(&it, &rr, &drop) == ELPIS_OK) {
        if (rr.klass != t->qclass)
            continue;
        if (rr.type == ELPIS_T_SOA)
            saw_soa = 1;
        else if (rr.type == ELPIS_T_NS && in_bailiwick(&rr.name, zone) &&
                 !elpis_name_eq(&rr.name, zone))
            saw_ns = 1;
    }

    if (rcode == ELPIS_RC_NXDOMAIN)
        return saw_cname ? RESP_CNAME : RESP_NXDOMAIN;
    if (saw_answer)
        return RESP_ANSWER;
    /*
     * Some parents answer a DS query with a referral to the child instead of
     * an authoritative "no such DS".  Descending would send the query to the
     * one zone that cannot answer it, so take it as NODATA and let the
     * validator treat the delegation as unsigned.
     */
    if (t->qtype == ELPIS_T_DS && saw_ns && !saw_cname) {
        elpis_rr_iter_t it2;
        elpis_rr_t rr2;
        int d2 = 0;
        elpis_rr_iter(&it2, m, ELPIS_SEC_AUTHORITY);
        while (elpis_rr_next(&it2, &rr2, &d2) == ELPIS_OK) {
            if (rr2.type == ELPIS_T_NS && elpis_name_eq(&rr2.name, &t->qname))
                return RESP_NODATA;
        }
    }
    if (saw_cname)
        return RESP_CNAME;
    if (saw_ns && !(m->hdr.flags & ELPIS_FLAG_AA))
        return RESP_REFERRAL;
    if (saw_ns && !saw_soa)
        return RESP_REFERRAL;
    if (saw_soa)
        return RESP_NODATA;
    if (m->hdr.flags & ELPIS_FLAG_AA)
        return RESP_NODATA;
    return RESP_UNUSABLE;
}

/*
 * A reply that says nothing, in one of the two ways a load balancer says
 * nothing about a type it does not serve: 1 for NOERROR with no record in
 * answer or authority, 2 for a referral back to the zone we asked -- its own
 * NS records, and nothing else.  0 for anything else.  Neither is set AA; an
 * authoritative one is already a plain NODATA to classify().
 */
static int lame_nodata_shape(const elpis_task_t *t, const elpis_msg_t *m,
                             const elpis_name_t *zone)
{
    elpis_rr_iter_t it;
    elpis_rr_t rr;
    int drop = 0, ns = 0;

    if (elpis_msg_rcode(m) != ELPIS_RC_NOERROR ||
        (m->hdr.flags & (ELPIS_FLAG_AA | ELPIS_FLAG_TC)) ||
        m->hdr.ancount != 0)
        return 0;
    elpis_rr_iter(&it, m, ELPIS_SEC_AUTHORITY);
    while (elpis_rr_next(&it, &rr, &drop) == ELPIS_OK) {
        if (rr.klass != t->qclass || rr.type != ELPIS_T_NS ||
            !elpis_name_eq(&rr.name, zone))
            return 0;
        ns = 1;
    }
    return ns ? 2 : 1;
}

/*
 * Answer "no data" for the question in hand, made up rather than read off
 * the wire: see lame_nodata and ELPIS_QUIRK_*.  Straight to the validator,
 * which judges an empty answer by whether the zone is signed -- insecure if
 * it is not, refused if it is, since a signed zone's "no data" comes with a
 * proof and this has none.
 */
static void synth_nodata(elpis_task_t *t)
{
    elpis_out_cancel(t);
    t->rcode = ELPIS_RC_NOERROR;
    t->synth_nodata = 1;
    t->state = ELPIS_TS_VALIDATE;
}

/*
 * This response is part of the answer: carry what its subnet made of it into
 * the task, so the answer is cached where it belongs.
 */
static void note_ecs(elpis_task_t *t, const elpis_outq_t *q)
{
    if (t->resp_tailored) {
        t->ecs_tailored = 1;
        if (q->ecs_scope > t->ecs_scope)
            t->ecs_scope = q->ecs_scope;
    }
    if (t->resp_local)
        t->ecs_local = 1;
}

static void next_server(elpis_task_t *t, int ede)
{
    if (t->ede < 0)
        t->ede = ede;
    t->state = ELPIS_TS_SEND;
    elpis_task_step(t);
}

void elpis_resolver_on_response(elpis_task_t *t, elpis_outq_t *q,
                                const elpis_msg_t *m)
{
    elpis_worker_t *w = t->w;
    elpis_name_t zone;
    unsigned rcode = elpis_msg_rcode(m);
    resp_kind_t kind;

    if (t->state == ELPIS_TS_DEAD)
        return;
    /* A final reply, whatever it says -- a truncated one or a BADCOOKIE is
     * a request to ask again, and never gets here. */
    elpis_task_note_answered(t, &q->server);

    /*
     * Tailored to this resolution's client subnet, or the view from here for
     * want of one: what caches the records below needs to know which.
     */
    t->resp_tailored = (q->used_ecs && q->ecs_scope > 0 && t->ecs.family != 0)
                           ? 1u : 0u;
    t->resp_local = q->ecs_local;

    zone = t->have_deleg ? t->deleg.zone : elpis_name_root;

    switch (rcode) {
    case ELPIS_RC_NOERROR:
    case ELPIS_RC_NXDOMAIN:
        break;
    case ELPIS_RC_REFUSED:
        /* The server does not serve this zone: it is lame for us. */
        elpis_infra_set_flag(w->ctx->infra, &q->server, ELPIS_INF_LAME, 1);
        next_server(t, ELPIS_EDE_NOT_AUTHORITATIVE);
        return;
    case ELPIS_RC_SERVFAIL:
        next_server(t, ELPIS_EDE_NETWORK_ERROR);
        return;
    case ELPIS_RC_FORMERR:
    case ELPIS_RC_NOTIMP:
        next_server(t, ELPIS_EDE_NOT_SUPPORTED);
        return;
    default:
        next_server(t, ELPIS_EDE_OTHER);
        return;
    }

    /*
     * A QNAME-minimisation probe only ever asks about an ancestor name.  Any
     * outcome other than a referral means we have gone as deep as this zone
     * goes, so drop the minimisation and ask the real question here.
     */
    if (t->qmin_probe) {
        elpis_name_t saved_zone = zone;
        int descended = 0;

        if (rcode == ELPIS_RC_NOERROR)
            descended = absorb_referral(t, m, &saved_zone, &zone);

        t->qmin_probe = 0;
        /*
         * t->qname and t->qtype were already restored when the probe was
         * sent -- the shortened name only ever existed inside out_send().
         * Resetting them to orig_qname here would throw away a CNAME target
         * mid-chase and send the resolution back to the start.
         */

        if (rcode == ELPIS_RC_NXDOMAIN) {
            /*
             * RFC 8020: no name below a non-existent name exists.  In strict
             * mode that is the answer; otherwise fall back to the full name,
             * because some authoritative servers answer NXDOMAIN for empty
             * non-terminals.
             */
            if (w->ctx->conf.qname_min_strict) {
                t->rcode = ELPIS_RC_NXDOMAIN;
                cache_negative(t, m, 1);
                t->state = ELPIS_TS_VALIDATE;
                elpis_task_step(t);
                return;
            }
            t->qmin_active = 0;
        } else if (!descended) {
            t->qmin_active = 0;
        } else {
            t->referrals++;
            t->qmin_labels++;
        }
        t->ntried = 0;
        t->rounds = 0;
        t->state = ELPIS_TS_SEND;
        elpis_task_step(t);
        return;
    }

    kind = classify(t, m, &zone);

    /*
     * A forwarder is doing the recursion, so it never sends us a referral and
     * its answers are not authoritative.  Take what it gives us.
     */
    if (t->forwarding && kind == RESP_REFERRAL)
        kind = RESP_NODATA;

    switch (kind) {
    case RESP_REFERRAL: {
        elpis_name_t newzone;
        if (++t->referrals > w->ctx->conf.max_referrals) {
            elpis_task_fail(t, ELPIS_RC_SERVFAIL, ELPIS_EDE_OTHER);
            return;
        }
        if (!absorb_referral(t, m, &zone, &newzone)) {
            next_server(t, ELPIS_EDE_NOT_AUTHORITATIVE);
            return;
        }
        /* A referral that does not descend is a loop. */
        if (!elpis_name_is_subdomain(&newzone, &zone) ||
            elpis_name_eq(&newzone, &zone)) {
            next_server(t, ELPIS_EDE_NOT_AUTHORITATIVE);
            return;
        }
        t->state = ELPIS_TS_SEND;
        elpis_task_step(t);
        return;
    }

    case RESP_DNAME: {
        elpis_rr_iter_t it;
        elpis_rr_t rr;
        int drop = 0;
        elpis_name_t target, newname;
        int done = 0;

        elpis_rr_iter(&it, m, ELPIS_SEC_ANSWER);
        while (elpis_rr_next(&it, &rr, &drop) == ELPIS_OK) {
            uint8_t rd[ELPIS_MAX_NAME + 8];
            size_t rdlen;

            if (rr.klass != t->qclass || rr.type != ELPIS_T_DNAME)
                continue;
            if (!in_bailiwick(&rr.name, &zone) ||
                !elpis_name_is_subdomain(&t->qname, &rr.name) ||
                elpis_name_eq(&rr.name, &t->qname))
                continue;
            if (elpis_rdata_canonical(ELPIS_T_DNAME, m->wire, m->len, rr.rdoff,
                                      rr.rdlen, rd, sizeof rd, &rdlen, 1) != ELPIS_OK)
                continue;
            if (elpis_rdata_target(ELPIS_T_DNAME, rd, rdlen, &target) != ELPIS_OK)
                continue;
            /*
             * RFC 6672 section 2.2: a substitution that would exceed 255
             * octets is answered YXDOMAIN, not silently truncated.
             */
            if (elpis_name_substitute(&t->qname, &rr.name, &target,
                                      &newname) != ELPIS_OK) {
                elpis_task_fail(t, ELPIS_RC_YXDOMAIN, ELPIS_EDE_OTHER);
                return;
            }
            accept_rr(t, ELPIS_SEC_ANSWER, m, &rr);

            /*
             * RFC 6672 section 3.4.1: include the CNAME the DNAME implies.
             * Clients that predate DNAME only understand the CNAME, and it
             * costs one record to keep them working.  It is synthesised here
             * rather than copied from the response so its correctness does
             * not depend on the server having sent one.
             */
            {
                uint8_t cn[ELPIS_MAX_NAME];
                memcpy(cn, newname.d, newname.len);
                t->ans.tailored = t->resp_tailored;
                elpis_rrlist_add(&t->ans, ELPIS_SEC_ANSWER, &t->qname,
                                 ELPIS_T_CNAME, t->qclass,
                                 elpis_clamp_ttl(&w->ctx->conf, rr.ttl),
                                 cn, newname.len);
            }
            done = 1;
            break;
        }
        if (!done) {
            next_server(t, ELPIS_EDE_OTHER);
            return;
        }

        note_ecs(t, q);
        cache_message_rrsets(t, m, &zone, ELPIS_SEC_ANSWER);

        elpis_name_lower(&newname);
        if (elpis_name_eq(&newname, &t->qname) ||
            ++t->restarts > ELPIS_MAX_CNAME_CHAIN) {
            elpis_task_fail(t, ELPIS_RC_SERVFAIL, ELPIS_EDE_OTHER);
            return;
        }
        t->qname       = newname;
        t->sec         = ELPIS_SEC_UNCHECKED;   /* as for a CNAME */
        t->have_deleg  = 0;
        t->ntried      = 0;
        t->rounds      = 0;
        t->referrals   = 0;
        t->qmin_active = w->ctx->conf.qname_minimisation ? 1u : 0u;
        t->qmin_labels = 0;
        t->state       = ELPIS_TS_LOOKUP;
        elpis_task_step(t);
        return;
    }

    case RESP_CNAME: {
        elpis_rr_iter_t it;
        elpis_rr_t rr;
        int drop = 0;
        elpis_name_t target;
        int found = 0;

        elpis_rr_iter(&it, m, ELPIS_SEC_ANSWER);
        while (elpis_rr_next(&it, &rr, &drop) == ELPIS_OK) {
            if (rr.klass != t->qclass || !in_bailiwick(&rr.name, &zone))
                continue;
            if (rr.type == ELPIS_T_CNAME && elpis_name_eq(&rr.name, &t->qname)) {
                uint8_t rd[ELPIS_MAX_NAME + 8];
                size_t rdlen;
                if (elpis_rdata_canonical(ELPIS_T_CNAME, m->wire, m->len,
                                          rr.rdoff, rr.rdlen, rd, sizeof rd,
                                          &rdlen, 1) != ELPIS_OK)
                    continue;
                if (elpis_rdata_target(ELPIS_T_CNAME, rd, rdlen, &target) != ELPIS_OK)
                    continue;
                accept_rr(t, ELPIS_SEC_ANSWER, m, &rr);
                found = 1;
                break;
            }
        }
        if (!found) {
            next_server(t, ELPIS_EDE_OTHER);
            return;
        }

        /* Also keep any records already present for the target. */
        elpis_rr_iter(&it, m, ELPIS_SEC_ANSWER);
        while (elpis_rr_next(&it, &rr, &drop) == ELPIS_OK) {
            if (rr.klass == t->qclass && in_bailiwick(&rr.name, &zone) &&
                rr.type != ELPIS_T_CNAME)
                accept_rr(t, ELPIS_SEC_ANSWER, m, &rr);
        }
        copy_wildcard_proof(t, m, &zone);
        note_ecs(t, q);
        cache_message_rrsets(t, m, &zone, ELPIS_SEC_ANSWER);

        /*
         * NXDOMAIN here speaks of the end of the chain (RFC 6604), and it
         * used to end the resolution, with the CNAME for all its proof.  The
         * rcode is not signed: set on an honest reply, it denied a target
         * that exists.  Followed like any other CNAME, the target is denied
         * by its own zone, with an SOA to cache it by.
         */
        elpis_name_lower(&target);
        if (elpis_name_eq(&target, &t->qname) ||
            ++t->restarts > ELPIS_MAX_CNAME_CHAIN) {
            elpis_task_fail(t, ELPIS_RC_SERVFAIL, ELPIS_EDE_OTHER);
            return;
        }
        t->qname = target;
        t->sec = ELPIS_SEC_UNCHECKED;   /* this link, whatever came before */
        t->have_deleg = 0;
        t->ntried = 0;
        t->rounds = 0;
        t->referrals = 0;
        t->qmin_active = w->ctx->conf.qname_minimisation ? 1u : 0u;
        t->qmin_labels = 0;
        t->state = ELPIS_TS_LOOKUP;
        elpis_task_step(t);
        return;
    }

    case RESP_ANSWER: {
        elpis_rr_iter_t it;
        elpis_rr_t rr;
        int drop = 0;

        elpis_rr_iter(&it, m, ELPIS_SEC_ANSWER);
        while (elpis_rr_next(&it, &rr, &drop) == ELPIS_OK) {
            if (rr.klass != t->qclass || !in_bailiwick(&rr.name, &zone))
                continue;
            if (rr.type == ELPIS_T_RRSIG && !t->client_do && !w->ctx->conf.dnssec)
                continue;
            accept_rr(t, ELPIS_SEC_ANSWER, m, &rr);
        }
        copy_wildcard_proof(t, m, &zone);
        note_ecs(t, q);
        cache_message_rrsets(t, m, &zone, ELPIS_SEC_ANSWER);
        t->aa = (m->hdr.flags & ELPIS_FLAG_AA) ? 1u : 0u;
        t->rcode = ELPIS_RC_NOERROR;
        t->state = ELPIS_TS_VALIDATE;
        elpis_task_step(t);
        return;
    }

    case RESP_NXDOMAIN:
        t->rcode = ELPIS_RC_NXDOMAIN;
        note_ecs(t, q);
        cache_negative(t, m, 1);
        cache_message_rrsets(t, m, &zone, ELPIS_SEC_AUTHORITY);
        t->state = ELPIS_TS_VALIDATE;
        elpis_task_step(t);
        return;

    case RESP_NODATA:
        t->rcode = ELPIS_RC_NOERROR;
        note_ecs(t, q);
        cache_negative(t, m, 0);
        cache_message_rrsets(t, m, &zone, ELPIS_SEC_AUTHORITY);
        t->state = ELPIS_TS_VALIDATE;
        elpis_task_step(t);
        return;

    case RESP_LAME:
        elpis_infra_set_flag(w->ctx->infra, &q->server, ELPIS_INF_LAME, 1);
        next_server(t, ELPIS_EDE_NOT_AUTHORITATIVE);
        return;

    case RESP_UNUSABLE:
    default: {
        const elpis_conf_t *c = &w->ctx->conf;
        int shape = t->forwarding || t->deleg_from_route
                        ? 0 : lame_nodata_shape(t, m, &zone);

        if (shape != 0) {
            unsigned quirks = elpis_quirks_for(c->quirk, c->nquirk, &zone);
            t->lame_nodata = 1;
            if (quirks & (shape == 1 ? ELPIS_QUIRK_EMPTY_NODATA
                                     : ELPIS_QUIRK_SELFREF_NODATA)) {
                synth_nodata(t);
                elpis_task_step(t);
                return;
            }
        }
        next_server(t, ELPIS_EDE_OTHER);
        return;
    }
    }
}

void elpis_resolver_on_timeout(elpis_task_t *t, elpis_outq_t *q)
{
    if (t->state == ELPIS_TS_DEAD)
        return;
    /* Which servers have gone quiet is the first thing anyone asks when
     * resolution slows down, and this is the only place it is known. */
    if (q != NULL)
        elpis_tm_timeout(&t->w->tm, &q->server);
    next_server(t, ELPIS_EDE_NO_REACHABLE_AUTH);
}

void elpis_resolver_on_error(elpis_task_t *t, elpis_outq_t *q, int ede)
{
    (void)q;
    if (t->state == ELPIS_TS_DEAD)
        return;
    next_server(t, ede);
}

/*
 * Put the question in flight on the wire again, to the same server: after
 * BADCOOKIE, or over TCP after a truncated reply.
 *
 * For a QNAME-minimisation probe that is the shortened name, which exists only
 * while the probe is being sent -- t->qname holds the real one.  Resending
 * t->qname asked the full question while the task still expected an answer
 * to the probe, and whatever came back was read as one.
 */
int elpis_task_resend(elpis_task_t *t, const elpis_addr_t *server,
                      int force_tcp)
{
    elpis_name_t real, probe;
    uint16_t realtype;
    int rc;

    if (t->qmin_probe &&
        elpis_name_suffix(&t->qname, t->qmin_labels + 1u, &probe) != 0)
        t->qmin_probe = 0;              /* as ELPIS_TS_SEND would have done */
    if (!t->qmin_probe)
        return elpis_out_send(t, server, force_tcp);

    real = t->qname;
    realtype = t->qtype;
    t->qname = probe;
    t->qtype = ELPIS_T_A;
    rc = elpis_out_send(t, server, force_tcp);
    t->qname = real;
    t->qtype = realtype;
    return rc;
}

/* ================================================================== */
/* The step function                                                   */
/* ================================================================== */

void elpis_task_step(elpis_task_t *t)
{
    elpis_worker_t *w = t->w;
    const elpis_conf_t *c = &w->ctx->conf;
    unsigned guard = 0;

    while (++guard < 64) {
        switch (t->state) {

        case ELPIS_TS_LOOKUP:
            if (t->depth == 0 && elpis_localzone_answer(t)) {
                t->state = ELPIS_TS_FINISH;
                continue;
            }
            /*
             * A refresh must not answer itself from the cache it was sent to
             * refresh.  Without this the RRset cache hands back the same
             * expired data, the message-cache entry is never replaced, and the
             * name is served stale for as long as anyone keeps asking for it.
             */
            if (!t->prefetch && cache_try(t)) {
                t->state = t->revalidate ? ELPIS_TS_VALIDATE : ELPIS_TS_FINISH;
                continue;
            }
            t->have_deleg = 0;
            t->state = ELPIS_TS_DELEG;
            continue;

        case ELPIS_TS_DELEG: {
            elpis_name_t start = t->qname;

            /*
             * A DS record lives in the parent zone, never in the child.
             * Looking up the delegation for the name itself would send the
             * query to the very servers that do not have it, and they answer
             * NODATA -- which a validator would read as "insecure".
             */
            if (t->qtype == ELPIS_T_DS && t->qname.len > 1)
                (void)elpis_name_parent(&t->qname, &start);
            /*
             * Warming or refreshing a TLD is asking the root about it.  From
             * the TLD's own pinned delegation, a refresh would only ever
             * hear from the servers it was sent to check.
             */
            else if (t->warming && t->qtype == ELPIS_T_NS &&
                     t->qname.labels == 1)
                elpis_name_init_root(&start);

            t->forwarding = 0;
            t->lame_nodata = 0;
            t->deleg_from_list = 0;
            {
                int route = elpis_route_deleg(c, &start, &t->deleg);
                /* The list already failed this resolution (SEND, below). */
                if (route == ELPIS_ROUTE_LISTED && t->list_off)
                    route = ELPIS_ROUTE_NONE;
                if (route != ELPIS_ROUTE_NONE) {
                    t->forwarding = route != ELPIS_ROUTE_STUB ? 1u : 0u;
                    t->deleg_from_route = 1;
                    if (route == ELPIS_ROUTE_LISTED) {
                        t->deleg_from_list = 1;
                        elpis_stat_inc(&w->stats.forwardlisted, 1);
                    }
                    t->have_deleg = 1;
                    t->ntried = 0;
                    t->rounds = 0;
                    t->qmin_active = 0;   /* never minimise to a forwarder */
                    t->qmin_labels = t->deleg.zone.labels;
                    t->state = ELPIS_TS_SEND;
                    continue;
                }
            }

            if (elpis_dcache_closest(w->ctx->dcache, &start,
                                     elpis_cached_now_s(), &t->deleg) != ELPIS_OK)
                t->deleg = w->ctx->root_hints;
            else {
                deleg_refresh(t);
                deleg_fill_nameless(t);
            }
            t->deleg_from_route = 0;
            t->have_deleg = 1;
            t->ntried = 0;
            t->rounds = 0;
            /*
             * Start minimising from the delegation we already have rather
             * than from the root: with a warm TLD cache that usually means a
             * single extra probe, not one per label.
             */
            if (c->qname_minimisation && t->qname.labels > t->deleg.zone.labels + 1u)
                t->qmin_active = 1;
            else
                t->qmin_active = 0;
            t->qmin_labels = t->deleg.zone.labels;
            t->state = ELPIS_TS_SEND;
            continue;
        }

        case ELPIS_TS_SEND: {
            elpis_addr_t server;
            elpis_infra_info_t sinf;
            elpis_name_t probe;
            int minimise = 0, chosen;

            if (elpis_cached_now_ms() - t->start_ms > c->query_total_ms) {
                elpis_task_fail(t, ELPIS_RC_SERVFAIL, ELPIS_EDE_NO_REACHABLE_AUTH);
                return;
            }
            if (!t->have_deleg) {
                t->state = ELPIS_TS_DELEG;
                continue;
            }
            /*
             * A zone whose servers never answer this type: say "no data" now
             * rather than after every one of them has timed out.
             */
            if ((t->qtype == ELPIS_T_HTTPS || t->qtype == ELPIS_T_SVCB) &&
                !t->forwarding && !t->deleg_from_route &&
                (elpis_quirks_for(c->quirk, c->nquirk, &t->deleg.zone) &
                 ELPIS_QUIRK_DROPS_SVCB)) {
                synth_nodata(t);
                continue;
            }
            /*
             * Decide what question to put on the wire before choosing who to
             * ask: a server is held down for the type it is asked, and a
             * minimisation probe goes out as A whatever the client asked.
             */
            if (t->qmin_active && t->qmin_labels < t->qname.labels) {
                unsigned keep = t->qmin_labels + 1u;
                if (keep < t->qname.labels &&
                    elpis_name_suffix(&t->qname, keep, &probe) == 0 &&
                    !qmin_known_inside(t, &probe))
                    minimise = 1;
                else
                    t->qmin_active = 0;
            }
            chosen = choose_server(t, minimise ? (uint16_t)ELPIS_T_A : t->qtype,
                                   &server, &sinf);
            if (chosen <= 0) {
                if (choose_nameless(t) != NULL) {
                    t->state = ELPIS_TS_NSADDR;
                    continue;
                }
                /*
                 * Every server has been asked, none gave an answer, and at
                 * least one said "nothing" in a load balancer's way.  That is
                 * what the zone has to say -- 1.1.1.1 answers the same -- and
                 * going round again only asks the same servers to say it
                 * again, until SERVFAIL.
                 */
                if (t->lame_nodata) {
                    synth_nodata(t);
                    continue;
                }
                /*
                 * Every resolver on the forward list has been asked, or is
                 * held down, and none gave an answer.  Ask the zone's own
                 * servers after all, from the root, like any other name: a
                 * zone the public resolvers can't reach may still answer
                 * us.  usda.gov did, on 2026-10-11, while Cloudflare on both
                 * families and Google over IPv6 answered it SERVFAIL.  Not
                 * another round of the list first: eight addresses at two
                 * providers are the retries already.  Once only, since
                 * list_off stays set through a CNAME and is handed to child
                 * lookups, which would only meet the same resolvers; and
                 * never for a configured route, which is the operator's
                 * choice.  What the resolvers said goes with them, or an
                 * NXDOMAIN from the zone would go out with their EDE.
                 */
                if (t->deleg_from_list) {
                    t->list_off = 1;
                    t->ede = -1;
                    t->have_deleg = 0;
                    elpis_stat_inc(&w->stats.forwardfallback, 1);
                    t->state = ELPIS_TS_DELEG;
                    continue;
                }
                /*
                 * Every address has been asked once and none gave a usable
                 * answer.  That used to be the end: SERVFAIL about a second
                 * in, with most of query-total-timeout unspent, and
                 * max-retries read from the config and never used.  A zone
                 * whose servers drop most queries -- intel.com's, from here,
                 * for a while -- failed more often than not.  Go round again;
                 * every timeout has doubled that server's estimate, so each
                 * round waits longer than the last, up to query-timeout.
                 */
                if (t->ntried > 0 && t->rounds < c->max_retries &&
                    next_round(t)) {
                    t->rounds++;
                    continue;
                }
                /*
                 * The servers left were held down: each has been silent for
                 * a while, so this is the SERVFAIL the full wait would have
                 * ended in, sooner and without the queries.
                 */
                if (chosen < 0) {
                    elpis_stat_inc(&w->stats.held, 1);
                    elpis_tm_turned_away(&w->tm, &t->deleg.zone);
                }
                elpis_task_fail(t, ELPIS_RC_SERVFAIL, ELPIS_EDE_NO_REACHABLE_AUTH);
                return;
            }
            mark_tried(t, &server);

            t->qmin_probe = 0;
            if (minimise) {
                elpis_name_t real = t->qname;
                uint16_t realtype = t->qtype;
                t->qname = probe;
                /*
                 * RFC 9156 allows any type for the probe; A is the least
                 * likely to upset a non-conforming authority.
                 */
                t->qtype = ELPIS_T_A;
                t->qmin_probe = 1;
                t->sends++;
                if (send_query(t, &server, &sinf) != ELPIS_OK) {
                    t->qname = real;
                    t->qtype = realtype;
                    t->qmin_probe = 0;
                    continue;
                }
                t->qname = real;
                t->qtype = realtype;
                t->state = ELPIS_TS_WAIT;
                return;
            }

            t->sends++;
            if (send_query(t, &server, &sinf) != ELPIS_OK)
                continue;               /* try the next server */
            t->state = ELPIS_TS_WAIT;
            return;
        }

        case ELPIS_TS_NSADDR: {
            elpis_nsrec_t *r = choose_nameless(t);
            elpis_name_t ns;
            int launched = 0;

            if (r == NULL) {
                t->state = ELPIS_TS_SEND;
                continue;
            }
            ns = r->name;
            /* Mark it now so we do not pick the same one again this pass. */
            r->flags = (uint8_t)(r->flags | ELPIS_NSF_NOADDR);

            if (c->do_ipv4 && nsaddr_child(t, &ns, ELPIS_T_A))
                launched++;
            if (c->do_ipv6 && nsaddr_child(t, &ns, ELPIS_T_AAAA))
                launched++;

            if (launched == 0) {
                t->state = ELPIS_TS_SEND;
                continue;
            }
            return;                     /* resumed from nsaddr_done() */
        }

        case ELPIS_TS_VALIDATE:
            if (elpis_val_start(t) != 0)
                return;                 /* validator needs more data */
            t->state = ELPIS_TS_FINISH;
            continue;

        case ELPIS_TS_FINISH:
            task_finish(t);
            return;

        case ELPIS_TS_WAIT:
        case ELPIS_TS_DEAD:
        case ELPIS_TS_INIT:
        default:
            return;
        }
    }

    elpis_task_fail(t, ELPIS_RC_SERVFAIL, ELPIS_EDE_OTHER);
}

/* ================================================================== */
/* Completion                                                          */
/* ================================================================== */

/* RFC 8914's names for the extended errors, for the log. */
static const char *ede_name(int ede)
{
    static const char *const k[] = {
        "Other", "Unsupported DNSKEY Algorithm", "Unsupported DS Digest Type",
        "Stale Answer", "Forged Answer", "DNSSEC Indeterminate",
        "DNSSEC Bogus", "Signature Expired", "Signature Not Yet Valid",
        "DNSKEY Missing", "RRSIGs Missing", "No Zone Key Bit Set",
        "NSEC Missing", "Cached Error", "Not Ready", "Blocked", "Censored",
        "Filtered", "Prohibited", "Stale NXDomain Answer",
        "Not Authoritative", "Not Supported", "No Reachable Authority",
        "Network Error", "Invalid Data"
    };
    if (ede < 0 || (unsigned)ede >= ELPIS_ARRAY_LEN(k))
        return "?";
    return k[ede];
}

/*
 * RFC 4035 section 3.2.1: RRSIG, NSEC and NSEC3 records go to a client that
 * set DO, or to one that asked for that type by name, and to nobody else.
 */
static int hidden_from_client(const elpis_task_t *t, const elpis_trr_t *rr)
{
    if (t->client_do)
        return 0;
    if (rr->type != ELPIS_T_RRSIG && rr->type != ELPIS_T_NSEC &&
        rr->type != ELPIS_T_NSEC3)
        return 0;
    return !(rr->section == (uint8_t)ELPIS_SEC_ANSWER &&
             rr->type == t->orig_qtype);
}

static void task_mkey(const elpis_task_t *t, elpis_mkey_t *k, uint8_t *folded)
{
    memcpy(folded, t->orig_qname.d, t->orig_qname.len);
    elpis_simd_lower(folded, folded, t->orig_qname.len);
    k->qname    = folded;
    k->qnamelen = t->orig_qname.len;
    k->qtype    = t->orig_qtype;
    k->qclass   = t->qclass;
    k->kflags   = (uint8_t)((t->client_do ? ELPIS_MK_DO : 0u) |
                            (t->client_cd ? ELPIS_MK_CD : 0u));
    elpis_mkey_shared(k);
    /* An answer tailored to the client subnet, or a refresh of one, is filed
     * under that subnet and nowhere else. */
    if (t->ecs.family != 0 && (t->ecs_tailored || t->ecs_refresh_tailored)) {
        k->ecs = t->ecs;
        k->ecs.scope = 0;
    }
    elpis_mkey_hash(k);
}

/*
 * May this NXDOMAIN go into the message cache?  Yes, unless it is a refresh
 * of an answer that said the name exists: that one has to be confirmed a few
 * times before it replaces the answer (refresh-nxdomain-confirmations), and
 * note_refresh_outcome() counts them.  A refresh of a cached NXDOMAIN is the
 * same answer again and simply replaces it.
 *
 * NXDOMAIN answers never went into the message cache at all, so each repeat
 * of a name that does not exist was a task and a trip to the RRset cache --
 * or, since that lookup was broken too, to the network.
 */
static int nxdomain_storable(const elpis_task_t *t)
{
    elpis_mkey_t k;
    uint8_t folded[ELPIS_MAX_NAME];

    if (!t->prefetch)
        return 1;
    task_mkey(t, &k, folded);
    return elpis_mcache_rcode(t->w->ctx->mcache, &k) == (int)ELPIS_RC_NXDOMAIN;
}

static void task_finish(elpis_task_t *t)
{
    elpis_worker_t *w = t->w;
    int withheld = 0, usable;

    if (t->state == ELPIS_TS_DEAD)
        return;
    t->state = ELPIS_TS_DEAD;

    elpis_out_cancel(t);
    elpis_timer_del(w->loop, &t->deadline);

    /*
     * RFC 4035 section 5.5: data that fails validation must not be handed to
     * the client at all.  SERVFAIL plus an extended error is the only honest
     * answer -- returning the records with AD clear would let a downstream
     * cache keep forged data.
     */
    if ((t->sec == ELPIS_SEC_BOGUS || t->val_unavailable) &&
        w->ctx->conf.dnssec && !w->ctx->conf.dnssec_permissive &&
        !t->client_cd) {
        char nb[ELPIS_MAX_NAME * 4];
        int forged = (t->sec == ELPIS_SEC_BOGUS);
        int ede = t->ede >= 0 ? t->ede : ELPIS_EDE_DNSSEC_BOGUS;

        /*
         * Say which RRset failed and why (see note_why() in dnssec.c).  This
         * used to name only the algorithm of the first signature anywhere in
         * the answer, which for a CNAME chain was seldom the link at fault.
         */
        elpis_logf_rl(ELPIS_LOG_WARN, ELPIS_DROP__MAX - 1, __FILE__, __LINE__,
                      "dnssec: %s for %s %s: %s (EDE %d %s); %s",
                      forged ? "bogus answer"
                             : "could not fetch validation material",
                      elpis_name_str(&t->orig_qname, nb, sizeof nb),
                      elpis_type_name(t->orig_qtype),
                      t->val_why != NULL ? t->val_why : "no reason recorded",
                      ede, ede_name(ede),
                      t->addr_only ? "used only as a nameserver's address"
                                   : "replying SERVFAIL");
        /*
         * Take the answer back out of the cache before dropping it.
         *
         * RRsets are cached as the message is parsed, which is long before
         * the chain has been walked -- so by the time a verdict of forged
         * arrives, the forged records are already in the cache with no verdict
         * on them.  The client that asked got SERVFAIL, correctly; every
         * client after it was served the records straight from cache without
         * revalidation, for as long as their TTL lasted.  The first query was
         * refused and the rest of them were not, which is the worst of both:
         * it looks like validation is working.
         */
        {
            unsigned k2;
            for (k2 = 0; k2 < t->ans.n; k2++) {
                elpis_name_t owner;
                if (t->ans.rr[k2].type == ELPIS_T_RRSIG ||
                    t->ans.rr[k2].type == ELPIS_T_OPT)
                    continue;
                /* Never cached, so nothing to take out -- and what is under
                 * that name is somebody else's answer. */
                if (t->ans.rr[k2].tailored)
                    continue;
                if (elpis_trr_get_name(&t->ans, k2, &owner) != ELPIS_OK)
                    continue;
                elpis_rcache_del(w->ctx->rcache, &owner, t->ans.rr[k2].type,
                                 t->ans.rr[k2].klass);
                elpis_rcache_del(w->ctx->rcache, &owner, ELPIS_T_RRSIG,
                                 t->ans.rr[k2].klass);
                /*
                 * A denial's SOA: take out the marker cache_negative() filed
                 * under the question as well.  The records above go by their
                 * own names -- the zone's SOA, the NSEC's owner -- and never
                 * included that one, so a forged "no such data" was refused
                 * once, then served from the marker as NOERROR, without its
                 * proof and without AD, as soon as the failure cache let the
                 * question through again.  Five seconds, the first time.
                 */
                if (t->ans.rr[k2].type == ELPIS_T_SOA &&
                    t->ans.rr[k2].section == (uint8_t)ELPIS_SEC_AUTHORITY)
                    elpis_rcache_del(w->ctx->rcache, &t->qname,
                                     t->rcode == ELPIS_RC_NXDOMAIN
                                         ? (uint16_t)ELPIS_T_NXNAME : t->qtype,
                                     t->qclass);
            }
        }
        /*
         * A nameserver's address is the one exception: it goes back to the
         * lookup that needed a server to send to, and nowhere else.  Refused,
         * it left that zone with no server to ask.  ns1 and ns2.terradns.org
         * are in a zone whose signatures ran out at the end of July 2026, so
         * every zone they serve was SERVFAIL, EDE 22: fitgirl-repacks.site
         * among them, which 1.1.1.1 and 8.8.8.8 both answered while refusing
         * ns1.terradns.org itself, as this still does.
         *
         * Nothing is given up.  An answer from a signed zone is checked
         * against that zone's own chain whichever server sent it, so a forged
         * address can only make it fail; an answer from an unsigned zone
         * could have been forged outright by whoever could forge the address.
         * Glue, which is never signed, is already used the same way.
         */
        if (t->addr_only) {
            withheld = 1;
        } else {
            elpis_rrlist_clear(&t->ans);
            t->rcode = ELPIS_RC_SERVFAIL;
            if (t->ede < 0)
                t->ede = ELPIS_EDE_DNSSEC_BOGUS;
        }
    }

    /*
     * RFC 8509: a root key sentinel name is answered as it is, or with an
     * empty SERVFAIL, depending on whether the key tag in its first label is
     * a root anchor here (elpis_root_sentinel()).  Only for an answer proven
     * secure to a client that did not set CD, and only for A and AAAA.
     * Decided before the message cache, so a SERVFAIL never has the answer
     * it replaced filed under its name, and with no AD on it: what it says is
     * no longer what was validated.
     */
    if (w->ctx->conf.root_key_sentinel && w->ctx->conf.dnssec &&
        t->sec == ELPIS_SEC_SECURE && !t->client_cd &&
        (t->orig_qtype == ELPIS_T_A || t->orig_qtype == ELPIS_T_AAAA) &&
        elpis_root_sentinel(w->ctx->ta, &t->orig_qname) < 0) {
        elpis_rrlist_clear(&t->ans);
        t->rcode = ELPIS_RC_SERVFAIL;
        t->sec = ELPIS_SEC_INDETERMINATE;
        t->sentinel_fail = 1;
    }

    denial_mark(t);

    /*
     * In chain order before it is filed or sent, so the message cache replays
     * it that way too.  A CNAME reply's records for the target are kept as
     * they came, and the restart adds the links between from the cache, so
     * the final A sat between the first and second CNAME of every three-link
     * chain: Android skipped it and found no address (elpis_rrlist_chain_order).
     * After validation, which reads the records whatever their order.
     */
    if (t->ans.n > 1)
        (void)elpis_rrlist_chain_order(&t->ans, &t->orig_qname);

    /*
     * Only data we actually trust goes into the message cache -- including
     * answers assembled from the RRset cache.  Skipping those would leave a
     * name whose prebuilt response has expired permanently on the slow path,
     * reassembling the same records on every query.
     */
    usable = t->sec != ELPIS_SEC_BOGUS && !withheld &&
             (t->rcode == ELPIS_RC_NOERROR ||
              (t->rcode == ELPIS_RC_NXDOMAIN && nxdomain_storable(t)));
    if (usable)
        cache_store_answer(t);
    else if (t->prefetch)
        note_refresh_outcome(t);
    /* An answer with a stale RRset in it was filed nowhere: stale_refresh(). */
    if (t->stale_refresh)
        stale_refresh_done(t, usable);
    else if (t->served_stale && t->has_client)
        stale_refresh(t);

    /*
     * Completion callbacks run for parent-less tasks too: priming and cache
     * warming use them without having anything to wake up.
     */
    {
        elpis_task_done_fn cb = t->done_cb;
        t->done_cb = NULL;              /* never run twice */
        if (cb != NULL)
            cb(t, t->done_ctx);
    }

    /*
     * The callback may have driven the parent to completion, which detaches
     * this task; either way a task with a parent has no client to answer.
     */
    if (t->parent != NULL || !t->has_client) {
        elpis_task_free(t);
        return;
    }

    /*
     * RRSIGs are requested from upstream whenever validation is on, but a
     * client that did not set DO never asked for them and some stub resolvers
     * choke on the extra records.  cache_store_answer() applies the same
     * test, so the reply that is cached is the reply that was sent.
     */
    if ((t->has_client || t->prefetch) && !t->client_do && t->ans.n > 0) {
        unsigned i, out = 0;
        for (i = 0; i < t->ans.n; i++) {
            if (hidden_from_client(t, &t->ans.rr[i]))
                continue;
            t->ans.rr[out++] = t->ans.rr[i];
        }
        t->ans.n = out;
    }

    /*
     * DNS64 needs an extra A lookup, which means suspending here and coming
     * back once the child finishes.  Everything above has already run, so the
     * second pass only adds the synthesised records.
     */
    if (w->ctx->conf.dns64 && t->has_client && elpis_dns64_needed(t)) {
        t->state = ELPIS_TS_WAIT;
        if (elpis_dns64_start(t) == ELPIS_OK)
            return;
        t->state = ELPIS_TS_DEAD;
    }

    if (w->ctx->conf.dns64)
        elpis_dns64_apply(t);

    elpis_task_respond(t);
    elpis_task_free(t);
}

/*
 * A background refresh finished without producing anything cacheable.  Tell
 * the message cache, so it can wait longer before the next attempt and, if an
 * authoritative NXDOMAIN keeps repeating, stop serving the old answer.
 */
static void note_refresh_outcome(elpis_task_t *t)
{
    elpis_mkey_t k;
    uint8_t folded[ELPIS_MAX_NAME];

    task_mkey(t, &k, folded);

    if (elpis_mcache_refresh_outcome(t->w->ctx->mcache, &k,
                                     t->rcode == ELPIS_RC_NXDOMAIN
                                         ? ELPIS_REFRESH_NXDOMAIN
                                         : ELPIS_REFRESH_FAILED,
                                     t->w->ctx->conf.refresh_nx_confirm) != 1)
        return;

    /*
     * The name is gone, and the prebuilt reply has been dropped -- but the
     * records it was built from are still in the RRset cache, and serving
     * those stale is exactly what the next query would do.  RFC 8767 is for
     * when an answer cannot be obtained; this one was obtained, and it says
     * the name does not exist.  Let the records go so the NXDOMAIN stands.
     */
    elpis_rcache_del(t->w->ctx->rcache, &t->orig_qname, t->orig_qtype,
                     t->qclass);
    elpis_rcache_del(t->w->ctx->rcache, &t->orig_qname, ELPIS_T_CNAME,
                     t->qclass);
}

/*
 * An answer built here with an RRset past its TTL in it gets a refresh of its
 * own question.
 *
 * The message cache refreshes its own entries: a hit on one that is stale,
 * or nearly so, sends a prefetch.  An answer built from the RRset cache with
 * a stale set in it has no entry to hit -- its smallest TTL is 0, and
 * cache_store_answer() keeps nothing at 0 -- so no refresh was ever sent for
 * it, and the stale sets went out for as long as serve-stale kept them, a
 * day, or until their signatures ran out.  admin.microsoft.com is a chain of
 * five, through three zones; on 2.6.1 at 192.168.89.101, admin-portal.
 * office.com and m365adminportal.anc.tm.svc.cloud.microsoft were at TTL 0 in
 * all 852 answers over ten minutes, each one rebuilt and revalidated, and
 * neither was asked of its zone again.  RFC 8767 serves stale data while it
 * cannot be refreshed, not in place of refreshing it.
 *
 * The client still gets the stale answer now, as from a stale message-cache
 * entry.  The refresh asks the question again at every link, as a prefetch
 * does, and files what comes back in the message cache for the next client.
 * At most one a second for a question, never two at once, and backing off to
 * a minute while they keep failing, as the message cache's own do.  Only for
 * a client's question.  A nameserver's address taken stale by the lookup that
 * needed it is left as it was, and the validator's DNSKEY and DS sets come
 * through val_cached(), not here.
 */
static uint64_t stale_key(const elpis_task_t *t)
{
    elpis_mkey_t k;
    uint8_t folded[ELPIS_MAX_NAME];

    task_mkey(t, &k, folded);
    /* And by subnet: what comes back can be tailored to each one. */
    if (t->ecs.family != 0) {
        k.ecs = t->ecs;
        k.ecs.scope = 0;
        elpis_mkey_hash(&k);
    }
    return k.hash ? k.hash : 1u;
}

/* A refresh task for the question keyed `k`, or NULL when one is already out
 * or its slot is still backing off.  The caller fills in the question. */
static elpis_task_t *stale_refresh_new(elpis_worker_t *w, uint64_t k)
{
    const elpis_conf_t *c = &w->ctx->conf;
    elpis_stale_slot_t *s = &w->stale[k % ELPIS_STALE_SLOTS];
    uint32_t now = elpis_cached_now_s();
    elpis_task_t *r;

    /* Refreshes stop at half of max-pending, as in server.c. */
    if (w->ctx->shutdown || w->n_tasks >= c->max_pending / 2u)
        return NULL;
    if (s->key == k) {
        unsigned f = s->fails > 6u ? 6u : s->fails;
        /* A refresh ends by its deadline, so a busy slot older than that
         * lost its ending somehow, and is not waited on. */
        if (s->busy && now - s->at <= c->query_total_ms / 1000u + 1u)
            return NULL;
        if (!s->busy && now - s->at < (1u << f))
            return NULL;
    }
    r = elpis_task_new(w);
    if (r == NULL)
        return NULL;
    if (s->key != k) {
        s->key   = k;
        s->fails = 0;
    }
    s->at   = now;
    s->busy = 1;
    r->prefetch      = 1;
    r->stale_refresh = 1;
    return r;
}

static void stale_refresh(elpis_task_t *t)
{
    elpis_worker_t *w = t->w;
    elpis_task_t *r = stale_refresh_new(w, stale_key(t));

    if (r == NULL)
        return;
    r->qname  = t->orig_qname;
    r->qtype  = t->orig_qtype;
    r->qclass = t->qclass;
    /* The same message-cache entry the client's own answer would have made:
     * its DO and CD bits, and its subnet. */
    r->client_do = t->client_do;
    r->client_cd = t->client_cd;
    r->ecs       = t->ecs;
    elpis_stat_inc(&w->stats.prefetches, 1);
    elpis_task_start(r);
}

/*
 * The validator read a DNSKEY or DS set past its TTL: ask for it again.
 *
 * val_cached() in dnssec.c takes such a set stale, as it should -- a key set
 * still inside its signatures proves what a fresh copy would -- but nothing
 * ever asked for a fresh one, so the validator kept the copy it had for the
 * whole serve-stale window, a day by default, whatever its TTL said.  A zone
 * that rolled its ZSK in that time was bogus here and nowhere else: on
 * 2026-11-30, outlook.com. (TTL 3600) signed with 23993 while this cache
 * still held only 43591 and 4872, and m.hotmail.com, www.outlook.com and
 * every safelinks name under it were SERVFAIL; 1.1.1.1 answered them.
 *
 * The stale set is still used for this validation, and the refresh goes out
 * beside it, under the same slots and back-off as a client's stale answer,
 * keyed as the DO question for the set.  What comes back lands in the RRset
 * cache, where the next validation finds it.
 */
void elpis_refresh_material(elpis_worker_t *w, const elpis_name_t *name,
                            uint16_t type)
{
    elpis_mkey_t k;
    uint8_t folded[ELPIS_MAX_NAME];
    elpis_task_t *r;

    memcpy(folded, name->d, name->len);
    elpis_simd_lower(folded, folded, name->len);
    k.qname    = folded;
    k.qnamelen = name->len;
    k.qtype    = type;
    k.qclass   = ELPIS_CLASS_IN;
    k.kflags   = ELPIS_MK_DO;
    elpis_mkey_shared(&k);
    elpis_mkey_hash(&k);            /* as task_mkey() would for `r` below */
    r = stale_refresh_new(w, k.hash ? k.hash : 1u);
    if (r == NULL)
        return;
    r->qname     = *name;
    r->qtype     = type;
    r->qclass    = ELPIS_CLASS_IN;
    r->client_do = 1;
    elpis_stat_inc(&w->stats.prefetches, 1);
    elpis_task_start(r);
}

static void stale_refresh_done(elpis_task_t *t, int usable)
{
    uint64_t k = stale_key(t);
    elpis_stale_slot_t *s = &t->w->stale[k % ELPIS_STALE_SLOTS];

    if (s->key != k)
        return;                         /* taken over by another question */
    s->busy  = 0;
    s->at    = elpis_cached_now_s();
    s->fails = usable ? 0u : (uint8_t)(s->fails < 15u ? s->fails + 1u : 15u);
}

/*
 * Build the response once and hand the bytes to the message cache, so a
 * repeat of this exact question becomes a header write plus one memcpy.
 *
 * The entry is keyed on the client's DO bit, and it has to be built for that
 * client.  The answer list still holds the signatures here -- the validator
 * needed them, and task_finish() strips them only afterwards, from the reply
 * it is about to send.  Built from the list as it stood, every non-DO entry
 * carried RRSIGs, so the first such client got a clean answer and everyone
 * after it was served signatures it had not asked for, out of the cache.
 */
static void cache_store_answer(elpis_task_t *t)
{
    elpis_worker_t *w = t->w;
    const elpis_conf_t *c = &w->ctx->conf;
    elpis_bld_t b;
    elpis_mkey_t k;
    uint8_t folded[ELPIS_MAX_NAME];
    size_t qend, ns_off, ar_off;
    unsigned i;
    uint32_t ttl;

    /* Background refreshes must land in the cache too; that is their job. */
    if (!t->has_client && !t->prefetch && t->parent == NULL)
        return;
    /*
     * Nor anything a lookup without a client left unjudged: the DNSKEY and DS
     * sets the chain walk fetches for itself, above all.  Kept here they were
     * served to the next client that asked, with no verdict and so no AD --
     * "dig . DNSKEY +dnssec" answered unvalidated.  That client's own lookup
     * now validates them.
     */
    if (!t->has_client && c->dnssec && t->sec == ELPIS_SEC_UNCHECKED &&
        !t->client_cd)
        return;
    if (t->ans.n == 0 && t->rcode == ELPIS_RC_NOERROR && !t->synth_nodata)
        return;
    if (t->rcode == ELPIS_RC_NXDOMAIN) {
        /* RFC 2308 section 5: without an SOA a negative answer has no TTL,
         * and is not cached. */
        for (i = 0; i < t->ans.n; i++)
            if (t->ans.rr[i].type == ELPIS_T_SOA &&
                t->ans.rr[i].section == (uint8_t)ELPIS_SEC_AUTHORITY)
                break;
        if (i == t->ans.n)
            return;
    }

    ttl = elpis_rrlist_min_ttl(&t->ans, ELPIS_QUIRK_NODATA_TTL);
    if (t->synth_nodata && ttl > ELPIS_QUIRK_NODATA_TTL)
        ttl = ELPIS_QUIRK_NODATA_TTL;
    if (ttl == 0)
        return;

    elpis_bld_init(&b, w->txbuf, ELPIS_MAX_MSG, w->ctab, 1);
    elpis_bld_track_ttl(&b, w->ttl_off, w->ttl_val, 4096);
    if (elpis_bld_header(&b, 0, (uint16_t)(ELPIS_FLAG_QR | ELPIS_FLAG_RA)) != ELPIS_OK)
        return;

    memcpy(folded, t->orig_qname.d, t->orig_qname.len);
    elpis_simd_lower(folded, folded, t->orig_qname.len);
    if (elpis_bld_question_raw(&b, folded, t->orig_qname.len,
                               t->orig_qtype, t->qclass) != ELPIS_OK)
        return;
    qend = b.len;

    for (i = 0; i < t->ans.n; i++) {
        const elpis_trr_t *rr = &t->ans.rr[i];
        elpis_name_t on;
        size_t rdpos;

        if (rr->section != (uint8_t)ELPIS_SEC_ANSWER || hidden_from_client(t, rr))
            continue;
        if (elpis_trr_get_name(&t->ans, i, &on) != ELPIS_OK)
            continue;
        if (elpis_bld_rr_begin(&b, &on, rr->type, rr->klass, rr->ttl, &rdpos) != ELPIS_OK)
            return;
        if (elpis_bld_bytes(&b, elpis_trr_rd(&t->ans, i), rr->rdlen) != ELPIS_OK)
            return;
        if (elpis_bld_rr_end(&b, rdpos) != ELPIS_OK)
            return;
        elpis_bld_count(&b, ELPIS_SEC_ANSWER, 1);
    }
    ns_off = b.len;

    for (i = 0; i < t->ans.n; i++) {
        const elpis_trr_t *rr = &t->ans.rr[i];
        elpis_name_t on;
        size_t rdpos;

        if (rr->section != (uint8_t)ELPIS_SEC_AUTHORITY || hidden_from_client(t, rr))
            continue;
        if (elpis_trr_get_name(&t->ans, i, &on) != ELPIS_OK)
            continue;
        if (elpis_bld_rr_begin(&b, &on, rr->type, rr->klass, rr->ttl, &rdpos) != ELPIS_OK)
            return;
        if (elpis_bld_bytes(&b, elpis_trr_rd(&t->ans, i), rr->rdlen) != ELPIS_OK)
            return;
        if (elpis_bld_rr_end(&b, rdpos) != ELPIS_OK)
            return;
        elpis_bld_count(&b, ELPIS_SEC_AUTHORITY, 1);
    }
    ar_off = b.len;

    for (i = 0; i < t->ans.n; i++) {
        const elpis_trr_t *rr = &t->ans.rr[i];
        elpis_name_t on;
        size_t rdpos;

        if (rr->section != (uint8_t)ELPIS_SEC_ADDITIONAL || hidden_from_client(t, rr))
            continue;
        if (elpis_trr_get_name(&t->ans, i, &on) != ELPIS_OK)
            continue;
        if (elpis_bld_rr_begin(&b, &on, rr->type, rr->klass, rr->ttl, &rdpos) != ELPIS_OK)
            return;
        if (elpis_bld_bytes(&b, elpis_trr_rd(&t->ans, i), rr->rdlen) != ELPIS_OK)
            return;
        if (elpis_bld_rr_end(&b, rdpos) != ELPIS_OK)
            return;
        elpis_bld_count(&b, ELPIS_SEC_ADDITIONAL, 1);
    }

    elpis_bld_finish(&b);
    if (b.overflow)
        return;

    task_mkey(t, &k, folded);

    elpis_mcache_store(w->ctx->mcache, &k, w->txbuf, b.len, qend,
                       w->ttl_off, w->ttl_val, b.nttl, ns_off, ar_off,
                       t->rcode,
                       (uint16_t)(t->sec == ELPIS_SEC_SECURE ? ELPIS_FLAG_AD : 0),
                       t->sec, ttl, c->serve_stale,
                       t->ecs_scope, t->ecs_local);
}
