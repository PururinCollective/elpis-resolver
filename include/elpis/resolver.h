/*
 * elpis/resolver.h -- workers, tasks and the iterative resolution engine.
 *
 * One worker per thread owns an event loop, a listening socket set (via
 * SO_REUSEPORT so the kernel spreads load), a pool of outbound UDP sockets on
 * random ports, and every task it started.  Nothing inside a worker is shared,
 * so the only synchronisation in the hot path is the cache shard lock.
 */
#ifndef ELPIS_RESOLVER_H
#define ELPIS_RESOLVER_H

#include "elpis/ctx.h"
#include "elpis/loop.h"
#include "elpis/rrlist.h"
#include "elpis/msg.h"
#include "elpis/edns.h"
#include "elpis/telemetry.h"
#include "elpis/tls.h"

typedef struct elpis_worker  elpis_worker_t;
typedef struct elpis_task    elpis_task_t;
typedef struct elpis_outq    elpis_outq_t;
typedef struct elpis_tcpconn elpis_tcpconn_t;
typedef struct elpis_dotconn elpis_dotconn_t;

/* ------------------------------------------------------------------ */
/* Outbound                                                            */
/* ------------------------------------------------------------------ */

#define ELPIS_OUT_HASH_BITS 12
#define ELPIS_OUT_HASH (1u << ELPIS_OUT_HASH_BITS)

typedef struct {
    int             fd;
    elpis_ev_t      ev;
    int             family;
    elpis_worker_t *w;
    unsigned        inflight;
    uint16_t        port;
} elpis_osock_t;

struct elpis_outq {
    elpis_outq_t  *hnext;
    elpis_task_t  *task;
    elpis_worker_t *w;

    elpis_addr_t   server;
    uint16_t       id;
    uint16_t       qtype, qclass;
    uint8_t        qname_wire[ELPIS_MAX_NAME];   /* exactly as sent      */
    uint8_t        qnamelen;
    uint8_t        cookie[8];

    int            sockidx;
    uint64_t       sent_ms;
    uint16_t       edns_size;
    unsigned       used_edns   : 1;
    unsigned       used_cookie : 1;
    unsigned       sent_server_cookie : 1;
    unsigned       cookie_retry : 1;  /* already resent once for BADCOOKIE */
    unsigned       over_tcp    : 1;
    unsigned       dead        : 1;
    /*
     * Nobody is waiting for the answer any more -- it lost a race, or its
     * task went away -- but the round trip is still worth having: it is how
     * a server we have never used gets measured.  A probe updates the infra
     * cache when it lands or times out, and is then freed.
     */
    unsigned       probe       : 1;
    unsigned       used_0x20   : 1;   /* the name went out case-randomised */
    unsigned       caps_test   : 1;   /* sent as-is to see if 0x20 is why  */
    /* Timed out, and kept a while longer in case the answer is only late. */
    unsigned       late        : 1;
    /*
     * EDNS Client Subnet.  used_ecs: `ecs` went out with the query.
     * ecs_local: it did not, for want of a subnet, to a server that would
     * have been sent one -- so the answer is the view from here.  ecs_scope
     * is the SCOPE the answer came back with, once it has been checked.
     */
    unsigned       used_ecs    : 1;
    unsigned       ecs_local   : 1;
    uint8_t        ecs_scope;
    elpis_ecs_t    ecs;
    uint32_t       timeout_ms;

    elpis_timer_t  timer;

    /* TCP fallback state */
    int            tcpfd;
    elpis_ev_t     tcpev;
    uint8_t       *txbuf;
    size_t         txlen, txsent;
    uint8_t       *rxbuf;
    size_t         rxlen, rxwant, rxcap;

    /*
     * DNS over TLS (dot.c).  over_dot: the query goes on conn, a TLS
     * connection to the server's port 853, listed there through cnext, with
     * txbuf holding it length-prefixed.  over_tcp is set as well, for what
     * the two share: no 0x20, the whole buffer size, no TC, no race.
     * dot_sent: written to the connection, which may still be in its
     * handshake.  dot_test: a copy of a plain query, sent only to learn
     * whether the server answers over DoT.  dot_safety: the plain query sent
     * when a DoT one went unanswered, whose answer means DoT failed.
     * dot_resent: already sent again once, after its connection was lost.
     */
    elpis_dotconn_t *conn;
    elpis_outq_t   *cnext;
    unsigned       over_dot   : 1;
    unsigned       dot_sent   : 1;
    unsigned       dot_test   : 1;
    unsigned       dot_safety : 1;
    unsigned       dot_resent : 1;
};

/* ------------------------------------------------------------------ */
/* DNS over TLS to authoritative servers (dot.c)                       */
/* ------------------------------------------------------------------ */

#define ELPIS_DOT_HASH            256u
#define ELPIS_DOT_MAX_CONNS       256u   /* per worker                      */
#define ELPIS_DOT_MAX_HANDSHAKES  16u    /* per worker, at once             */
#define ELPIS_DOT_MAX_PENDING     64u    /* queries in flight on one        */
#define ELPIS_DOT_HANDSHAKE_MS    3000u  /* connect plus handshake          */
#define ELPIS_DOT_IDLE_MS         15000u /* close after this long unused    */

struct elpis_dotconn {
    elpis_dotconn_t *hnext;
    elpis_worker_t  *w;
    elpis_addr_t     server;     /* as the infra cache knows it: port 53  */
    elpis_addr_t     peer;       /* the same address, port 853            */
    int              fd;
    elpis_ev_t       ev;
    elpis_timer_t    timer;      /* the handshake deadline, then idling   */
    elpis_tls_t      tls;
    elpis_outq_t    *pending;    /* through cnext, oldest first           */
    unsigned         npending;
    uint64_t         opened_ms, used_ms;
    uint32_t         answers;    /* DNS answers read on it                */
    uint32_t         unreported; /* ... not yet told to the status page   */
    elpis_name_t     zone;       /* the zone last asked on it, for the page */
    unsigned         connected : 1;
    unsigned         open      : 1;   /* handshake done                  */
    unsigned         in_event  : 1;   /* its event handler is running    */
    unsigned         dead      : 1;   /* freed once the handler returns  */
};

/* ------------------------------------------------------------------ */
/* Tasks                                                               */
/* ------------------------------------------------------------------ */

typedef enum {
    ELPIS_TS_INIT = 0,
    ELPIS_TS_LOOKUP,
    ELPIS_TS_DELEG,
    ELPIS_TS_SEND,
    ELPIS_TS_WAIT,
    ELPIS_TS_NSADDR,
    ELPIS_TS_VALIDATE,
    ELPIS_TS_FINISH,
    ELPIS_TS_DEAD
} elpis_tstate_t;

typedef void (*elpis_task_done_fn)(elpis_task_t *child, void *ctx);

#define ELPIS_MAX_TRIED 24
#define ELPIS_MAX_DEPTH 8

/*
 * The absolute ceiling on a worker's live tasks, as a multiple of max-pending.
 *
 * handle_query() already turns new client queries away at max-pending, but a
 * resolution is not one task: it spawns children for a glueless zone's
 * nameserver addresses and for the DNSSEC chain walk, and background refreshes
 * make tasks of their own.  None of those were counted against any limit, so a
 * flood of uncacheable names on glueless, signed zones (a livestream app
 * cycling through thousands of unique CDN hostnames) fanned the child trees out
 * to hundreds of thousands of tasks at once -- ~100x max-pending -- and the
 * heap that grew to hold them was never handed back.  elpis_task_new() refuses
 * a task past this ceiling; every caller already copes with that, so it bounds
 * the worst case to the memory the config budgets for without a resolution ever
 * hanging on a task it could not make.
 */
#define ELPIS_TASK_CEILING_MULT 4u

struct elpis_task {
    elpis_worker_t *w;
    elpis_task_t   *parent;
    /*
     * Children are tracked explicitly so a task that finishes early -- on its
     * own deadline, say -- can detach whatever it spawned instead of leaving
     * dangling parent pointers behind.
     */
    elpis_task_t   *children;
    elpis_task_t   *sib_next, *sib_prev;
    /* Every live task of the worker, so shutdown can find the ones still in
     * flight: see elpis_resolver_fini(). */
    elpis_task_t   *live_next, *live_prev;
    unsigned        depth;
    unsigned        nchild;
    elpis_task_done_fn done_cb;
    void           *done_ctx;

    /* ---- client side (top-level tasks only) ---- */
    unsigned         has_client : 1;
    unsigned         from_tcp   : 1;
    elpis_tcpconn_t *conn;
    elpis_addr_t     client, local;
    int              listen_fd;
    uint16_t         client_id;
    uint16_t         client_flags;
    uint16_t         client_bufsize;
    uint8_t          client_qname[ELPIS_MAX_NAME];
    uint8_t          client_qnamelen;
    unsigned         client_do : 1, client_cd : 1, client_rd : 1;
    unsigned         client_edns : 1, client_cookie_ok : 1;
    uint8_t          client_cookie[40];
    uint8_t          client_cookie_len;
    /*
     * The ECS option the client sent, to echo back (RFC 7871); ecs_echo is
     * clear when there is none to echo.  ecs_own: the subnet below is the
     * client's own, not this resolver's standing in for it, so a SCOPE may
     * be passed on.
     */
    unsigned         ecs_echo : 1, ecs_own : 1;
    elpis_ecs_t      ecs_client;

    /*
     * ---- EDNS Client Subnet, with ecs-ip-type: client ----
     *
     * `ecs` is the subnet this resolution is for, sent to every authority
     * that takes one; a family of 0 means there is none.  Only top-level
     * resolutions have one -- the nameserver and DNSSEC lookups they spawn
     * are the same for every client -- and DNS64's A lookup, which is part of
     * the answer.
     *
     * Once an authority tailors an answer to it (SCOPE above 0), what comes
     * back is for that subnet alone: ecs_tailored is set, ecs_scope keeps the
     * longest SCOPE seen, and none of it goes into the shared RRset cache or
     * the shared message-cache entry.  ecs_local is the opposite case: the
     * answer came, for want of a subnet, from a server that would have taken
     * one, so it is the view from here and is marked as such.
     *
     * resp_tailored and resp_local say the same of the response being
     * processed right now, for the code that caches its records.
     * ecs_refresh_tailored: this refresh is of a tailored entry.
     */
    elpis_ecs_t      ecs;
    uint8_t          ecs_scope;
    unsigned         ecs_tailored : 1, ecs_local : 1, ecs_refresh_tailored : 1;
    unsigned         resp_tailored : 1, resp_local : 1;

    /* ---- what is being resolved right now ---- */
    elpis_name_t    qname;
    uint16_t        qtype, qclass;
    elpis_name_t    orig_qname;
    uint16_t        orig_qtype;

    /* ---- iteration ---- */
    elpis_deleg_t   deleg;
    unsigned        have_deleg : 1;
    unsigned        forwarding : 1;   /* talking to a forwarder, RD set   */
    /*
     * The delegation came from a forward-zone or stub-zone rather than from
     * the network, so it belongs to the configuration and must never be
     * written back into the delegation cache.
     */
    unsigned        deleg_from_route : 1;
    /* ... and from the built-in forward list in particular (forwardlist.c),
     * whose public resolvers are never sent a client's subnet. */
    unsigned        deleg_from_list : 1;
    /*
     * Every resolver on the forward list failed this resolution, so it went
     * to the zone's own servers instead, and the list is not used again: not
     * after a CNAME, not by a child lookup.  See the SEND state.
     */
    unsigned        list_off : 1;
    /*
     * A nameserver's address, looked up for the task above to send to: what
     * it finds is used for that and nothing else.  One that fails validation
     * still goes to that task, but to no client and into no cache.  See
     * task_finish().
     */
    unsigned        addr_only : 1;
    unsigned        referrals, restarts, sends;
    elpis_addr_t    tried[ELPIS_MAX_TRIED];
    unsigned        ntried;
    /* Bit i: tried[i] answered, whatever it said.  Only the ones that did
     * not are worth asking again in another round. */
    uint32_t        tried_answered;
    unsigned        rounds;     /* times every server here has been tried */

    /* ---- QNAME minimisation (RFC 9156) ---- */
    unsigned        qmin_labels;
    unsigned        qmin_active : 1;
    unsigned        qmin_probe  : 1;   /* the in-flight query is a probe */

    /* ---- results ---- */
    elpis_rrlist_t  ans;
    unsigned        rcode;
    elpis_sec_t     sec;
    int             ede;
    unsigned        aa : 1;
    unsigned        answered : 1;
    unsigned        from_cache : 1;
    unsigned        prefetch : 1;   /* background refresh of cached data  */
    unsigned        warming : 1;    /* priming / TLD warming, no client   */
    unsigned        dns64_tried : 1;
    unsigned        dns64_synth : 1;
    unsigned        revalidate : 1;   /* cache hit whose status is unknown */
    /*
     * The answer has an RRset in it from past its TTL (RFC 8767), so it goes
     * into no message-cache entry and no prefetch will ever come for it:
     * task_finish() sends a refresh of the question instead.  stale_refresh
     * is set on that refresh.  See stale_refresh() in resolver.c.
     */
    unsigned        served_stale : 1;
    unsigned        stale_refresh : 1;
    /*
     * The chain of trust could not be checked because DNSKEY or DS data was
     * unreachable -- distinct from "the signatures are wrong".  Both end in
     * SERVFAIL, but only one of them is an attack.
     */
    unsigned        val_unavailable : 1;
    /*
     * The denial this resolution filed in the RRset cache, as a digest of
     * it (0: none), and whether the validator found that denial good on its
     * own account.  With both, task_finish() marks the cached copy
     * ELPIS_RRF_JUDGED.
     */
    unsigned        denial_ok : 1;
    uint64_t        denial_tag;
    /* An RFC 8509 sentinel answered SERVFAIL on purpose: no failure at all,
     * so the failure cache in server.c leaves it alone. */
    unsigned        sentinel_fail : 1;
    /*
     * A server of the current delegation answered with a reply that can only
     * mean "nothing of that type here" from a load balancer that will not say
     * so properly -- an empty NOERROR, or a referral back to the zone itself
     * (see quirks.h).  If nobody gives a real answer, that is the answer.
     */
    unsigned        lame_nodata : 1;
    /* The "no data" was made up here, from lame_nodata or a quirk: there is
     * no SOA to take a negative TTL from, so it is cached for a fixed one. */
    unsigned        synth_nodata : 1;

    /* ---- DNSSEC working state ---- */
    void           *val;
    /*
     * The answer to this lookup, when the validator asked for it
     * (hold_uncached) and it came with TTL 0, so no cache would keep it.
     * val_child_done() in dnssec.c takes it for the validations that were
     * waiting; anything it does not take is freed with the task.
     */
    unsigned        hold_uncached : 1;
    elpis_rrset_buf_t *held;
    /*
     * What decided a bogus or unverifiable verdict, in one line for the
     * warning task_finish() logs: which RRset, signed by whom, and what was
     * wrong with it.  Allocated only when a verdict fails; the first reason
     * found is the one kept.  Freed with the task.
     */
    char           *val_why;

    uint64_t        start_ms;
    elpis_timer_t   deadline;
    elpis_timer_t   kick;       /* defers the first step out of the caller */
    elpis_outq_t   *out;
    elpis_outq_t   *race;       /* the same question, to a second server */
    elpis_tstate_t  state;
};

/* ------------------------------------------------------------------ */
/* TCP connections from clients                                        */
/* ------------------------------------------------------------------ */

struct elpis_tcpconn {
    elpis_worker_t  *w;
    int              fd;
    elpis_ev_t       ev;
    elpis_addr_t     peer, local;
    elpis_timer_t    idle;
    uint8_t         *rx;
    size_t           rxlen, rxwant, rxcap;
    uint8_t         *tx;
    size_t           txlen, txsent, txcap;
    unsigned         closing : 1;      /* socket gone; freed when pending is 0 */
    unsigned         stalled : 1;      /* not reading until the client reads */
    unsigned         pending;          /* queries still resolving */
    elpis_tcpconn_t *next, *prev;
};

/* ------------------------------------------------------------------ */
/* Workers                                                             */
/* ------------------------------------------------------------------ */

#define ELPIS_MAX_OSOCK 128
#define ELPIS_MAX_LSOCK (ELPIS_MAX_LISTEN * 2)

/*
 * One question answered from stale RRsets, and its refresh: when the last one
 * went out or came back, how many in a row came back unusable, and whether
 * one is out now.  Direct mapped by the question's hash; a slot another
 * question takes over only costs that one an extra refresh.
 */
#define ELPIS_STALE_SLOTS 256u

typedef struct {
    uint64_t key;
    uint32_t at;        /* monotonic seconds */
    uint8_t  fails;
    uint8_t  busy;
} elpis_stale_slot_t;

struct elpis_worker {
    elpis_ctx_t    *ctx;
    unsigned        index;
    elpis_loop_t   *loop;

    int             udp_fd[ELPIS_MAX_LSOCK];
    elpis_ev_t      udp_ev[ELPIS_MAX_LSOCK];
    unsigned        n_udp;
    int             tcp_fd[ELPIS_MAX_LSOCK];
    elpis_ev_t      tcp_ev[ELPIS_MAX_LSOCK];
    unsigned        n_tcp;

    elpis_osock_t   osock[ELPIS_MAX_OSOCK];
    unsigned        n_osock;
    unsigned        osock_rr;
    /* Pool slots waiting for their outgoing-interface address to come up;
     * see elpis_out_refill(). */
    uint8_t         osock_missing[ELPIS_MAX_OSOCK];
    unsigned        n_osock_missing;
    unsigned        osock_backoff;      /* seconds until the next try */
    uint64_t        osock_retry_ms;

    elpis_outq_t   *outhash[ELPIS_OUT_HASH];
    unsigned        n_out;

    elpis_tcpconn_t *conns;
    unsigned         n_conns;

    /* DoT connections to authoritative servers, by server address. */
    elpis_dotconn_t *dothash[ELPIS_DOT_HASH];
    unsigned         n_dot;          /* open or opening                  */
    unsigned         n_dot_hs;       /* of those, still in the handshake */

    elpis_task_t   *tasks;      /* live tasks, linked through live_next */
    unsigned        n_tasks;

    /* Scratch buffers, reused per event; never held across a yield. */
    uint8_t        *rxbuf;      /* ELPIS_MAX_MSG                       */
    uint8_t        *txbuf;
    elpis_cslot_t  *ctab;
    elpis_rrset_buf_t *rrbuf;
    uint32_t       *ttl_off;
    uint32_t       *ttl_val;
    /* Two rdata staging buffers: decompression can need one while another
     * record is still being assembled.  Heap, not stack -- rdlength is a
     * 16-bit field and 64 KiB frames do not belong on a callback path. */
    uint8_t        *rd1;
    uint8_t        *rd2;

    elpis_timer_t   maint;
    elpis_stats_t   stats;
    /* When an upstream last answered this worker anything at all.  A server
     * is only held down for its silence while others are heard from. */
    uint64_t        last_answer_ms;
    elpis_wtm_t     tm;          /* status-page tallies, worker-local */
    elpis_stale_slot_t stale[ELPIS_STALE_SLOTS];

    /* Last second of event-loop behaviour; see report_spin() in main.c. */
    uint64_t        loop_turns, loop_idle, loop_nosleep;
    uint32_t        loop_slowest;
    unsigned        loop_timers;
};

/* ---- lifecycle ---- */
int  elpis_worker_init(elpis_worker_t *w, elpis_ctx_t *ctx, unsigned index);
void elpis_worker_fini(elpis_worker_t *w);
void elpis_worker_run(elpis_worker_t *w);

/* ---- server side (server.c) ---- */
void elpis_server_udp_event(elpis_loop_t *lp, elpis_ev_t *ev, unsigned events);
/* Close and free every client TCP connection, queries pending or not: for
 * shutdown only, after elpis_resolver_fini(). */
void elpis_server_fini(elpis_worker_t *w);
void elpis_server_tcp_event(elpis_loop_t *lp, elpis_ev_t *ev, unsigned events);
void elpis_task_respond(elpis_task_t *t);
/* The reply elpis_task_respond() sends, built into w->txbuf but not sent: its
 * length, or 0 when it could not be built. */
size_t elpis_task_build_reply(elpis_task_t *t);

/* ---- resolution (resolver.c) ---- */
elpis_task_t *elpis_task_new(elpis_worker_t *w);
void elpis_task_free(elpis_task_t *t);
/* Free every task still in flight, answering nobody: for shutdown only. */
void elpis_resolver_fini(elpis_worker_t *w);
void elpis_task_start(elpis_task_t *t);
void elpis_task_step(elpis_task_t *t);
void elpis_task_fail(elpis_task_t *t, unsigned rcode, int ede);
/* Spawn a dependent resolution; `cb` runs when it finishes. */
elpis_task_t *elpis_task_child(elpis_task_t *parent, const elpis_name_t *qname,
                               uint16_t qtype, elpis_task_done_fn cb, void *ctx);
/* Ask for a DNSKEY or DS set again in the background, because the validator
 * read it past its TTL.  At most one at a time per set, backing off. */
void elpis_refresh_material(elpis_worker_t *w, const elpis_name_t *name,
                            uint16_t type);

/* ---- outbound (outbound.c) ---- */
int  elpis_out_init(elpis_worker_t *w);
/* From the maintenance tick: open pool sockets whose outgoing-interface
 * address was not up when elpis_out_init() ran. */
void elpis_out_refill(elpis_worker_t *w);
void elpis_out_fini(elpis_worker_t *w);
int  elpis_out_send(elpis_task_t *t, const elpis_addr_t *server, int force_tcp);
/* Ask the question just sent by elpis_out_send() of a second server too; the
 * first usable answer is the one the task gets.  UDP only. */
int  elpis_out_race(elpis_task_t *t, const elpis_addr_t *server);
/* The same question again, only to measure the server: nobody waits on it. */
int  elpis_out_probe(elpis_task_t *t, const elpis_addr_t *server);
void elpis_out_cancel(elpis_task_t *t);
void elpis_out_free(elpis_worker_t *w, elpis_outq_t *q);

/* ---- DNS over TLS (dot.c) ---- */
void elpis_dot_fini(elpis_worker_t *w);
/* Could q's server take one more DoT query here, on a connection that is
 * open or could be opened?  Nothing is changed. */
int  elpis_dot_can_send(elpis_worker_t *w, const elpis_addr_t *server);
/* The worker's connection to the server, open or opening, or NULL. */
elpis_dotconn_t *elpis_dot_find(elpis_worker_t *w, const elpis_addr_t *server);
/*
 * Put q, its txbuf holding the length-prefixed query, on a connection to its
 * server, opening one if need be.  0, or -1 when no connection could be had;
 * q is then untouched.
 */
int  elpis_dot_send(elpis_worker_t *w, elpis_outq_t *q, const elpis_name_t *zone);
/* q is going away: off its connection. */
void elpis_dot_detach(elpis_outq_t *q);

/* dot.c calls these in outbound.c: an answer for q, or q's connection gone.
 * `lost` is a connection that had worked closing with q unanswered. */
void elpis_out_dot_message(elpis_worker_t *w, elpis_outq_t *q,
                           const elpis_msg_t *m);
void elpis_out_dot_failed(elpis_worker_t *w, elpis_outq_t *q, int lost);

/* Called by outbound.c when a response (or failure) arrives. */
void elpis_resolver_on_response(elpis_task_t *t, elpis_outq_t *q,
                                const elpis_msg_t *m);
void elpis_resolver_on_timeout(elpis_task_t *t, elpis_outq_t *q);
void elpis_resolver_on_error(elpis_task_t *t, elpis_outq_t *q, int ede);
/* `server` gave `t` a final reply, usable or not: not TC, not BADCOOKIE. */
void elpis_task_note_answered(elpis_task_t *t, const elpis_addr_t *server);
/* The question in flight, again, to the same server (BADCOOKIE, TC). */
int  elpis_task_resend(elpis_task_t *t, const elpis_addr_t *server,
                       int force_tcp);

/* ---- DNSSEC (dnssec.c) ---- */
/* Returns non-zero when the validator suspended on a child lookup. */
int  elpis_val_start(elpis_task_t *t);
void elpis_val_free(elpis_task_t *t);

/* ---- DNS64 (dns64.c) ---- */
/* RFC 6052 section 2.2: embed an IPv4 address in a DNS64 prefix. */
void elpis_dns64_embed(const elpis_prefix_t *p, const uint8_t v4[4],
                       uint8_t out[16]);
int  elpis_dns64_needed(elpis_task_t *t);
int  elpis_dns64_start(elpis_task_t *t);
void elpis_dns64_apply(elpis_task_t *t);
/* dns64-strip-a: does this client's A question lose its A records? */
int  elpis_dns64_strips(const elpis_conf_t *c, uint16_t qtype, int do_bit,
                        int cd_bit);

/* ---- local data (localzone.c) ---- */
int  elpis_localzone_answer(elpis_task_t *t);
int  elpis_localzone_static(elpis_worker_t *w, const elpis_msg_t *m,
                            uint8_t *out, size_t cap, size_t *outlen);

/* ---- rate limiting (ratelimit.c, rrl.c) ---- */
int  elpis_ratelimit_client(elpis_worker_t *w, const elpis_addr_t *a);
int  elpis_rrl_allow(elpis_worker_t *w, const elpis_addr_t *a, unsigned rcode);
int  elpis_rrl_decide(elpis_worker_t *w, const elpis_addr_t *client,
                      unsigned rcode, int over_tcp);

/* ---- priming and warming (roots.c, tld.c, axfr.c) ---- */
int  elpis_prime_start(elpis_worker_t *w);
int  elpis_tld_warm_start(elpis_worker_t *w);
int  elpis_axfr_root(elpis_ctx_t *ctx);
int  elpis_probe_roots(elpis_ctx_t *ctx);
/* Find our public addresses and network, through our own recursion. */
int  elpis_selfinfo_start(elpis_worker_t *w);
/*
 * This resolver's public subnet, for ecs-ip-type: this and for clients that
 * have none of their own: IPv4 when known, otherwise IPv6, cut to the
 * configured prefix.  Returns 0 while neither has been found.
 */
int  elpis_selfinfo_ecs(elpis_ctx_t *ctx, elpis_ecs_t *out);

/* ---- helpers shared between the modules ---- */
/* Labels in the configured stub-zone or forward-zone that `name` is inside
 * ("corp." is 1, "." is 0), or -1 when there is none. */
int elpis_route_depth(const elpis_conf_t *c, const elpis_name_t *name);
/*
 * Where a resolution of `name` starts when it is not from the root: a
 * configured stub-zone or forward-zone, the deepest that covers it, or else
 * the built-in forward list.  Fills *d and says which, or returns
 * ELPIS_ROUTE_NONE with *d undefined.  elpis_route_depth() above leaves the
 * list out on purpose: listed zones are public, in the signed tree, and
 * nothing that exempts an operator's private zone applies to them.
 */
#define ELPIS_ROUTE_NONE    0
#define ELPIS_ROUTE_STUB    1
#define ELPIS_ROUTE_FORWARD 2
#define ELPIS_ROUTE_LISTED  3
int elpis_route_deleg(const elpis_conf_t *c, const elpis_name_t *name,
                      elpis_deleg_t *d);
uint32_t elpis_clamp_ttl(const elpis_conf_t *c, uint32_t ttl);
uint32_t elpis_clamp_neg_ttl(const elpis_conf_t *c, uint32_t ttl);
/* The status of an answer so far (`chain`) once `link` is added to it: the
 * weakest of the two, where unchecked outranks nothing and bogus everything. */
elpis_sec_t elpis_sec_link(elpis_sec_t chain, elpis_sec_t link);

#endif /* ELPIS_RESOLVER_H */
