/*
 * elpis/conf.h -- configuration.
 *
 * Search order for the config file when none is given on the command line:
 *   1. <directory of the executable>/elpis.conf
 *   2. /etc/elpis/elpis.conf
 *   3. /etc/elpis.conf
 * The first that exists wins.  A missing file is not an error: the built-in
 * defaults are a working recursive resolver on 127.0.0.1 port 5335.
 */
#ifndef ELPIS_CONF_H
#define ELPIS_CONF_H

#include "elpis/util.h"
#include "elpis/log.h"
#include "elpis/dns.h"
#include "elpis/licence.h"
#include "elpis/name.h"
#include "elpis/quirks.h"

#define ELPIS_MAX_LISTEN 16
#define ELPIS_MAX_ACL    64
#define ELPIS_MAX_FORWARD 8
#define ELPIS_MAX_STUB   16
#define ELPIS_MAX_OUT_SRC 8
#define ELPIS_MAX_ECS_ZONES 32
#define ELPIS_MAX_CAPS_EXEMPT 32

/* ecs-ip-type: what goes in the EDNS Client Subnet option sent upstream. */
#define ELPIS_ECS_TYPE_NONE    0   /* a /0: tailor to nobody             */
#define ELPIS_ECS_TYPE_CLIENT  1   /* the subnet of the client who asked */
#define ELPIS_ECS_TYPE_THIS    2   /* this resolver's own public subnet  */

/*
 * The default name of the identity probe.  It sits in an undelegated TLD on
 * purpose: nothing on the public internet can ever own it, so the probe only
 * answers someone querying this resolver directly -- it cannot be reached
 * through a forwarder chain by accident, and no scan of the DNS will turn it
 * up.  Change it with identity-name: if you would rather it were a name only
 * you know.
 */
#define ELPIS_IDENTITY_NAME_DEFAULT "elpis.sakurako.oomuro"

typedef struct {
    elpis_prefix_t prefix;
    uint8_t      allow;
    uint8_t      allow_snoop;   /* may ask with RD clear */
} elpis_acl_t;

typedef struct {
    char         name[ELPIS_MAX_NAME * 4];
    /* The same name in wire form, lower case, made once when the line is
     * read: every resolution that is not a cache hit looks the routes up. */
    elpis_name_t zone;
    elpis_addr_t addr[8];
    unsigned     naddr;
    uint8_t      is_stub;         /* stub (iterate) vs forward (recurse) */
} elpis_zoneroute_t;

typedef struct {
    /* --- listening ------------------------------------------------ */
    elpis_addr_t listen[ELPIS_MAX_LISTEN];
    unsigned     nlisten;
    uint8_t      listen_udp;
    uint8_t      listen_tcp;
    unsigned     threads;                  /* 0 = one per CPU            */
    unsigned     tcp_max_conn;
    uint32_t     tcp_idle_ms;

    /* --- access control ------------------------------------------- */
    elpis_acl_t  acl[ELPIS_MAX_ACL];
    unsigned     nacl;
    uint8_t      acl_default_allow;

    /* --- cache ---------------------------------------------------- */
    uint64_t     cache_size;               /* 0 = derive from host RAM   */
    uint32_t     cache_min_ttl;
    uint32_t     cache_max_ttl;
    uint32_t     cache_max_neg_ttl;
    uint32_t     cache_min_neg_ttl;
    uint32_t     serve_stale;              /* seconds past expiry        */
    uint32_t     serve_stale_reply_ttl;
    uint8_t      prefetch;
    unsigned     prefetch_pct;             /* refresh under this % of TTL */
    /*
     * How many refreshes in a row must come back NXDOMAIN before the cached
     * answer is given up.  Attempts are spaced by an exponential backoff, so
     * this is really a length of time: 3 is about seven seconds, 4 about
     * fifteen, 6 about a minute.
     */
    unsigned     refresh_nx_confirm;

    /* --- roots and TLDs ------------------------------------------- */
    char         root_hints[512];
    uint8_t      prime_root;
    uint8_t      probe_roots;       /* latency-rank the roots at startup */
    unsigned     probe_rounds;
    uint32_t     probe_interval;    /* seconds; 0 = once at startup only */
    uint8_t      warm_tlds;
    uint8_t      root_zone_transfer;
    elpis_addr_t root_xfr_addr[4];
    unsigned     n_root_xfr;
    uint32_t     tld_refresh;              /* seconds                    */
    uint32_t     root_refresh;

    /* --- DNSSEC --------------------------------------------------- */
    uint8_t      dnssec;
    uint8_t      dnssec_permissive;    /* log bogus, do not SERVFAIL */
    uint8_t      harden_dnssec_stripped;
    uint8_t      harden_below_nxdomain;
    uint8_t      harden_referral_path;
    uint8_t      harden_pq_downgrade;  /* a post-quantum DS wants that path */
    uint8_t      root_key_sentinel;    /* RFC 8509 sentinel labels         */
    char         trust_anchor_file[512];
    uint8_t      alg_mldsa44, alg_mldsa65, alg_mldsa87;
    uint32_t     sig_skew;                 /* tolerated clock skew, secs */

    /* --- DNS64 ---------------------------------------------------- */
    uint8_t      dns64;
    uint8_t      dns64_synth_all;
    uint8_t      dns64_strip_a;            /* answer A queries with no A */
    elpis_prefix_t dns64_prefix;
    elpis_prefix_t dns64_ignore_aaaa[8];
    unsigned     n_dns64_ignore;

    /* --- resolution ----------------------------------------------- */
    /*
     * What authoritative servers are offered, per family, and the one figure
     * advertised back to clients.  All three are the same number unless
     * edns-buffer-size is "auto", when each family is sized at startup from
     * the MTU of the route this host would use (see resolve_edns_auto()).
     */
    uint16_t     edns_buffer;
    uint16_t     edns_buffer4;
    uint16_t     edns_buffer6;
    uint8_t      edns_auto;
    uint16_t     port_lo, port_hi;
    unsigned     out_sockets;
    uint32_t     query_timeout_ms;
    uint32_t     query_total_ms;
    unsigned     max_retries;
    /* How long a server that stopped answering is left alone; 0 = never.
     * See ELPIS_HOLD_AFTER in infra.h. */
    uint32_t     server_hold_s;
    /*
     * Resolutions one worker may have in flight.  0 in the file means auto,
     * resolved at startup from the memory detected -- see main.c -- so by
     * the time a worker reads it, it is a number.
     */
    unsigned     max_pending;
    uint8_t      max_pending_auto;
    unsigned     max_referrals;
    uint8_t      qname_minimisation;
    uint8_t      qname_min_strict;
    uint8_t      use_cookies;
    uint8_t      require_cookie;    /* answer BADCOOKIE to a bad cookie  */
    uint8_t      use_0x20;
    uint8_t      prefer_ipv6;
    uint8_t      do_ipv4;
    uint8_t      do_ipv6;
    uint8_t      tcp_upstream;
    /*
     * Opportunistic DNS over TLS to authoritative servers (RFC 9539),
     * authoritative-dot: opportunistic.  adot_ttl_s is how long a server's
     * DoT stands after its last answer, adot_retry_s how soon a failed one
     * is tested again, adot_max_try how many retries fail before it is given
     * up for good (0 = never).  See ELPIS_DOT_* in infra.h.
     */
    uint8_t      adot;
    uint32_t     adot_ttl_s;
    uint32_t     adot_retry_s;
    uint32_t     adot_max_try;
    /*
     * Names at or below these zones go out without 0x20 (caps-exempt:, as in
     * Unbound).  For an authority that answers a case-randomised name but
     * does not recognise it: dnsprobe.online records only the lowercase
     * spelling of the names it hands out, so a resolver that randomises is
     * never seen.  Nothing in its answers gives that away, unlike a server
     * that drops such names, so it has to be named here.
     */
    elpis_name_t caps_exempt[ELPIS_MAX_CAPS_EXEMPT];
    unsigned     ncaps_exempt;
    /*
     * Source addresses for outbound queries.  More than one of a family is
     * allowed and they are used round-robin across the socket pool: a query
     * an off-path attacker wants to forge then has to guess the source
     * address as well as the port and the ID, and the load spreads over the
     * addresses rather than resting on whichever one the kernel prefers.
     */
    elpis_addr_t out_src4[ELPIS_MAX_OUT_SRC], out_src6[ELPIS_MAX_OUT_SRC];
    uint8_t      have_src4;             /* count, not a flag */
    uint8_t      have_src6;

    /*
     * EDNS Client Subnet (RFC 7871): see ecs.h.  Off by default, because it
     * hands part of each client's address to every authority that asks for
     * it.  Never sent to the root or a TLD, and with ecs-zone: set, only for
     * names under those zones.
     */
    uint8_t      ecs;
    uint8_t      ecs_ip_type;           /* ELPIS_ECS_TYPE_*          */
    uint8_t      ecs_v4_bits;           /* longest prefix sent, IPv4 */
    uint8_t      ecs_v6_bits;
    elpis_name_t ecs_zone[ELPIS_MAX_ECS_ZONES];
    unsigned     necs_zone;

    /* --- forwarders / stubs --------------------------------------- */
    elpis_zoneroute_t route[ELPIS_MAX_FORWARD + ELPIS_MAX_STUB];
    unsigned     nroute;
    /* Zones asked through public resolvers, the built-in list in
     * forwardlist.c; a route above always comes first. */
    uint8_t      forwardlist;

    /* --- zones whose servers misbehave (quirks.c) ------------------- */
    elpis_quirk_t quirk[ELPIS_MAX_QUIRKS];
    unsigned     nquirk;

    /* --- rate limiting -------------------------------------------- */
    uint32_t     client_qps;               /* 0 = off                    */
    uint32_t     nxdomain_qps;
    uint32_t     max_udp_size_reply;

    /* --- local data ----------------------------------------------- */
    uint8_t      block_private_reverse;   /* RFC 6761 / AS112        */
    uint8_t      refuse_any;              /* RFC 8482                */
    uint8_t      answer_version_bind;
    uint8_t      blocklist;               /* the built-in list, blocklist.c */

    /*
     * The identity probe: one TXT name this resolver answers about itself,
     * for "what am I actually talking to?".  What it says is deliberately
     * about the software, not the machine -- see localzone.c.
     */
    uint8_t      identity;                 /* answer it at all           */
    uint8_t      identity_system;          /* add OS, kernel and hostname*/
    char         identity_name[256];
    char         edition[32];              /* self-declared deployment   */
    char         licence[ELPIS_LICENCE_MAX_TOKEN];  /* signed, if present */
    char         operator_name[96];        /* self-declared, optional    */

    /* --- process -------------------------------------------------- */
    char         user[64];
    char         group[64];
    char         chroot_dir[512];
    char         pidfile[512];
    uint8_t      daemonize;
    /*
     * Stop systemd-resolved when it holds a port we were told to listen on.
     * Only ever acts on systemd-resolved, and only when running as root.
     */
    uint8_t      stop_systemd_resolved;
    /*
     * On a host without systemd, stop whatever else holds a port we were
     * told to listen on.  Root only.  systemd hosts are left to systemd.
     */
    uint8_t      stop_port_owner;

    /* --- logging -------------------------------------------------- */
    elpis_loglevel_t log_level;
    elpis_logdst_t   log_dst;
    char         log_file[512];
    uint8_t      log_queries;
    uint8_t      log_replies;
    uint8_t      log_drops;
    char         nsid[128];

    /* --- status page ---------------------------------------------- */
    uint8_t      web;                      /* serve it at all            */
    elpis_addr_t web_listen;
    char         web_user[64];
    char         web_pass[256];            /* "$pbkdf2-sha256$..." once  */
                                           /* startup has hashed it      */

    /* --- control -------------------------------------------------- */
    unsigned     stats_interval;           /* seconds, 0 = off           */

    char         path[512];                /* file actually loaded       */
    unsigned     errors;                   /* its lines refused as bad   */
} elpis_conf_t;

void elpis_conf_defaults(elpis_conf_t *c);
/* Returns ELPIS_OK even when no file was found; check c->path[0]. */
int  elpis_conf_load(elpis_conf_t *c, const char *explicit_path);
int  elpis_conf_parse_line(elpis_conf_t *c, char *line, const char *src,
                           unsigned lineno);
void elpis_conf_dump(const elpis_conf_t *c);
/* What -t says about a loaded config; returns its exit status, 0 or 1. */
int  elpis_conf_check(const elpis_conf_t *c);
/* "none", "client" or "this". */
const char *elpis_ecs_type_name(unsigned type);
/* May a query for `qname` carry a subnet, as far as ecs-zone: goes? */
int  elpis_conf_ecs_zone_ok(const elpis_conf_t *c, const elpis_name_t *qname);
/* Does a query for `qname` go out without 0x20, by caps-exempt:? */
int  elpis_conf_caps_exempt(const elpis_conf_t *c, const elpis_name_t *qname);
/* 1 when `a` may query us; sets *snoop when RD-clear queries are allowed. */
int  elpis_conf_acl_check(const elpis_conf_t *c, const elpis_addr_t *a,
                          int *snoop);

#endif /* ELPIS_CONF_H */
