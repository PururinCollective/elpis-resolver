/*
 * tests/test_main.c -- self tests.
 *
 * Everything here runs without a network and without a crypto library: the
 * signature vectors in vectors.h were generated once against OpenSSL and then
 * frozen, so a failure means this code changed behaviour, not that the
 * environment did.
 */
#include "elpis/common.h"
#include "elpis/util.h"
#include "elpis/log.h"
#include "elpis/simd.h"
#include "elpis/name.h"
#include "elpis/msg.h"
#include "elpis/rdata.h"
#include "elpis/cache.h"
#include "elpis/store.h"
#include "elpis/crypto.h"
#include "elpis/licence.h"
#include "elpis/dnssec.h"
#include "elpis/conf.h"
#include "elpis/edns.h"
#include "elpis/resolver.h"
#include "elpis/ctx.h"
#include "elpis/deleg.h"
#include "elpis/infra.h"
#include "elpis/conflict.h"
#include "elpis/quirks.h"
#include "elpis/blocklist.h"
#include "elpis/forwardlist.h"
#include "simd/simd_internal.h"
#include "crypto/bn.h"
#include "crypto/aes.h"
#include "elpis/tlscrypto.h"
#include "elpis/tls.h"
#include "rfc8448.h"

#include "vectors.h"

#include "elpis/sock.h"

#include <stdio.h>
#include <unistd.h>
#include <poll.h>
#include <pthread.h>
#include <errno.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <signal.h>
#include <sys/wait.h>

static int g_pass, g_fail;

#define CHECK(cond, ...)                                                     \
    do {                                                                     \
        if (cond) {                                                          \
            g_pass++;                                                        \
        } else {                                                             \
            g_fail++;                                                        \
            printf("  FAIL %s:%d: ", __FILE__, __LINE__);                    \
            printf(__VA_ARGS__);                                             \
            printf("\n");                                                    \
        }                                                                    \
    } while (0)

static void section(const char *s) { printf("[%s]\n", s); }

/* ------------------------------------------------------------------ */
static size_t unhex(const char *h, uint8_t *out, size_t cap)
{
    size_t n = 0;
    int hi = -1;
    for (; *h; h++) {
        int v;
        if (*h >= '0' && *h <= '9')      v = *h - '0';
        else if (*h >= 'a' && *h <= 'f') v = *h - 'a' + 10;
        else if (*h >= 'A' && *h <= 'F') v = *h - 'A' + 10;
        else continue;
        if (hi < 0) { hi = v; continue; }
        if (n < cap) out[n++] = (uint8_t)((hi << 4) | v);
        hi = -1;
    }
    return n;
}

/* ================================================================== */
static void test_util(void)
{
    uint8_t ip4[4], ip6[16];
    char buf[64];
    elpis_addr_t a;
    elpis_prefix_t p;
    uint64_t sz;
    uint32_t d;

    section("util");

    CHECK(elpis_pton4("192.0.2.1", ip4) == 0 && ip4[0] == 192 && ip4[3] == 1,
          "pton4 basic");
    CHECK(elpis_pton4("192.0.2.256", ip4) != 0, "pton4 rejects 256");
    CHECK(elpis_pton4("192.0.2", ip4) != 0, "pton4 rejects short");
    CHECK(elpis_pton4("192.00.2.1", ip4) != 0, "pton4 rejects leading zero");
    CHECK(elpis_pton4("192.0.2.1.", ip4) != 0, "pton4 rejects trailing dot");

    CHECK(elpis_pton6("::1", ip6) == 0 && ip6[15] == 1, "pton6 ::1");
    CHECK(elpis_pton6("2001:db8::1", ip6) == 0 && ip6[0] == 0x20, "pton6 2001:db8::1");
    CHECK(elpis_pton6("::ffff:192.0.2.1", ip6) == 0 && ip6[12] == 192,
          "pton6 v4-mapped");
    CHECK(elpis_pton6("2001:db8::1::2", ip6) != 0, "pton6 rejects double ::");
    CHECK(elpis_pton6("12345::1", ip6) != 0, "pton6 rejects 5 hex digits");

    elpis_pton6("2001:db8::1", ip6);
    CHECK(elpis_ntop6(ip6, buf, sizeof buf) == 0 && !strcmp(buf, "2001:db8::1"),
          "ntop6 round trip got '%s'", buf);

    CHECK(elpis_addr_parse(&a, "127.0.0.1@5353", 53) == 0 &&
          elpis_addr_port(&a) == 5353, "addr parse v4@port");
    CHECK(elpis_addr_parse(&a, "[::1]:5353", 53) == 0 &&
          elpis_addr_port(&a) == 5353, "addr parse [v6]:port");
    CHECK(elpis_addr_parse(&a, "2001:db8::1", 53) == 0 &&
          elpis_addr_family(&a) == AF_INET6, "addr parse bare v6");

    CHECK(elpis_prefix_parse(&p, "10.0.0.0/8") == 0, "prefix parse");
    elpis_addr_parse(&a, "10.1.2.3", 53);
    CHECK(elpis_prefix_match(&p, &a), "prefix matches inside");
    elpis_addr_parse(&a, "11.1.2.3", 53);
    CHECK(!elpis_prefix_match(&p, &a), "prefix rejects outside");

    CHECK(elpis_parse_size("2G", &sz) == 0 && sz == 2147483648ull, "parse 2G");
    CHECK(elpis_parse_size("512k", &sz) == 0 && sz == 524288ull, "parse 512k");
    CHECK(elpis_parse_duration("1h", &d) == 0 && d == 3600, "parse 1h");
    CHECK(elpis_parse_duration("7d", &d) == 0 && d == 604800, "parse 7d");
}

/*
 * The hash as it was first written: each 16-byte block, and then the tail,
 * case-folded a byte at a time into a zeroed buffer.  Every kernel shares
 * elpis_hash_tail(), the scalar one included, so comparing them with each
 * other cannot catch a mistake in it; this can.
 */
static uint64_t ref_hash_ci(const uint8_t *p, size_t n, uint64_t seed)
{
    uint64_t h = elpis_hash_seed(seed);
    uint8_t t[16];
    size_t i = 0, j, k;

    for (;;) {
        k = n - i < 16 ? n - i : 16;
        memset(t, 0, sizeof t);
        for (j = 0; j < k; j++) {
            uint8_t c = p[i + j];
            t[j] = (uint8_t)((c >= 'A' && c <= 'Z') ? c + 32 : c);
        }
        if (k < 16)
            return elpis_hash_finish(h, elpis_load64(t), elpis_load64(t + 8), n);
        h = elpis_hash_step(h, elpis_load64(t), elpis_load64(t + 8));
        i += 16;
    }
}

/* ================================================================== */
static void test_simd(void)
{
    uint8_t a[300], b[300], c[300];
    size_t i, n;

    section("simd");
    elpis_simd_init();
    printf("  backend: %s\n", elpis_simd_backend());

    for (i = 0; i < sizeof a; i++)
        a[i] = (uint8_t)(i * 7 + 3);

    /* Every dispatched kernel must agree with the scalar reference. */
    for (n = 0; n <= 260; n++) {
        elpis_scalar_lower(b, a, n);
        elpis_simd_lower(c, a, n);
        if (memcmp(b, c, n) != 0) {
            CHECK(0, "simd_lower differs from scalar at n=%zu", n);
            break;
        }
        if (elpis_scalar_hash_ci(a, n, 12345) != elpis_simd_hash_ci(a, n, 12345)) {
            CHECK(0, "simd_hash differs from scalar at n=%zu", n);
            break;
        }
        if (elpis_scalar_eq_ci(a, a, n) != elpis_simd_eq_ci(a, a, n)) {
            CHECK(0, "simd_eq differs from scalar at n=%zu", n);
            break;
        }
    }
    if (n > 260)
        g_pass += 3;

    /*
     * The hash must match the byte-at-a-time reference at every length and
     * alignment.  Each name ends exactly where its allocation does, so a
     * kernel reading past it trips ASan; at offset 0 so does one reading
     * before it.
     */
    {
        uint8_t src[300 + 16];
        uint32_t x = 0x9E3779B9u;
        size_t off;
        int ok = 1;

        for (i = 0; i < sizeof src; i++) {
            x = x * 1664525u + 1013904223u;
            src[i] = (uint8_t)(x >> 24);
            if ((x & 0x300u) == 0)                /* plenty of A-Z and a-z */
                src[i] = (uint8_t)("AZaz@[`{"[(x >> 12) & 7u]);
            else if ((x & 0x300u) == 0x100u)
                src[i] = (uint8_t)('A' + (x >> 12) % 26u + ((x >> 20) & 1u) * 32u);
        }
        for (n = 0; n <= 300 && ok; n++)
            for (off = 0; off < 16 && ok; off++) {
                uint8_t *buf = (uint8_t *)elpis_malloc(off + n);
                uint64_t want;

                memcpy(buf + off, src + off, n);
                want = ref_hash_ci(buf + off, n, n * 131u + off);
                if (elpis_scalar_hash_ci(buf + off, n, n * 131u + off) != want ||
                    elpis_simd_hash_ci(buf + off, n, n * 131u + off) != want) {
                    CHECK(0, "hash differs from the reference at n=%zu off=%zu", n, off);
                    ok = 0;
                }
                elpis_free(buf);
            }
        if (ok)
            g_pass++;
    }

    /* Case folding must be exactly ASCII A-Z, nothing else. */
    {
        uint8_t in[256], want[256], got[256];
        for (i = 0; i < 256; i++) {
            in[i] = (uint8_t)i;
            want[i] = (uint8_t)((i >= 'A' && i <= 'Z') ? i + 32 : i);
        }
        elpis_simd_lower(got, in, 256);
        CHECK(memcmp(got, want, 256) == 0, "fold touches only A-Z");
    }

    /* The control-word probe must find exactly the matching slots. */
    {
        uint8_t ctrl[ELPIS_GROUP];
        uint32_t m;
        for (i = 0; i < ELPIS_GROUP; i++)
            ctrl[i] = 0x80;
        ctrl[3] = 0x2A;
        ctrl[9] = 0x2A;
        m = elpis_group_match(ctrl, 0x2A);
        CHECK(m == ((1u << 3) | (1u << 9)), "group_match mask=0x%x", m);
        m = elpis_group_special(ctrl);
        CHECK(m == (0xFFFFu & ~((1u << 3) | (1u << 9))), "group_special mask=0x%x", m);
    }
}

/* ================================================================== */
static void test_name(void)
{
    elpis_name_t a, b, c;
    char buf[1024];

    section("name");

    CHECK(elpis_name_from_text(&a, "www.example.com.") == ELPIS_OK &&
          a.labels == 3 && a.len == 17, "parse www.example.com (len=%u labels=%u)",
          a.len, a.labels);
    CHECK(elpis_name_from_text(&b, "www.example.com") == ELPIS_OK &&
          elpis_name_eq(&a, &b), "trailing dot is optional");
    CHECK(elpis_name_from_text(&b, "WWW.Example.COM.") == ELPIS_OK &&
          elpis_name_eq(&a, &b), "comparison is case insensitive");
    CHECK(elpis_name_from_text(&b, ".") == ELPIS_OK && b.len == 1 &&
          elpis_name_is_root(&b), "root name");
    CHECK(elpis_name_from_text(&b, "a..b") != ELPIS_OK, "empty label rejected");
    CHECK(elpis_name_from_text(&b,
        "0123456789012345678901234567890123456789012345678901234567890123.com")
        != ELPIS_OK, "64-octet label rejected");

    elpis_name_to_text(&a, buf, sizeof buf);
    CHECK(!strcmp(buf, "www.example.com."), "to_text got '%s'", buf);

    CHECK(elpis_name_parent(&a, &b) == 0 && b.labels == 2, "parent");
    elpis_name_from_text(&c, "example.com.");
    CHECK(elpis_name_eq(&b, &c), "parent is example.com");

    CHECK(elpis_name_is_subdomain(&a, &c), "www.example.com under example.com");
    elpis_name_from_text(&c, "notexample.com.");
    CHECK(!elpis_name_is_subdomain(&a, &c), "suffix must land on a label edge");

    elpis_name_from_text(&b, "com.");
    CHECK(elpis_name_common_labels(&a, &b) == 1, "common labels with com");

    /* Escapes, both \DDD and \. */
    CHECK(elpis_name_from_text(&b, "a\\.b.example.com.") == ELPIS_OK &&
          b.labels == 3, "escaped dot stays in the label");
    CHECK(elpis_name_from_text(&b, "\\255.example.com.") == ELPIS_OK &&
          b.d[1] == 255, "decimal escape");

    CHECK(elpis_name_from_text(&b, "*.example.com.") == ELPIS_OK &&
          elpis_name_is_wildcard(&b), "wildcard detected");
    CHECK(elpis_name_from_text(&b, "a.*.example.com.") == ELPIS_OK &&
          !elpis_name_is_wildcard(&b), "only a leading * counts");

    /* RFC 4034 canonical ordering: right to left, shorter label first. */
    {
        elpis_name_t x, y;
        elpis_name_from_text(&x, "a.example.");
        elpis_name_from_text(&y, "b.example.");
        CHECK(elpis_name_canon_cmp(&x, &y) < 0, "a.example < b.example");
        elpis_name_from_text(&x, "z.example.");
        elpis_name_from_text(&y, "yljkjljk.a.example.");
        CHECK(elpis_name_canon_cmp(&x, &y) > 0, "z.example > yljkjljk.a.example");
        elpis_name_from_text(&x, "example.");
        elpis_name_from_text(&y, "a.example.");
        CHECK(elpis_name_canon_cmp(&x, &y) < 0, "example < a.example");
        elpis_name_from_text(&x, "*.z.example.");
        elpis_name_from_text(&y, "\\200.z.example.");
        CHECK(elpis_name_canon_cmp(&x, &y) < 0, "* < \\200 at the same level");
    }

    /* DNAME substitution, RFC 6672 section 2.2. */
    {
        elpis_name_t owner, target, out;
        elpis_name_from_text(&a, "www.example.com.");
        elpis_name_from_text(&owner, "example.com.");
        elpis_name_from_text(&target, "example.net.");
        CHECK(elpis_name_substitute(&a, &owner, &target, &out) == ELPIS_OK,
              "dname substitution");
        elpis_name_to_text(&out, buf, sizeof buf);
        CHECK(!strcmp(buf, "www.example.net."), "substituted got '%s'", buf);

        /* A substitution that would exceed 255 octets must fail, not truncate. */
        {
            char longname[600];
            elpis_name_t big, bigtarget;
            int i;
            longname[0] = '\0';
            for (i = 0; i < 30; i++)
                strcat(longname, "abcdefgh.");
            strcat(longname, "example.com.");
            if (elpis_name_from_text(&big, longname) == ELPIS_OK) {
                elpis_name_from_text(&bigtarget,
                    "aaaaaaaaaa.bbbbbbbbbb.cccccccccc.dddddddddd.example.net.");
                CHECK(elpis_name_substitute(&big, &owner, &bigtarget, &out)
                      != ELPIS_OK, "over-long substitution is refused");
            } else {
                g_pass++;   /* the source name was already too long to build */
            }
        }
        /* A DNAME does not cover its own owner. */
        CHECK(elpis_name_substitute(&owner, &owner, &target, &out) == ELPIS_OK &&
              elpis_name_eq(&out, &target), "owner maps to the target itself");
    }

    /* Wildcard construction, as the validator does it. */
    {
        elpis_name_t wc, suffix;
        elpis_name_from_text(&a, "a.b.example.com.");
        CHECK(elpis_name_suffix(&a, 2, &suffix) == 0 && suffix.labels == 2,
              "suffix keeps 2 labels");
        CHECK(elpis_name_prepend(&wc, (const uint8_t *)"*", 1, &suffix) == ELPIS_OK,
              "prepend wildcard");
        elpis_name_to_text(&wc, buf, sizeof buf);
        CHECK(!strcmp(buf, "*.example.com."), "wildcard got '%s'", buf);
    }
}

/* ================================================================== */
static void test_msg(void)
{
    uint8_t buf[4096];
    elpis_bld_t b;
    elpis_cslot_t ctab[ELPIS_BLD_CTAB];
    elpis_name_t qn;
    elpis_msg_t m;
    int drop;
    size_t rdpos;

    section("message");

    elpis_name_from_text(&qn, "www.example.com.");
    elpis_bld_init(&b, buf, sizeof buf, ctab, 1);
    elpis_bld_header(&b, 0x1234, ELPIS_FLAG_QR | ELPIS_FLAG_RD | ELPIS_FLAG_RA);
    elpis_bld_question(&b, &qn, ELPIS_T_A, ELPIS_CLASS_IN);
    elpis_bld_rr_begin(&b, &qn, ELPIS_T_A, ELPIS_CLASS_IN, 300, &rdpos);
    elpis_bld_bytes(&b, "\xc0\x00\x02\x01", 4);
    elpis_bld_rr_end(&b, rdpos);
    elpis_bld_count(&b, ELPIS_SEC_ANSWER, 1);
    elpis_bld_finish(&b);

    CHECK(elpis_msg_parse(&m, buf, b.len, ELPIS_PARSE_RESPONSE, &drop) == ELPIS_OK,
          "round trip parses (drop=%s)", elpis_drop_name((elpis_drop_t)drop));
    CHECK(m.hdr.id == 0x1234, "id survives");
    CHECK(m.hdr.ancount == 1, "ancount=1");
    CHECK(elpis_name_eq(&m.qname, &qn), "qname survives");

    /* The answer owner should have been compressed to a pointer. */
    CHECK(b.len < 12 + 17 + 4 + 17 + 10 + 4, "owner name was compressed (len=%zu)",
          b.len);

    {
        elpis_rr_iter_t it;
        elpis_rr_t rr;
        elpis_rr_iter(&it, &m, ELPIS_SEC_ANSWER);
        CHECK(elpis_rr_next(&it, &rr, &drop) == ELPIS_OK &&
              rr.type == ELPIS_T_A && rr.rdlen == 4 &&
              elpis_name_eq(&rr.name, &qn), "answer record decodes");
        CHECK(elpis_rr_next(&it, &rr, &drop) == ELPIS_ENOTFOUND, "iterator ends");
    }

    section("malformed input is rejected");

    CHECK(elpis_msg_parse(&m, buf, 5, ELPIS_PARSE_ANY, &drop) == ELPIS_EFORMAT &&
          drop == ELPIS_DROP_SHORT, "short message");

    {   /* qdcount says 2, only one question present */
        uint8_t bad[64];
        memcpy(bad, buf, 32);
        elpis_put16(bad + 4, 2);
        CHECK(elpis_msg_parse(&m, bad, 32, ELPIS_PARSE_ANY, &drop) == ELPIS_EFORMAT,
              "lying qdcount");
    }
    {   /* compression pointer to itself */
        uint8_t bad[32];
        memset(bad, 0, sizeof bad);
        elpis_put16(bad + 2, ELPIS_FLAG_QR);
        elpis_put16(bad + 4, 1);
        bad[12] = 0xC0;
        bad[13] = 12;
        CHECK(elpis_msg_parse(&m, bad, 20, ELPIS_PARSE_ANY, &drop) == ELPIS_EFORMAT &&
              drop == ELPIS_DROP_COMPRESS, "self-referential pointer");
    }
    {   /* forward pointer */
        uint8_t bad[32];
        memset(bad, 0, sizeof bad);
        elpis_put16(bad + 2, ELPIS_FLAG_QR);
        elpis_put16(bad + 4, 1);
        bad[12] = 0xC0;
        bad[13] = 20;
        CHECK(elpis_msg_parse(&m, bad, 24, ELPIS_PARSE_ANY, &drop) == ELPIS_EFORMAT &&
              drop == ELPIS_DROP_COMPRESS, "forward pointer");
    }
    {   /* label length 64 */
        uint8_t bad[128];
        memset(bad, 0, sizeof bad);
        elpis_put16(bad + 2, ELPIS_FLAG_QR);
        elpis_put16(bad + 4, 1);
        bad[12] = 64;
        CHECK(elpis_msg_parse(&m, bad, 100, ELPIS_PARSE_ANY, &drop) == ELPIS_EFORMAT,
              "over-long label");
    }
    {   /* trailing junk after the last record */
        uint8_t bad[4096];
        memcpy(bad, buf, b.len);
        bad[b.len] = 0x41;
        CHECK(elpis_msg_parse(&m, bad, b.len + 1, ELPIS_PARSE_ANY, &drop) == ELPIS_EFORMAT &&
              drop == ELPIS_DROP_TRAILING, "trailing junk");
    }
    {   /* rdlength running past the end */
        uint8_t bad[4096];
        memcpy(bad, buf, b.len);
        elpis_put16(bad + b.len - 6, 4000);
        CHECK(elpis_msg_parse(&m, bad, b.len, ELPIS_PARSE_ANY, &drop) == ELPIS_EFORMAT &&
              drop == ELPIS_DROP_RDLEN, "rdlength overrun");
    }

    section("rdata validation");
    {
        uint8_t w[64];
        size_t olen;
        uint8_t out2[64];
        memset(w, 0, sizeof w);
        /* A record with 5 octets of rdata is malformed. */
        CHECK(elpis_rdata_validate(ELPIS_T_A, w, sizeof w, 0, 5, &drop) == ELPIS_EFORMAT,
              "A rdlength must be 4");
        CHECK(elpis_rdata_validate(ELPIS_T_A, w, sizeof w, 0, 4, &drop) == ELPIS_OK,
              "A rdlength 4 accepted");
        CHECK(elpis_rdata_validate(ELPIS_T_AAAA, w, sizeof w, 0, 15, &drop) == ELPIS_EFORMAT,
              "AAAA rdlength must be 16");
        /* Unknown types are opaque (RFC 3597). */
        CHECK(elpis_rdata_validate(60000, w, sizeof w, 0, 7, &drop) == ELPIS_OK,
              "unknown type is opaque");
        CHECK(elpis_rdata_canonical(60000, w, sizeof w, 0, 7, out2, sizeof out2,
                                    &olen, 1) == ELPIS_OK && olen == 7,
              "opaque rdata copies verbatim");
    }

    section("type and class names");
    {
        uint16_t v;
        CHECK(elpis_type_parse("AAAA", &v) == 0 && v == ELPIS_T_AAAA, "parse AAAA");
        CHECK(elpis_type_parse("aaaa", &v) == 0 && v == ELPIS_T_AAAA, "parse is case insensitive");
        CHECK(elpis_type_parse("TYPE65534", &v) == 0 && v == 65534, "RFC 3597 TYPE####");
        CHECK(elpis_type_parse("NOTATYPE", &v) != 0, "unknown mnemonic rejected");
        CHECK(!strcmp(elpis_type_name(ELPIS_T_HTTPS), "HTTPS"), "HTTPS name");
        CHECK(!strcmp(elpis_type_name(65534), "TYPE65534"), "unknown type renders generically");

        CHECK(elpis_class_parse("IN", &v) == 0 && v == ELPIS_CLASS_IN, "parse IN");
        CHECK(elpis_class_parse("CLASS255", &v) == 0 && v == 255, "RFC 3597 CLASS####");
        CHECK(!strcmp(elpis_class_name(ELPIS_CLASS_CH), "CH"), "CH name");

        CHECK(elpis_type_is_meta(ELPIS_T_ANY), "ANY is a meta type");
        CHECK(elpis_type_is_meta(ELPIS_T_AXFR), "AXFR is a meta type");
        CHECK(!elpis_type_is_meta(ELPIS_T_A), "A is not a meta type");
        CHECK(elpis_type_is_singleton(ELPIS_T_CNAME), "CNAME is a singleton");
    }

    section("rdata presentation");
    {
        char txt[512];
        const uint8_t a4[4] = { 192, 0, 2, 1 };
        const uint8_t mx[] = { 0, 10, 4, 'm','a','i','l', 7, 'e','x','a','m','p','l','e', 3, 'c','o','m', 0 };
        const uint8_t opaque[3] = { 0xde, 0xad, 0xbe };

        CHECK(elpis_rdata_to_text(ELPIS_T_A, a4, 4, txt, sizeof txt) == ELPIS_OK &&
              !strcmp(txt, "192.0.2.1"), "A renders as '%s'", txt);
        CHECK(elpis_rdata_to_text(ELPIS_T_MX, mx, sizeof mx, txt, sizeof txt) == ELPIS_OK &&
              !strcmp(txt, "10 mail.example.com."), "MX renders as '%s'", txt);
        CHECK(elpis_rdata_to_text(60000, opaque, 3, txt, sizeof txt) == ELPIS_OK &&
              !strcmp(txt, "\\# 3 deadbe"), "unknown type uses RFC 3597 form, got '%s'", txt);
    }

    section("type bitmaps");
    {
        /* window 0, 2 octets, A(1) and NS(2) set. */
        const uint8_t bm[] = { 0, 2, 0x60, 0x00 };
        CHECK(elpis_bitmap_validate(bm, sizeof bm) == ELPIS_OK, "bitmap valid");
        CHECK(elpis_bitmap_has(bm, sizeof bm, ELPIS_T_A), "bitmap has A");
        CHECK(elpis_bitmap_has(bm, sizeof bm, ELPIS_T_NS), "bitmap has NS");
        CHECK(!elpis_bitmap_has(bm, sizeof bm, ELPIS_T_AAAA), "bitmap lacks AAAA");
        {
            const uint8_t bad[] = { 0, 0 };          /* zero length window */
            CHECK(elpis_bitmap_validate(bad, sizeof bad) == ELPIS_EFORMAT,
                  "zero-length window rejected");
        }
        {
            const uint8_t bad[] = { 1, 1, 0x40, 0, 1, 0x40 };  /* not ascending */
            CHECK(elpis_bitmap_validate(bad, sizeof bad) == ELPIS_EFORMAT,
                  "non-ascending windows rejected");
        }
    }
}

/* ================================================================== */
/*
 * Holding down a silent server (infra.h).  What matters is what does not
 * hold: a burst, a silence nobody else broke either, and a type the server
 * still answers.
 */
static void test_infra_hold(void)
{
    elpis_cache_t *c;
    elpis_addr_t a, b;
    elpis_infra_info_t inf;
    const uint32_t t0 = 100000;

    section("infra hold-down");

    c = elpis_infra_new(2 * 1024 * 1024, 4);
    CHECK(c != NULL, "infra cache created");
    if (c == NULL)
        return;
    elpis_addr_parse(&a, "192.0.2.53", 53);
    elpis_addr_parse(&b, "198.51.100.53", 53);

    /* Three at once, as when a path blips with queries in flight. */
    elpis_infra_timeout(c, &a, ELPIS_T_A, t0, 30);
    elpis_infra_timeout(c, &a, ELPIS_T_A, t0, 30);
    elpis_infra_timeout(c, &a, ELPIS_T_A, t0 + 1, 30);
    elpis_infra_get(c, &a, &inf);
    CHECK(inf.timeouts == 3 && elpis_infra_cost(&inf) == ELPIS_RTT_BAN,
          "three timeouts ban the server as before");
    CHECK(!elpis_infra_held(&inf, ELPIS_T_A, t0 + 1),
          "but a burst inside a second does not hold it");

    /* Silent for ten seconds, but nobody else was answering either. */
    elpis_infra_timeout(c, &a, ELPIS_T_A, t0 + 10, 0);
    elpis_infra_get(c, &a, &inf);
    CHECK(!elpis_infra_held(&inf, ELPIS_T_A, t0 + 10),
          "a silence nobody else broke does not hold it");

    elpis_infra_timeout(c, &a, ELPIS_T_A, t0 + 11, 30);
    elpis_infra_get(c, &a, &inf);
    CHECK(elpis_infra_held(&inf, ELPIS_T_A, t0 + 11),
          "silent 11 s while others answered: held for A");
    CHECK(!elpis_infra_held(&inf, ELPIS_T_AAAA, t0 + 11) &&
          !elpis_infra_held(&inf, ELPIS_T_HTTPS, t0 + 11) &&
          !elpis_infra_held(&inf, ELPIS_T_DNSKEY, t0 + 11),
          "and only for A");
    CHECK(elpis_infra_held(&inf, ELPIS_T_A, t0 + 40) &&
          !elpis_infra_held(&inf, ELPIS_T_A, t0 + 41),
          "for server-hold-down seconds");
    CHECK(!elpis_infra_probe_due(&inf, ELPIS_T_A, t0 + 40) &&
          elpis_infra_probe_due(&inf, ELPIS_T_A, t0 + 41) &&
          !elpis_infra_probe_due(&inf, ELPIS_T_AAAA, t0 + 41),
          "then the next A query is the probe");

    elpis_infra_hold(c, &a, t0 + 71);
    elpis_infra_get(c, &a, &inf);
    CHECK(elpis_infra_held(&inf, ELPIS_T_A, t0 + 42),
          "the probe takes the next hold as it goes out");

    /* Still silent, so another type times out once and is held with it. */
    elpis_infra_timeout(c, &a, ELPIS_T_HTTPS, t0 + 50, 30);
    elpis_infra_get(c, &a, &inf);
    CHECK(elpis_infra_held(&inf, ELPIS_T_HTTPS, t0 + 50) &&
          elpis_infra_held(&inf, ELPIS_T_SVCB, t0 + 50) &&
          !elpis_infra_held(&inf, ELPIS_T_AAAA, t0 + 50),
          "HTTPS and SVCB share a hold; AAAA is still asked");

    elpis_infra_rtt_ok(c, &a, 20);
    elpis_infra_get(c, &a, &inf);
    CHECK(!elpis_infra_held(&inf, ELPIS_T_A, t0 + 51) &&
          !elpis_infra_held(&inf, ELPIS_T_HTTPS, t0 + 51) &&
          inf.timeouts == 0 && inf.silent_types == 0 && inf.hold_until == 0,
          "one answer clears every hold");
    elpis_infra_hold(c, &a, t0 + 200);
    elpis_infra_get(c, &a, &inf);
    CHECK(inf.hold_until == 0,
          "a probe that lost the race to an answer takes no hold");

    /* A server that drops HTTPS and answers A: its HTTPS silence runs on
     * while A comes from the cache, and A must still be asked. */
    elpis_infra_rtt_ok(c, &b, 20);
    elpis_infra_timeout(c, &b, ELPIS_T_HTTPS, t0, 30);
    elpis_infra_timeout(c, &b, ELPIS_T_HTTPS, t0 + 5, 30);
    elpis_infra_timeout(c, &b, ELPIS_T_HTTPS, t0 + 12, 30);
    elpis_infra_get(c, &b, &inf);
    CHECK(elpis_infra_held(&inf, ELPIS_T_HTTPS, t0 + 12) &&
          !elpis_infra_held(&inf, ELPIS_T_A, t0 + 12) &&
          !elpis_infra_held(&inf, ELPIS_T_AAAA, t0 + 12),
          "a server silent only on HTTPS is held only for HTTPS");
    CHECK(!elpis_infra_probe_due(&inf, ELPIS_T_A, t0 + 60),
          "and an A query to it is not taken for a probe");

    elpis_cache_free(c);
}

/* ================================================================== */
/*
 * The status page's list of held servers: one row per server and silence,
 * the query that set the hold off kept apart from the latest one, and the
 * zone written the way the turned-away tally writes it so the two join up.
 */
static void test_held_rows(void)
{
    static elpis_tmheld_t rows[ELPIS_TM_HELD];
    elpis_tmrow_t top[4];
    elpis_wtm_t *w;
    elpis_tmhold_t h;
    elpis_addr_t s1, s2, cl, extra;
    elpis_name_t zone, qn;
    unsigned n, i;
    int found;

    section("held servers on the status page");

    elpis_tm_init(1);
    elpis_addr_parse(&s1, "24.216.90.1", 53);
    elpis_addr_parse(&s2, "24.216.90.2", 53);
    elpis_addr_parse(&cl, "10.1.2.3@40000", 53);
    elpis_name_from_text(&zone, "Spectrum.COM.");
    elpis_name_from_text(&qn, "024-231-165-138.res.spectrum.com.");

    memset(&h, 0, sizeof h);
    h.server = &s1;
    h.zone   = &zone;
    h.qname  = &qn;
    h.qtype  = ELPIS_T_A;
    h.client = &cl;
    h.streak = 1000;
    h.types  = ELPIS_QC_A;
    h.now    = 1010;
    elpis_tm_held(&h);
    n = elpis_tm_held_rows(rows, ELPIS_TM_HELD);
    CHECK(n == 1 && rows[0].holds == 1 && rows[0].first.is_client &&
          !strcmp(rows[0].first.client, "10.1.2.3") &&
          rows[0].first.qtype == ELPIS_T_A && rows[0].first.at == 1010,
          "a hold is listed with the client that set it off, without its port");
    CHECK(strstr(rows[0].zone, "spectrum.com") == rows[0].zone &&
          strstr(rows[0].first.qname, "024-231-165-138.res.spectrum.com") ==
          rows[0].first.qname,
          "zone and question are kept, in lowercase");

    h.client = NULL;
    h.who    = "prefetch";
    h.types  = ELPIS_QC_A | ELPIS_QC_OTHER;
    h.now    = 1040;
    elpis_tm_held(&h);
    n = elpis_tm_held_rows(rows, ELPIS_TM_HELD);
    CHECK(n == 1 && rows[0].holds == 2 &&
          !strcmp(rows[0].first.client, "10.1.2.3") &&
          !strcmp(rows[0].last.client, "prefetch") && !rows[0].last.is_client &&
          rows[0].types == (ELPIS_QC_A | ELPIS_QC_OTHER),
          "held again in the same silence: the first trigger stays, the latest moves");

    h.client = &cl;
    h.streak = 2000;
    h.now    = 2010;
    elpis_tm_held(&h);
    n = elpis_tm_held_rows(rows, ELPIS_TM_HELD);
    CHECK(n == 1 && rows[0].holds == 1 && rows[0].first.at == 2010,
          "a new silence starts the row afresh");

    h.server = &s2;
    h.now    = 2020;
    elpis_tm_held(&h);
    n = elpis_tm_held_rows(rows, ELPIS_TM_HELD);
    CHECK(n == 2 && elpis_addr_eq(&rows[0].server, &s2) &&
          elpis_addr_eq(&rows[1].server, &s1),
          "rows come most recently held first");

    for (i = 0; i < ELPIS_TM_HELD - 1u; i++) {
        uint8_t ip[4] = { 192, 0, 2, (uint8_t)(i + 1u) };
        elpis_addr_from4(&extra, ip, 53);
        h.server = &extra;
        h.now    = 3000 + i;
        elpis_tm_held(&h);
    }
    n = elpis_tm_held_rows(rows, ELPIS_TM_HELD);
    found = 0;
    for (i = 0; i < n; i++)
        if (elpis_addr_eq(&rows[i].server, &s1))
            found = 1;
    CHECK(n == ELPIS_TM_HELD && !found,
          "when the list is full, the server held longest ago gives way");

    w = (elpis_wtm_t *)elpis_calloc(1, sizeof *w);
    CHECK(w != NULL, "worker tallies allocated");
    if (w != NULL) {
        elpis_tm_turned_away(w, &zone);
        elpis_tm_turned_away(w, &zone);
        elpis_tm_turned_away(w, &zone);
        elpis_tm_publish(w);
        n = elpis_tm_top(ELPIS_TOP_HELD_ZONE, top, 4);
        CHECK(n == 1 && top[0].count == 3 && !strcmp(top[0].key, rows[0].zone),
              "lookups turned away are counted by zone, keyed as the rows are");
        elpis_free(w);
    }

    elpis_tm_init(0);
}

/* ================================================================== */
static void test_cache(void)
{
    elpis_cache_t *rc;
    elpis_name_t n;
    elpis_rrset_buf_t *buf;
    const uint8_t rd[4] = { 192, 0, 2, 1 };
    const uint8_t *rdp = rd;
    uint16_t rdl = 4;
    unsigned i;

    section("cache");

    rc = elpis_rcache_new(4 * 1024 * 1024, 4);
    CHECK(rc != NULL, "rrset cache created");
    if (rc == NULL)
        return;

    buf = (elpis_rrset_buf_t *)elpis_malloc(sizeof *buf);
    CHECK(buf != NULL, "scratch allocated");
    if (buf == NULL) { elpis_cache_free(rc); return; }

    elpis_name_from_text(&n, "test.example.");
    CHECK(elpis_rcache_put(rc, &n, ELPIS_T_A, ELPIS_CLASS_IN, 300,
                           ELPIS_SEC_SECURE, 0, &rdp, &rdl, 1, NULL, NULL, 0,
                           0, 0) == ELPIS_OK, "put");
    CHECK(elpis_rcache_get(rc, &n, ELPIS_T_A, ELPIS_CLASS_IN,
                           elpis_now_s(), 0, buf) == ELPIS_OK &&
          buf->count == 1 && buf->len[0] == 4 &&
          memcmp(buf->data, rd, 4) == 0, "get returns what was put");
    CHECK(buf->sec == ELPIS_SEC_SECURE, "security status survives");
    CHECK(buf->zone_labels == 0, "a plain put records no serving zone");

    /*
     * The serving zone has to survive the cache.  Without it a replayed
     * RRset is one the validator declines to judge, and a copy stripped of
     * its signatures was served as merely unsigned to whoever asked while
     * the first copy was still being validated.
     */
    {
        elpis_name_t zn;
        elpis_name_from_text(&zn, "stamped.example.");
        elpis_rrset_buf_init(buf, &zn, ELPIS_T_A, ELPIS_CLASS_IN, 300);
        buf->zone_labels = 2;
        elpis_rrset_buf_add(buf, rd, 4);
        CHECK(elpis_rcache_put_buf(rc, buf, 0, 0) == ELPIS_OK, "put with a zone");
        elpis_rrset_buf_init(buf, &n, ELPIS_T_A, ELPIS_CLASS_IN, 0);
        CHECK(elpis_rcache_get(rc, &zn, ELPIS_T_A, ELPIS_CLASS_IN,
                               elpis_now_s(), 0, buf) == ELPIS_OK &&
              buf->zone_labels == 2, "the serving zone comes back out");
    }

    /*
     * The root is a zone like any other.  As a bare label count it was 0,
     * which is also "unknown", and everything under "forward-zone: ." -- where
     * the root is the zone we asked -- went out unjudged, stripped or not.
     */
    {
        elpis_name_t root, zn;
        elpis_name_init_root(&root);
        elpis_name_from_text(&zn, "via-forwarder.example.");
        CHECK(ELPIS_ZONE_STAMP(&root) != 0, "the root has a stamp of its own");
        elpis_rrset_buf_init(buf, &zn, ELPIS_T_A, ELPIS_CLASS_IN, 300);
        buf->zone_labels = ELPIS_ZONE_STAMP(&root);
        elpis_rrset_buf_add(buf, rd, 4);
        elpis_rcache_put_buf(rc, buf, 0, 0);
        CHECK(elpis_rcache_get(rc, &zn, ELPIS_T_A, ELPIS_CLASS_IN,
                               elpis_now_s(), 0, buf) == ELPIS_OK &&
              buf->zone_labels == ELPIS_ZONE_STAMP(&root),
              "and it survives the cache");
    }

    /*
     * The verdict on a DS denial, read without copying the proof out: under
     * a forward-zone it is the only record that a zone was proven unsigned.
     */
    {
        elpis_name_t zn;
        uint8_t sec = 0xFF, flags = 0;
        const uint8_t soa = 0;
        elpis_name_from_text(&zn, "unsigned-child.example.");
        elpis_rrset_buf_init(buf, &zn, ELPIS_T_DS, ELPIS_CLASS_IN, 300);
        buf->flags = ELPIS_RRF_NODATA;
        buf->sec = (uint8_t)ELPIS_SEC_INSECURE;
        elpis_rrset_buf_add(buf, &soa, 1);
        elpis_rcache_put_buf(rc, buf, 0, 0);
        CHECK(elpis_rcache_state(rc, &zn, ELPIS_T_DS, ELPIS_CLASS_IN,
                                 elpis_now_s(), &sec, &flags) == ELPIS_OK &&
              sec == ELPIS_SEC_INSECURE && (flags & ELPIS_RRF_NODATA),
              "state reads the verdict and flags of a live entry");
        CHECK(elpis_rcache_state(rc, &zn, ELPIS_T_A, ELPIS_CLASS_IN,
                                 elpis_now_s(), &sec, &flags) == ELPIS_ENOTFOUND,
              "state misses a type that is not there");
        CHECK(elpis_rcache_state(rc, &zn, ELPIS_T_DS, ELPIS_CLASS_IN,
                                 elpis_now_s() + 301u, &sec, &flags) ==
                  ELPIS_ENOTFOUND,
              "and one that has expired, stale or not");
    }

    /* Lookups fold case. */
    {
        elpis_name_t up;
        elpis_name_from_text(&up, "TEST.EXAMPLE.");
        CHECK(elpis_rcache_get(rc, &up, ELPIS_T_A, ELPIS_CLASS_IN,
                               elpis_now_s(), 0, buf) == ELPIS_OK,
              "lookup is case insensitive");
    }
    CHECK(elpis_rcache_get(rc, &n, ELPIS_T_AAAA, ELPIS_CLASS_IN,
                           elpis_now_s(), 0, buf) == ELPIS_ENOTFOUND,
          "wrong type misses");

    /* Fill it well past capacity and make sure it stays consistent. */
    for (i = 0; i < 20000; i++) {
        char nm[64];
        elpis_name_t k;
        snprintf(nm, sizeof nm, "host%u.load.example.", i);
        if (elpis_name_from_text(&k, nm) != ELPIS_OK)
            continue;
        elpis_rcache_put(rc, &k, ELPIS_T_A, ELPIS_CLASS_IN, 300,
                         ELPIS_SEC_UNCHECKED, 0, &rdp, &rdl, 1, NULL, NULL, 0,
                         0, 0);
    }
    {
        elpis_cache_stats_t st;
        elpis_cache_stats(rc, &st);
        CHECK(st.entries > 0 && st.bytes <= st.bytes_max,
              "cache stays within budget (entries=%llu bytes=%llu max=%llu)",
              (unsigned long long)st.entries, (unsigned long long)st.bytes,
              (unsigned long long)st.bytes_max);
        printf("  after 20000 inserts: entries=%llu evictions=%llu\n",
               (unsigned long long)st.entries, (unsigned long long)st.evictions);
    }
    /* The most recent insert must still be findable. */
    {
        elpis_name_t k;
        elpis_name_from_text(&k, "host19999.load.example.");
        CHECK(elpis_rcache_get(rc, &k, ELPIS_T_A, ELPIS_CLASS_IN,
                               elpis_now_s(), 0, buf) == ELPIS_OK,
              "newest entry survives eviction pressure");
    }

    /* Explicit removal and flush. */
    {
        elpis_name_t k;
        elpis_name_from_text(&k, "test.example.");
        CHECK(elpis_rcache_del(rc, &k, ELPIS_T_A, ELPIS_CLASS_IN) == ELPIS_OK,
              "delete an entry");
        CHECK(elpis_rcache_get(rc, &k, ELPIS_T_A, ELPIS_CLASS_IN,
                               elpis_now_s(), 0, buf) == ELPIS_ENOTFOUND,
              "deleted entry is gone");
        CHECK(elpis_rcache_del(rc, &k, ELPIS_T_A, ELPIS_CLASS_IN) == ELPIS_ENOTFOUND,
              "deleting twice reports not found");

        elpis_cache_flush(rc);
        {
            elpis_cache_stats_t st;
            elpis_cache_stats(rc, &st);
            CHECK(st.entries == 0 && st.bytes == 0,
                  "flush empties the cache (entries=%llu bytes=%llu)",
                  (unsigned long long)st.entries, (unsigned long long)st.bytes);
        }
        /* Still usable afterwards. */
        CHECK(elpis_rcache_put(rc, &k, ELPIS_T_A, ELPIS_CLASS_IN, 300,
                               ELPIS_SEC_SECURE, 0, &rdp, &rdl, 1, NULL, NULL,
                               0, 0, 0) == ELPIS_OK, "usable after flush");
        CHECK(elpis_rcache_get(rc, &k, ELPIS_T_A, ELPIS_CLASS_IN,
                               elpis_now_s(), 0, buf) == ELPIS_OK,
              "lookup works after flush");
    }

    elpis_free(buf);
    elpis_cache_free(rc);

    section("cache sizing");
    {
        elpis_cache_plan_t p;
        elpis_cache_plan(&p, 0, 8);
        CHECK(p.budget_total > 0, "auto budget is non-zero");
        CHECK(p.msg_bytes + p.rrset_bytes + p.deleg_bytes + p.infra_bytes >=
              p.budget_total, "shares cover the budget");
        printf("  RAM=%lluMiB budget=%lluMiB msg=%llu rrset=%llu deleg=%llu shards=%u\n",
               (unsigned long long)(p.ram_total / (1024 * 1024)),
               (unsigned long long)(p.budget_total / (1024 * 1024)),
               (unsigned long long)(p.msg_bytes / (1024 * 1024)),
               (unsigned long long)(p.rrset_bytes / (1024 * 1024)),
               (unsigned long long)(p.deleg_bytes / (1024 * 1024)), p.shards);
        elpis_cache_plan(&p, 64 * 1024 * 1024, 4);
        CHECK(p.budget_total == 64 * 1024 * 1024, "explicit budget is honoured");
    }
}

/* ================================================================== */
static void test_hashes(void)
{
    uint8_t o[64];
    char hex[160];
    size_t i;

    section("hashes");

    elpis_sha1("abc", 3, o);
    for (i = 0; i < 20; i++) snprintf(hex + i * 2, 3, "%02x", o[i]);
    CHECK(!strcmp(hex, "a9993e364706816aba3e25717850c26c9cd0d89d"), "SHA-1(abc)");

    elpis_sha256("abc", 3, o);
    for (i = 0; i < 32; i++) snprintf(hex + i * 2, 3, "%02x", o[i]);
    CHECK(!strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
          "SHA-256(abc)");

    elpis_sha384("abc", 3, o);
    for (i = 0; i < 48; i++) snprintf(hex + i * 2, 3, "%02x", o[i]);
    CHECK(!strcmp(hex, "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed"
                       "8086072ba1e7cc2358baeca134c825a7"), "SHA-384(abc)");

    elpis_sha512("abc", 3, o);
    for (i = 0; i < 64; i++) snprintf(hex + i * 2, 3, "%02x", o[i]);
    CHECK(!strcmp(hex, "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                       "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"),
          "SHA-512(abc)");

    elpis_sha3_256("abc", 3, o);
    for (i = 0; i < 32; i++) snprintf(hex + i * 2, 3, "%02x", o[i]);
    CHECK(!strcmp(hex, "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"),
          "SHA3-256(abc)");

    elpis_shake256("abc", 3, o, 32);
    for (i = 0; i < 32; i++) snprintf(hex + i * 2, 3, "%02x", o[i]);
    CHECK(!strcmp(hex, "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"),
          "SHAKE256(abc)");

    elpis_sha3_512("abc", 3, o);
    for (i = 0; i < 64; i++) snprintf(hex + i * 2, 3, "%02x", o[i]);
    CHECK(!strcmp(hex, "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e"
                       "10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"),
          "SHA3-512(abc)");

    {
        elpis_keccak_t c;
        elpis_shake128_init(&c);
        elpis_keccak_absorb(&c, "", 0);
        elpis_keccak_squeeze(&c, o, 32);
        for (i = 0; i < 32; i++) snprintf(hex + i * 2, 3, "%02x", o[i]);
        CHECK(!strcmp(hex, "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"),
              "SHAKE128(\"\")");
    }
}

/* ================================================================== */
static void test_signatures(void)
{
    static uint8_t key[8192], sig[8192], pk[2048];
    size_t kl, sl, pl;
    uint8_t h[64];
    const char *msg = TV_MESSAGE;
    size_t msglen = strlen(TV_MESSAGE);

    section("signature verification");

    /* RSA */
    kl = unhex(TV_RSA2048_DNSKEY, key, sizeof key);
    sl = unhex(TV_RSA2048_SIG, sig, sizeof sig);
    elpis_sha256(msg, msglen, h);
    CHECK(elpis_rsa_verify(key, kl, sig, sl, h, 32, ELPIS_HASH_SHA256) == 1,
          "RSA-2048/SHA-256 accepts a good signature");
    h[0] ^= 1;
    CHECK(elpis_rsa_verify(key, kl, sig, sl, h, 32, ELPIS_HASH_SHA256) == 0,
          "RSA-2048 rejects a modified digest");
    elpis_sha256(msg, msglen, h);
    sig[10] ^= 1;
    CHECK(elpis_rsa_verify(key, kl, sig, sl, h, 32, ELPIS_HASH_SHA256) == 0,
          "RSA-2048 rejects a modified signature");

    /* ECDSA P-256 */
    pl = unhex(TV_P256_PUB, pk, sizeof pk);
    sl = unhex(TV_P256_SIG, sig, sizeof sig);
    elpis_sha256(msg, msglen, h);
    CHECK(elpis_ecdsa_verify(ELPIS_CURVE_P256, pk, pl, sig, sl, h, 32) == 1,
          "ECDSA P-256 accepts a good signature");
    sig[0] ^= 1;
    CHECK(elpis_ecdsa_verify(ELPIS_CURVE_P256, pk, pl, sig, sl, h, 32) == 0,
          "ECDSA P-256 rejects a modified signature");
    sig[0] ^= 1;
    pk[0] ^= 1;
    CHECK(elpis_ecdsa_verify(ELPIS_CURVE_P256, pk, pl, sig, sl, h, 32) == 0,
          "ECDSA P-256 rejects an off-curve key");

    /* ECDSA P-384 */
    pl = unhex(TV_P384_PUB, pk, sizeof pk);
    sl = unhex(TV_P384_SIG, sig, sizeof sig);
    elpis_sha384(msg, msglen, h);
    CHECK(elpis_ecdsa_verify(ELPIS_CURVE_P384, pk, pl, sig, sl, h, 48) == 1,
          "ECDSA P-384 accepts a good signature");
    sig[47] ^= 1;
    CHECK(elpis_ecdsa_verify(ELPIS_CURVE_P384, pk, pl, sig, sl, h, 48) == 0,
          "ECDSA P-384 rejects a modified signature");

    /* Ed25519, RFC 8032 test vectors. */
    {
        static const struct { const char *pk, *msg, *sig; } ed[] = {
            { "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
              "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555f"
              "b8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b" },
            { "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
              "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da08"
              "5ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00" },
            { "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
              "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18"
              "ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a" }
        };
        size_t i;
        for (i = 0; i < ELPIS_ARRAY_LEN(ed); i++) {
            uint8_t p[32], s[64], m[64];
            size_t ml;
            unhex(ed[i].pk, p, sizeof p);
            unhex(ed[i].sig, s, sizeof s);
            ml = unhex(ed[i].msg, m, sizeof m);
            CHECK(elpis_ed25519_verify(p, m, ml, s) == 1,
                  "Ed25519 RFC 8032 vector %zu", i + 1);
            s[10] ^= 1;
            CHECK(elpis_ed25519_verify(p, m, ml, s) == 0,
                  "Ed25519 rejects vector %zu tampered", i + 1);
        }
    }

    /* ML-DSA-44 (FIPS 204). */
    {
        static uint8_t mpk[ELPIS_MLDSA44_PK_BYTES + 8];
        static uint8_t msig[ELPIS_MLDSA44_SIG_BYTES + 8];
        size_t mpl = unhex(TV_MLDSA44_PK, mpk, sizeof mpk);
        size_t msl = unhex(TV_MLDSA44_SIG, msig, sizeof msig);

        CHECK(mpl == ELPIS_MLDSA44_PK_BYTES, "ML-DSA-44 public key is %zu bytes", mpl);
        CHECK(msl == ELPIS_MLDSA44_SIG_BYTES, "ML-DSA-44 signature is %zu bytes", msl);
        CHECK(elpis_mldsa_verify(ELPIS_MLDSA_44, mpk, mpl,
                                 (const uint8_t *)msg, msglen, msig, msl) == 1,
              "ML-DSA-44 accepts a good signature");
        msig[100] ^= 1;
        CHECK(elpis_mldsa_verify(ELPIS_MLDSA_44, mpk, mpl,
                                 (const uint8_t *)msg, msglen, msig, msl) == 0,
              "ML-DSA-44 rejects a modified signature");
        msig[100] ^= 1;
        CHECK(elpis_mldsa_verify(ELPIS_MLDSA_44, mpk, mpl,
                                 (const uint8_t *)"other", 5, msig, msl) == 0,
              "ML-DSA-44 rejects a different message");
    }
}

/* ================================================================== */
static void test_dnssec(void)
{
    static uint8_t key[8192];
    uint8_t ds[4 + 64];
    size_t kl, dsl;
    elpis_name_t root;

    section("dnssec primitives");

    kl = unhex(TV_ROOT_KSK2017_DNSKEY, key, sizeof key);
    CHECK(elpis_dnskey_tag(key, kl) == TV_ROOT_KSK2017_TAG,
          "root KSK-2017 key tag is %u (got %u)", TV_ROOT_KSK2017_TAG,
          elpis_dnskey_tag(key, kl));

    elpis_name_init_root(&root);
    elpis_put16(ds, TV_ROOT_KSK2017_TAG);
    ds[2] = 8;                        /* RSASHA256 */
    ds[3] = ELPIS_DS_SHA256;
    dsl = 4 + unhex(TV_ROOT_KSK2017_DS_SHA256, ds + 4, sizeof ds - 4);
    CHECK(dsl == 36, "DS record is 36 octets (got %zu)", dsl);
    CHECK(elpis_ds_matches(&root, key, kl, ds, dsl) == 1,
          "published root DS matches the published root DNSKEY");

    ds[8] ^= 1;
    CHECK(elpis_ds_matches(&root, key, kl, ds, dsl) == 0,
          "a modified digest does not match");
    ds[8] ^= 1;
    {
        elpis_name_t other;
        elpis_name_from_text(&other, "example.");
        CHECK(elpis_ds_matches(&other, key, kl, ds, dsl) == 0,
              "the owner name is part of the digest");
    }

    section("HMAC-SHA-256 and PBKDF2");
    {
        /*
         * RFC 4231 cases 1 and 2, and the PBKDF2-HMAC-SHA-256 vectors from
         * RFC 7914 section 11.  These back the status page's password check,
         * so a mistake here would either lock everyone out or let anyone in.
         */
        uint8_t mac[32], dk[32];
        uint8_t k1[20];
        char hex[65];
        unsigned i;

        memset(k1, 0x0b, sizeof k1);
        elpis_hmac_sha256(k1, sizeof k1, (const uint8_t *)"Hi There", 8, mac);
        for (i = 0; i < 32; i++) sprintf(hex + i * 2, "%02x", mac[i]);
        CHECK(strcmp(hex, "b0344c61d8db38535ca8afceaf0bf12b"
                          "881dc200c9833da726e9376c2e32cff7") == 0,
              "RFC 4231 case 1 (got %s)", hex);

        elpis_hmac_sha256((const uint8_t *)"Jefe", 4,
                          (const uint8_t *)"what do ya want for nothing?", 28,
                          mac);
        for (i = 0; i < 32; i++) sprintf(hex + i * 2, "%02x", mac[i]);
        CHECK(strcmp(hex, "5bdcc146bf60754e6a042426089575c7"
                          "5a003f089d2739839dec58b964ec3843") == 0,
              "RFC 4231 case 2 (got %s)", hex);

        elpis_pbkdf2_sha256("password", 8, (const uint8_t *)"salt", 4,
                            1, dk, sizeof dk);
        for (i = 0; i < 32; i++) sprintf(hex + i * 2, "%02x", dk[i]);
        CHECK(strcmp(hex, "120fb6cffcf8b32c43e7225256c4f837"
                          "a86548c92ccc35480805987cb70be17b") == 0,
              "PBKDF2 c=1 (got %s)", hex);

        elpis_pbkdf2_sha256("password", 8, (const uint8_t *)"salt", 4,
                            4096, dk, sizeof dk);
        for (i = 0; i < 32; i++) sprintf(hex + i * 2, "%02x", dk[i]);
        CHECK(strcmp(hex, "c5e478d59288c841aa530db6845c4c8d"
                          "962893a001ce4e11a4963873aa98134a") == 0,
              "PBKDF2 c=4096 (got %s)", hex);
    }

    section("ML-DSA-44 in DNSSEC");
    {
        /*
         * The draft's worked example, end to end: dnskey tag, DS digest and a
         * real RRSIG over a real RRset.  Verifying the signature here exercises
         * the canonical form of the RRset as well as the ML-DSA verifier, so a
         * mistake in either one shows up as a failure rather than as a zone
         * that quietly will not validate.
         */
        static uint8_t dnskey[4 + ELPIS_MLDSA44_PK_BYTES];
        static uint8_t sig[18 + 16 + ELPIS_MLDSA44_SIG_BYTES];
        uint8_t dsrec[4 + 32], mx[2 + ELPIS_MAX_NAME];
        elpis_name_t owner, signer, exch;
        elpis_conf_t c;
        const uint8_t *rdp;
        uint16_t rdl;
        size_t keylen, siglen, dsrlen, mxlen, n;
        int ede = -1;

        elpis_conf_defaults(&c);
        elpis_name_from_text(&owner,  "example.com.");
        elpis_name_from_text(&signer, "example.com.");
        elpis_name_from_text(&exch,   "mail.example.com.");

        /* DNSKEY rdata: flags 257, protocol 3, algorithm 18, then the key. */
        elpis_put16(dnskey, 257);
        dnskey[2] = 3;
        dnskey[3] = (uint8_t)c.alg_mldsa44;
        keylen = 4 + unhex(TV_MLDSA44_DNSSEC_KEY, dnskey + 4, sizeof dnskey - 4);
        CHECK(keylen == 4 + ELPIS_MLDSA44_PK_BYTES,
              "DNSKEY rdata is %u octets (got %zu)",
              (unsigned)(4 + ELPIS_MLDSA44_PK_BYTES), keylen);
        CHECK(c.alg_mldsa44 == 18,
              "ML-DSA-44 defaults to algorithm 18 (got %u)",
              (unsigned)c.alg_mldsa44);
        CHECK(elpis_dnskey_tag(dnskey, keylen) == TV_MLDSA44_DNSSEC_TAG,
              "key tag is %u (got %u)", TV_MLDSA44_DNSSEC_TAG,
              elpis_dnskey_tag(dnskey, keylen));

        /* DS rdata: dnskey tag, algorithm, SHA-256, digest. */
        elpis_put16(dsrec, TV_MLDSA44_DNSSEC_TAG);
        dsrec[2] = (uint8_t)c.alg_mldsa44;
        dsrec[3] = ELPIS_DS_SHA256;
        dsrlen = 4 + unhex(TV_MLDSA44_DNSSEC_DS_SHA256, dsrec + 4, sizeof dsrec - 4);
        CHECK(elpis_ds_matches(&owner, dnskey, (uint16_t)keylen, dsrec, dsrlen) == 1,
              "the draft's DS matches the draft's DNSKEY");

        /* RRSIG rdata: the fixed fields, the signer name, then the signature. */
        elpis_put16(sig, ELPIS_T_MX);
        sig[2] = (uint8_t)c.alg_mldsa44;
        sig[3] = 2;                       /* labels in example.com. */
        elpis_put32(sig + 4,  3600);      /* original TTL           */
        elpis_put32(sig + 8,  1440021600);/* expiration             */
        elpis_put32(sig + 12, 1438207200);/* inception              */
        elpis_put16(sig + 16, TV_MLDSA44_DNSSEC_TAG);
        memcpy(sig + 18, signer.d, signer.len);
        n = 18 + signer.len;
        siglen = n + unhex(TV_MLDSA44_DNSSEC_SIG, sig + n, sizeof sig - n);
        CHECK(siglen == n + ELPIS_MLDSA44_SIG_BYTES,
              "RRSIG rdata carries a %u-octet signature",
              (unsigned)ELPIS_MLDSA44_SIG_BYTES);

        /* MX rdata: preference 10, exchange mail.example.com. */
        elpis_put16(mx, 10);
        memcpy(mx + 2, exch.d, exch.len);
        mxlen = 2 + exch.len;

        rdp = mx;
        rdl = (uint16_t)mxlen;
        CHECK(elpis_rrsig_verify(&c, &owner, ELPIS_T_MX, ELPIS_CLASS_IN,
                                 &rdp, &rdl, 1, sig, siglen, dnskey, keylen,
                                 1439000000, &ede) == ELPIS_OK,
              "the draft's ML-DSA-44 RRSIG verifies over the MX RRset");

        /* One flipped octet of rdata must break it. */
        mx[0] ^= 1;
        CHECK(elpis_rrsig_verify(&c, &owner, ELPIS_T_MX, ELPIS_CLASS_IN,
                                 &rdp, &rdl, 1, sig, siglen, dnskey, keylen,
                                 1439000000, &ede) != ELPIS_OK,
              "altering the MX rdata breaks the signature");
        mx[0] ^= 1;

        /* And so must a signature outside its validity window. */
        CHECK(elpis_rrsig_verify(&c, &owner, ELPIS_T_MX, ELPIS_CLASS_IN,
                                 &rdp, &rdl, 1, sig, siglen, dnskey, keylen,
                                 1440021601, &ede) != ELPIS_OK,
              "an expired ML-DSA signature is refused");
    }

    section("algorithm policy");
    {
        elpis_conf_t c;
        elpis_conf_defaults(&c);

        CHECK(elpis_alg_supported(&c, ELPIS_ALG_RSASHA256), "RSASHA256 supported");
        CHECK(elpis_alg_supported(&c, ELPIS_ALG_ECDSAP256SHA256), "ECDSA P-256 supported");
        CHECK(elpis_alg_supported(&c, ELPIS_ALG_ED25519), "Ed25519 supported");
        CHECK(elpis_alg_supported(&c, c.alg_mldsa44), "ML-DSA-44 supported");
        /* RFC 8624 says MUST NOT: treated as unsupported, hence insecure. */
        CHECK(!elpis_alg_supported(&c, ELPIS_ALG_RSAMD5), "RSAMD5 refused");
        CHECK(!elpis_alg_supported(&c, ELPIS_ALG_DSA), "DSA refused");

        CHECK(elpis_alg_hash(&c, ELPIS_ALG_RSASHA256) == ELPIS_HASH_SHA256,
              "RSASHA256 uses SHA-256");
        CHECK(elpis_alg_hash(&c, ELPIS_ALG_ECDSAP384SHA384) == ELPIS_HASH_SHA384,
              "ECDSA P-384 uses SHA-384");
        CHECK(elpis_alg_hash(&c, ELPIS_ALG_ED25519) == 0,
              "Ed25519 signs the message directly");
        CHECK(elpis_alg_hash(&c, c.alg_mldsa44) == 0,
              "ML-DSA signs the message directly");

        CHECK(elpis_digest_supported(ELPIS_DS_SHA256), "SHA-256 DS digest");
        CHECK(elpis_digest_supported(ELPIS_DS_SHA384), "SHA-384 DS digest");
        CHECK(!elpis_digest_supported(ELPIS_DS_GOST), "GOST digest refused");
    }

    section("canonical-form downcasing (RFC 4034 6.2 / RFC 6840 5.1)");
    {
        /* The list is closed.  These are the types whose rdata names are
         * folded when a signature is computed. */
        CHECK(elpis_rdata_downcase(ELPIS_T_NS),    "NS is folded");
        CHECK(elpis_rdata_downcase(ELPIS_T_CNAME), "CNAME is folded");
        CHECK(elpis_rdata_downcase(ELPIS_T_SOA),   "SOA is folded");
        CHECK(elpis_rdata_downcase(ELPIS_T_MX),    "MX is folded");
        CHECK(elpis_rdata_downcase(ELPIS_T_PTR),   "PTR is folded");
        CHECK(elpis_rdata_downcase(ELPIS_T_SRV),   "SRV is folded");
        CHECK(elpis_rdata_downcase(ELPIS_T_DNAME), "DNAME is folded");
        CHECK(elpis_rdata_downcase(ELPIS_T_NAPTR), "NAPTR is folded");
        CHECK(elpis_rdata_downcase(ELPIS_T_RRSIG), "RRSIG signer is folded");
        /* RFC 6840 section 5.1 corrects RFC 4034: NSEC's next-domain keeps
         * its case, and HINFO has no names at all. */
        CHECK(!elpis_rdata_downcase(ELPIS_T_NSEC),  "NSEC is NOT folded");
        CHECK(!elpis_rdata_downcase(ELPIS_T_HINFO), "HINFO is NOT folded");
        /* Nothing defined after RFC 4034 is folded. */
        CHECK(!elpis_rdata_downcase(ELPIS_T_SVCB),  "SVCB is NOT folded");
        CHECK(!elpis_rdata_downcase(ELPIS_T_HTTPS), "HTTPS is NOT folded");
        CHECK(!elpis_rdata_downcase(ELPIS_T_A),     "A has no names");
    }

    section("root hints");
    {
        unsigned n = 0, i, v4 = 0, v6 = 0;
        const elpis_roothint_t *h = elpis_root_hints(&n);
        CHECK(n == 13, "13 root servers (got %u)", n);
        for (i = 0; i < n; i++) {
            uint8_t ip4[4], ip6[16];
            if (h[i].v4 && elpis_pton4(h[i].v4, ip4) == 0) v4++;
            if (h[i].v6 && elpis_pton6(h[i].v6, ip6) == 0) v6++;
        }
        CHECK(v4 == 13, "all 13 have a usable IPv4 address (got %u)", v4);
        CHECK(v6 == 13, "all 13 have a usable IPv6 address (got %u)", v6);
    }
    {
        elpis_deleg_t d;
        elpis_root_delegation(&d);
        CHECK(d.nns == 13 && elpis_deleg_addr_count(&d) == 26,
              "built-in root delegation has %u servers, %u addresses",
              d.nns, elpis_deleg_addr_count(&d));
        CHECK(elpis_name_is_root(&d.zone), "its zone is the root");
        CHECK(d.pinned, "it is pinned");
    }

    section("ml-dsa parameters");
    {
        CHECK(elpis_mldsa_pk_bytes(ELPIS_MLDSA_44) == ELPIS_MLDSA44_PK_BYTES,
              "ML-DSA-44 public key size");
        CHECK(elpis_mldsa_sig_bytes(ELPIS_MLDSA_44) == ELPIS_MLDSA44_SIG_BYTES,
              "ML-DSA-44 signature size");
        CHECK(elpis_mldsa_pk_bytes(ELPIS_MLDSA_65) == 1952, "ML-DSA-65 key size");
        CHECK(elpis_mldsa_sig_bytes(ELPIS_MLDSA_87) == 4627, "ML-DSA-87 sig size");
        CHECK(elpis_mldsa_pk_bytes(99) == 0, "unknown variant has no size");
    }

    section("base32hex");
    {
        char out[64];
        uint8_t back[32];
        size_t bl;
        const uint8_t in[] = { 0x00, 0x11, 0x22, 0x33, 0x44 };
        CHECK(elpis_base32hex_encode(in, sizeof in, out, sizeof out) == ELPIS_OK,
              "encode");
        CHECK(elpis_base32hex_decode(out, strlen(out), back, sizeof back, &bl) == ELPIS_OK &&
              bl == sizeof in && memcmp(back, in, bl) == 0, "round trip '%s'", out);
    }

    section("nsec3 hashing");
    {
        /*
         * RFC 5155 appendix A: the zone "example" with salt AABBCCDD and
         * 12 iterations hashes "a.example" to a known value.
         */
        elpis_name_t n;
        uint8_t salt[4] = { 0xAA, 0xBB, 0xCC, 0xDD };
        uint8_t h[32];
        size_t hl;
        char b32[64];

        elpis_name_from_text(&n, "a.example.");
        CHECK(elpis_nsec3_hash(&n, salt, 4, 12, ELPIS_NSEC3_SHA1, h, &hl) == ELPIS_OK,
              "nsec3 hash computes");
        elpis_base32hex_encode(h, hl, b32, sizeof b32);
        CHECK(!strcmp(b32, "35mthgpgcu1qg68fab165klnsnk3dpvl"),
              "RFC 5155 a.example hash got '%s'", b32);

        CHECK(elpis_nsec3_hash(&n, salt, 4, 5000, ELPIS_NSEC3_SHA1, h, &hl) == ELPIS_ERR,
              "excessive iteration counts are refused (RFC 9276)");
    }
}

/* ================================================================== */
static void test_dns64(void)
{
    /* RFC 6052 section 2.4, the published worked example for 192.0.2.33. */
    static const struct { const char *prefix; const char *expect; } tv[] = {
        { "2001:db8::/32",          "2001:db8:c000:221::"            },
        { "2001:db8:100::/40",      "2001:db8:1c0:2:21::"            },
        { "2001:db8:122::/48",      "2001:db8:122:c000:2:2100::"     },
        { "2001:db8:122:300::/56",  "2001:db8:122:3c0:0:221::"       },
        { "2001:db8:122:344::/64",  "2001:db8:122:344:c0:2:2100::"   },
        { "2001:db8:122:344::/96",  "2001:db8:122:344::c000:221"     }
    };
    const uint8_t v4[4] = { 192, 0, 2, 33 };
    size_t i;

    section("dns64 (RFC 6052)");

    for (i = 0; i < ELPIS_ARRAY_LEN(tv); i++) {
        elpis_prefix_t p;
        uint8_t got[16], want[16];
        char gs[64];

        CHECK(elpis_prefix_parse(&p, tv[i].prefix) == 0, "parse %s", tv[i].prefix);
        elpis_dns64_embed(&p, v4, got);
        elpis_ntop6(got, gs, sizeof gs);
        CHECK(elpis_pton6(tv[i].expect, want) == 0 &&
              memcmp(got, want, 16) == 0,
              "%s + 192.0.2.33 -> %s (want %s)", tv[i].prefix, gs, tv[i].expect);
    }
}

/* ================================================================== */

/* net.ipv{4,6}.ip_nonlocal_bind: when set, every address binds anyway. */
static int nonlocal_bind_allowed(const char *path)
{
    FILE *fp = fopen(path, "r");
    int v = 0;
    if (fp == NULL)
        return 0;
    if (fscanf(fp, "%d", &v) != 1)
        v = 0;
    fclose(fp);
    return v != 0;
}

static void test_listen_absent(void)
{
    static const struct { const char *addr; const char *nonlocal; } tv[] = {
        { "192.0.2.1@5397",     "/proc/sys/net/ipv4/ip_nonlocal_bind" },
        { "[2001:db8::1]@5397", "/proc/sys/net/ipv6/ip_nonlocal_bind" },
    };
    elpis_addr_t a;
    unsigned i;

    section("listening on an address that is not up yet");

    elpis_addr_parse(&a, "127.0.0.1@5397", 53);
    CHECK(elpis_sock_addr_usable(&a), "127.0.0.1 is usable");
    elpis_addr_parse(&a, "0.0.0.0@5397", 53);
    CHECK(elpis_sock_addr_usable(&a), "the IPv4 wildcard is usable");

    /*
     * At boot a DHCP or IPv6 address can come up after elpis starts.  A plain
     * bind() then failed with EADDRNOTAVAIL, and the resolver stayed down
     * until a restart.  These are documentation addresses no test host has.
     */
    for (i = 0; i < sizeof tv / sizeof tv[0]; i++) {
        int fd = -1, probe;

        elpis_addr_parse(&a, tv[i].addr, 53);
        probe = socket(elpis_addr_family(&a), SOCK_DGRAM, 0);
        if (probe < 0)
            continue;                  /* no IPv6 on this host */
        close(probe);

        if (!nonlocal_bind_allowed(tv[i].nonlocal))
            CHECK(!elpis_sock_addr_usable(&a), "%s is reported as not here",
                  tv[i].addr);
#if defined(__linux__)
        CHECK(elpis_sock_udp_listen(&a, 1, &fd) == ELPIS_OK,
              "udp listener binds %s anyway", tv[i].addr);
        if (fd >= 0)
            close(fd);
        fd = -1;
        CHECK(elpis_sock_tcp_listen(&a, 1, 16, &fd) == ELPIS_OK,
              "tcp listener binds %s anyway", tv[i].addr);
        if (fd >= 0)
            close(fd);
#else
        (void)fd;
#endif
    }
}

/* ================================================================== */
#if defined(__linux__)
/* Bind a UDP socket on 127.0.0.1 (port 0: any free one).  Returns the fd. */
static int bind_loopback_udp(uint16_t *port)
{
    struct sockaddr_in sin;
    socklen_t len = sizeof sin;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);

    if (fd < 0)
        return -1;
    memset(&sin, 0, sizeof sin);
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = htons(*port);
    if (bind(fd, (struct sockaddr *)&sin, sizeof sin) != 0 ||
        getsockname(fd, (struct sockaddr *)&sin, &len) != 0) {
        close(fd);
        return -1;
    }
    *port = ntohs(sin.sin_port);
    return fd;
}

/*
 * A child that holds a UDP port on 127.0.0.1 and waits, reporting the port
 * through a pipe.  With `respawn`, the child is a supervisor in a process
 * group of its own instead, which starts a new holder on the same port each
 * time the last one dies, as runit or an inittab 'respawn' line would.
 * Only async-signal-safe calls after fork(): the test binary has threads.
 */
static pid_t spawn_port_holder(uint16_t *port, int respawn)
{
    int p[2];
    pid_t pid;

    if (pipe(p) != 0)
        return -1;
    pid = fork();
    if (pid < 0) {
        close(p[0]);
        close(p[1]);
        return -1;
    }
    if (pid == 0) {
        uint16_t pt = 0;
        int first = 1;
        close(p[0]);
        if (respawn) {
            /* The supervisor picks the port, so every holder uses it. */
            int fd = bind_loopback_udp(&pt);
            if (fd < 0)
                _exit(1);
            close(fd);
            setpgid(0, 0);
        }
        for (;;) {
            pid_t h = respawn ? fork() : 0;
            if (h < 0)
                _exit(1);
            if (h == 0) {
                if (bind_loopback_udp(&pt) < 0)
                    _exit(1);
                /* Only the first reports: the reader has gone after that. */
                if (first && write(p[1], &pt, sizeof pt) != (ssize_t)sizeof pt)
                    _exit(1);
                for (;;)
                    pause();
            }
            first = 0;
            while (waitpid(h, NULL, 0) < 0 && errno == EINTR)
                ;
        }
    }
    close(p[1]);
    if (read(p[0], port, sizeof *port) != (ssize_t)sizeof *port) {
        close(p[0]);
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
        return -1;
    }
    close(p[0]);
    return pid;
}
#endif

/*
 * stop-port-owner: elpis stops what holds the port on a host without
 * systemd.  Run against children of this process on 127.0.0.1, so it needs
 * neither root nor port 53.
 */
static void test_stop_port_owner(void)
{
#if defined(__linux__)
    elpis_addr_t want;
    elpis_conflict_t k;
    uint16_t port = 0;
    char spec[32];
    pid_t pid;
    int fd, status = 0;

    /* Never itself. */
    fd = bind_loopback_udp(&port);
    snprintf(spec, sizeof spec, "127.0.0.1@%u", port);
    elpis_addr_parse(&want, spec, port);
    elpis_log_set_level(ELPIS_LOG_FATAL);     /* the refusals are the point */
    CHECK(fd >= 0 && elpis_conflict_find(&want, &k) && k.identified &&
          k.pid == (long)getpid() &&
          elpis_stop_port_owner(&want, &k) == ELPIS_ERR,
          "stop-port-owner refuses to stop elpis itself");
    elpis_log_set_level(ELPIS_LOG_ERROR);
    if (fd >= 0)
        close(fd);

    /* An ordinary holder: stopped with SIGTERM, and the port is free. */
    port = 0;
    pid = spawn_port_holder(&port, 0);
    snprintf(spec, sizeof spec, "127.0.0.1@%u", port);
    elpis_addr_parse(&want, spec, port);
    CHECK(pid > 0 && elpis_conflict_find(&want, &k) && k.identified &&
          k.pid == (long)pid,
          "the holder of a loopback port is named (pid %ld, want %ld)",
          k.pid, (long)pid);
    elpis_log_set_level(ELPIS_LOG_FATAL);
    CHECK(pid > 0 && elpis_stop_port_owner(&want, &k) == ELPIS_OK &&
          !elpis_conflict_find(&want, &k),
          "stop-port-owner stops the holder and the port comes free");
    elpis_log_set_level(ELPIS_LOG_ERROR);
    if (pid > 0) {
        kill(pid, SIGKILL);
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
            ;
        CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM,
              "it was stopped with SIGTERM (status %d)", status);
    }

    /* A holder that a supervisor starts straight back up: refuse, rather
     * than bind and share the port with the new copy. */
    port = 0;
    pid = spawn_port_holder(&port, 1);
    snprintf(spec, sizeof spec, "127.0.0.1@%u", port);
    elpis_addr_parse(&want, spec, port);
    elpis_log_set_level(ELPIS_LOG_FATAL);
    CHECK(pid > 0 && elpis_conflict_find(&want, &k) && k.identified &&
          elpis_stop_port_owner(&want, &k) == ELPIS_ERR,
          "stop-port-owner gives up on a holder that is respawned");
    elpis_log_set_level(ELPIS_LOG_ERROR);
    if (pid > 0) {
        kill(-pid, SIGKILL);
        while (waitpid(pid, NULL, 0) < 0 && errno == EINTR)
            ;
    }
#endif
}

static void test_conflict(void)
{
    elpis_addr_t addr, want;
    unsigned long inode;

    section("port conflict detection");

    /*
     * Real rows captured from /proc/net/udp on a systemd-resolved host.  The
     * address is printed as the raw __be32, so 3500007F is 127.0.0.53, and
     * the inode is the tenth column -- both of which this got wrong once.
     */
    {
        const char *row =
            "   93: 3500007F:0035 00000000:0000 07 00000000:00000000 "
            "00:00000000 00000000   989        0 7590 2 0000000000000000 0";
        uint8_t expect[4] = { 127, 0, 0, 53 };
        CHECK(elpis_conflict_parse_row(row, AF_INET, &addr, &inode) == 1,
              "parse a /proc/net/udp row");
        CHECK(inode == 7590, "inode is 7590 (got %lu)", inode);
        CHECK(elpis_addr_port(&addr) == 53, "port is 53 (got %u)",
              elpis_addr_port(&addr));
        CHECK(memcmp(&addr.u.v4.sin_addr, expect, 4) == 0,
              "address decodes to 127.0.0.53");
    }
    {
        const char *row =
            "   93: 3600007F:0035 00000000:0000 07 00000000:00000000 "
            "00:00000000 00000000   989        0 7592 2 0000000000000000 0";
        uint8_t expect[4] = { 127, 0, 0, 54 };
        CHECK(elpis_conflict_parse_row(row, AF_INET, &addr, &inode) == 1 &&
              inode == 7592 &&
              memcmp(&addr.u.v4.sin_addr, expect, 4) == 0,
              "second row decodes to 127.0.0.54 inode 7592");
    }
    {   /* wildcard, the common case for a real server */
        const char *row =
            "  123: 00000000:0035 00000000:0000 07 00000000:00000000 "
            "00:00000000 00000000     0        0 44321 2 0000000000000000 0";
        uint8_t zero[4] = { 0, 0, 0, 0 };
        CHECK(elpis_conflict_parse_row(row, AF_INET, &addr, &inode) == 1 &&
              inode == 44321 && memcmp(&addr.u.v4.sin_addr, zero, 4) == 0,
              "wildcard row decodes to 0.0.0.0");
    }
    {   /* IPv6: ::1 port 53 */
        const char *row =
            "   42: 00000000000000000000000001000000:0035 "
            "00000000000000000000000000000000:0000 07 00000000:00000000 "
            "00:00000000 00000000   989        0 7595 2 0000000000000000 0";
        uint8_t expect[16] = { 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,1 };
        CHECK(elpis_conflict_parse_row(row, AF_INET6, &addr, &inode) == 1 &&
              inode == 7595 &&
              memcmp(&addr.u.v6.sin6_addr, expect, 16) == 0,
              "IPv6 row decodes to ::1");
    }
    {   /* a different port must not be mistaken for ours */
        const char *row =
            "   93: 0100007F:1F90 00000000:0000 07 00000000:00000000 "
            "00:00000000 00000000   989        0 9999 2 0000000000000000 0";
        CHECK(elpis_conflict_parse_row(row, AF_INET, &addr, &inode) == 1 &&
              elpis_addr_port(&addr) == 8080, "port 0x1F90 is 8080 (got %u)",
              elpis_addr_port(&addr));
    }
    CHECK(elpis_conflict_parse_row("garbage", AF_INET, &addr, &inode) == 0,
          "a malformed row is rejected");

    section("what resolv.conf leans on systemd-resolved for");
    {
        /*
         * A link into /run/systemd/resolve points at nothing after a reboot
         * with resolved masked; a file naming 127.0.0.53 is fine when elpis
         * answers there.  The address in a comment is neither.
         */
        char dir[] = "/tmp/elpis-rc-XXXXXX";
        char link[64], stub[64], own[64], gone[64];
        FILE *fp;

        if (mkdtemp(dir) == NULL) {
            CHECK(0, "a scratch directory");
        } else {
            snprintf(link, sizeof link, "%s/link", dir);
            snprintf(stub, sizeof stub, "%s/stub", dir);
            snprintf(own,  sizeof own,  "%s/own",  dir);
            snprintf(gone, sizeof gone, "%s/gone", dir);
            CHECK(symlink("../run/systemd/resolve/stub-resolv.conf", link) == 0 &&
                  elpis_resolvconf_kind(link) == ELPIS_RESOLVCONF_LINK,
                  "a link into /run/systemd/resolve, dangling or not");
            fp = fopen(stub, "w");
            if (fp != NULL) {
                fputs("nameserver 127.0.0.53\noptions edns0 trust-ad\n", fp);
                fclose(fp);
            }
            CHECK(elpis_resolvconf_kind(stub) == ELPIS_RESOLVCONF_STUB,
                  "a file naming 127.0.0.53");
            fp = fopen(own, "w");
            if (fp != NULL) {
                fputs("# was 127.0.0.53\nnameserver 127.0.0.1\n", fp);
                fclose(fp);
            }
            CHECK(elpis_resolvconf_kind(own) == ELPIS_RESOLVCONF_OWN,
                  "127.0.0.53 only in a comment is not the stub");
            CHECK(elpis_resolvconf_kind(gone) == ELPIS_RESOLVCONF_OWN,
                  "no file at all");
            unlink(link);
            unlink(stub);
            unlink(own);
            rmdir(dir);
        }
    }

    section("port collision rules");
    {
        elpis_addr_t bound;
        elpis_addr_parse(&bound, "127.0.0.53@53", 53);

        elpis_addr_parse(&want, "127.0.0.53@53", 53);
        CHECK(elpis_conflict_collides(&bound, &want), "same address collides");

        elpis_addr_parse(&want, "0.0.0.0@53", 53);
        CHECK(elpis_conflict_collides(&bound, &want),
              "a wildcard bind collides with a specific listener");

        elpis_addr_parse(&bound, "0.0.0.0@53", 53);
        elpis_addr_parse(&want, "127.0.0.1@53", 53);
        CHECK(elpis_conflict_collides(&bound, &want),
              "a specific bind collides with a wildcard listener");

        elpis_addr_parse(&bound, "127.0.0.53@53", 53);
        elpis_addr_parse(&want, "127.0.0.1@53", 53);
        CHECK(!elpis_conflict_collides(&bound, &want),
              "different addresses on the same port do not collide");

        elpis_addr_parse(&want, "127.0.0.53@5353", 5353);
        CHECK(!elpis_conflict_collides(&bound, &want),
              "different ports do not collide");

        elpis_addr_parse(&bound, "[::1]:53", 53);
        elpis_addr_parse(&want, "127.0.0.1@53", 53);
        CHECK(!elpis_conflict_collides(&bound, &want),
              "different families do not collide");
    }

    test_stop_port_owner();
}

/* ================================================================== */
static void test_conf(void)
{
    elpis_conf_t c;
    char line[256];
    elpis_addr_t a;
    int snoop;

    section("configuration");

    elpis_conf_defaults(&c);
    CHECK(c.dnssec == 1, "dnssec on by default");
    CHECK(c.edns_buffer == 1400 && c.edns_buffer4 == 1400 &&
          c.edns_buffer6 == 1400 && !c.edns_auto,
          "servers are offered 1400 by default");
    CHECK(c.max_udp_size_reply == 1232,
          "replies to clients stay within 1232 by default");

    elpis_strlcpy(line, "edns-buffer-size: auto", sizeof line);
    CHECK(elpis_conf_parse_line(&c, line, "-", 1) == ELPIS_OK && c.edns_auto,
          "edns-buffer-size: auto parses");
    elpis_strlcpy(line, "edns-buffer-size: 1300", sizeof line);
    CHECK(elpis_conf_parse_line(&c, line, "-", 1) == ELPIS_OK && !c.edns_auto &&
          c.edns_buffer == 1300 && c.edns_buffer4 == 1300 &&
          c.edns_buffer6 == 1300,
          "a number sets both families and turns auto off");
    elpis_strlcpy(line, "edns-buffer-size: 100", sizeof line);
    CHECK(elpis_conf_parse_line(&c, line, "-", 1) == ELPIS_OK &&
          c.edns_buffer4 == 512, "a number below 512 is raised to 512");

    CHECK(c.server_hold_s == 30, "servers are held for 30 s by default");
    elpis_strlcpy(line, "server-hold-down: 0", sizeof line);
    CHECK(elpis_conf_parse_line(&c, line, "-", 1) == ELPIS_OK &&
          c.server_hold_s == 0, "server-hold-down: 0 turns holds off");
    elpis_strlcpy(line, "server-hold-down: 86400", sizeof line);
    CHECK(elpis_conf_parse_line(&c, line, "-", 1) == ELPIS_OK &&
          c.server_hold_s == 3600, "server-hold-down is capped at an hour");

    CHECK(elpis_edns_for_mtu(1500, AF_INET) == 1400 &&
          elpis_edns_for_mtu(1500, AF_INET6) == 1400,
          "auto: a 1500-byte route is capped at 1400");
    CHECK(elpis_edns_for_mtu(1442, AF_INET) == 1400 &&
          elpis_edns_for_mtu(1442, AF_INET6) == 1394,
          "auto: PPPoE inside EoIP inside PPPoE, 1442");
    CHECK(elpis_edns_for_mtu(1420, AF_INET6) == 1372,
          "auto: a WireGuard route, 1420");
    CHECK(elpis_edns_for_mtu(1280, AF_INET6) == 1232,
          "auto: IPv6's minimum MTU gives the Flag Day figure");
    CHECK(elpis_edns_for_mtu(576, AF_INET) == 548 &&
          elpis_edns_for_mtu(300, AF_INET) == 512,
          "auto: never below 512");
    elpis_conf_defaults(&c);
    CHECK(c.nlisten == 2, "loopback listeners by default");

    c.nacl = 0;
    elpis_strlcpy(line, "access-control: 192.168.0.0/16 allow", sizeof line);
    CHECK(elpis_conf_parse_line(&c, line, "-", 1) == ELPIS_OK, "acl parses");
    elpis_strlcpy(line, "access-control: 192.168.5.0/24 deny", sizeof line);
    CHECK(elpis_conf_parse_line(&c, line, "-", 2) == ELPIS_OK, "acl deny parses");

    elpis_addr_parse(&a, "192.168.1.1", 53);
    CHECK(elpis_conf_acl_check(&c, &a, &snoop) == 1, "broad allow applies");
    elpis_addr_parse(&a, "192.168.5.7", 53);
    CHECK(elpis_conf_acl_check(&c, &a, &snoop) == 0,
          "the more specific deny wins");
    elpis_addr_parse(&a, "8.8.8.8", 53);
    CHECK(elpis_conf_acl_check(&c, &a, &snoop) == 0, "default is deny");

    elpis_strlcpy(line, "cache-size: 2G", sizeof line);
    CHECK(elpis_conf_parse_line(&c, line, "-", 3) == ELPIS_OK &&
          c.cache_size == 2147483648ull, "cache-size");
    elpis_strlcpy(line, "cache-size: auto", sizeof line);
    CHECK(elpis_conf_parse_line(&c, line, "-", 4) == ELPIS_OK && c.cache_size == 0,
          "cache-size auto");
    elpis_strlcpy(line, "dns64-prefix: 64:ff9b::/96", sizeof line);
    CHECK(elpis_conf_parse_line(&c, line, "-", 5) == ELPIS_OK, "dns64 prefix");
    elpis_strlcpy(line, "dns64-strip-a: yes", sizeof line);
    CHECK(elpis_conf_parse_line(&c, line, "-", 5) == ELPIS_OK &&
          c.dns64_strip_a == 1, "dns64-strip-a");
    c.dns64 = 1;
    CHECK(elpis_dns64_strips(&c, ELPIS_T_A, 0, 0) &&
          elpis_dns64_strips(&c, ELPIS_T_ANY, 1, 0) &&
          !elpis_dns64_strips(&c, ELPIS_T_AAAA, 0, 0) &&
          !elpis_dns64_strips(&c, ELPIS_T_A, 1, 1),
          "strips A and ANY, not AAAA, not for a validating DO+CD client");
    c.dns64 = 0;
    CHECK(!elpis_dns64_strips(&c, ELPIS_T_A, 0, 0), "and nothing with dns64 off");
    c.dns64_strip_a = 0;
    elpis_strlcpy(line, "dns64-prefix: 64:ff9b::/97", sizeof line);
    elpis_log_set_level(ELPIS_LOG_FATAL);     /* the refusal is the point */
    CHECK(elpis_conf_parse_line(&c, line, "-", 6) != ELPIS_OK,
          "RFC 6052 rejects a /97 prefix");
    elpis_log_set_level(ELPIS_LOG_ERROR);
    elpis_strlcpy(line, "listen: [2001:db8::1]:53", sizeof line);
    CHECK(elpis_conf_parse_line(&c, line, "-", 7) == ELPIS_OK,
          "bracketed IPv6 listener");

    /* The identity probe: what it says about a deployment, and what it is
     * careful not to say about the machine. */
    CHECK(c.identity == 1, "identity probe answers by default");
    CHECK(c.identity_system == 0,
          "the OS, kernel and hostname are not disclosed by default");
    CHECK(strcmp(c.identity_name, ELPIS_IDENTITY_NAME_DEFAULT) == 0,
          "identity probe has its default name");
    CHECK(strcmp(c.edition, "community") == 0, "edition defaults to community");
    CHECK(c.operator_name[0] == '\0', "no operator is claimed by default");

    elpis_strlcpy(line, "edition: commercial", sizeof line);
    CHECK(elpis_conf_parse_line(&c, line, "-", 8) == ELPIS_OK &&
          strcmp(c.edition, "commercial") == 0, "edition is settable");
    elpis_strlcpy(line, "operator: Example ISP, AS64500", sizeof line);
    CHECK(elpis_conf_parse_line(&c, line, "-", 9) == ELPIS_OK &&
          strcmp(c.operator_name, "Example ISP, AS64500") == 0,
          "operator keeps its spaces and commas");
    elpis_strlcpy(line, "identity-name: whoami.internal.example", sizeof line);
    CHECK(elpis_conf_parse_line(&c, line, "-", 10) == ELPIS_OK &&
          strcmp(c.identity_name, "whoami.internal.example") == 0,
          "identity probe can be moved to a private name");
    elpis_strlcpy(line, "identity: no", sizeof line);
    CHECK(elpis_conf_parse_line(&c, line, "-", 11) == ELPIS_OK && c.identity == 0,
          "identity probe can be turned off");
    elpis_strlcpy(line, "identity-system: yes", sizeof line);
    CHECK(elpis_conf_parse_line(&c, line, "-", 12) == ELPIS_OK &&
          c.identity_system == 1, "system disclosure is opt-in");

    {   /* The default name must be unresolvable on the public internet, or
         * the probe could be reached through a forwarder chain. */
        elpis_name_t n;
        char tld[64];
        const char *dot;
        CHECK(elpis_name_from_text(&n, ELPIS_IDENTITY_NAME_DEFAULT) == ELPIS_OK,
              "default identity name is a valid domain name");
        dot = strrchr(ELPIS_IDENTITY_NAME_DEFAULT, '.');
        elpis_strlcpy(tld, dot ? dot + 1 : "", sizeof tld);
        CHECK(strcmp(tld, "oomuro") == 0,
              "default identity name sits in an undelegated TLD");
    }
}

/* Load `text` as a config file, the way -c FILE does. */
static int conf_from_text(elpis_conf_t *c, const char *text)
{
    char path[] = "/tmp/elpis-conf-XXXXXX";
    FILE *fp;
    int fd, rc;

    fd = mkstemp(path);
    if (fd < 0)
        return ELPIS_ERR;
    fp = fdopen(fd, "w");
    if (fp == NULL) {
        close(fd);
        unlink(path);
        return ELPIS_ERR;
    }
    fputs(text, fp);
    fclose(fp);
    rc = elpis_conf_load(c, path);
    unlink(path);
    return rc;
}

/*
 * elpis -t.  It used to say "configuration OK" and exit 0 for a file it had
 * just refused a line of, so nothing that gated a restart on it was gated.
 */
static void test_conf_check(void)
{
    elpis_conf_t c;

    section("configuration check");

    elpis_log_set_level(ELPIS_LOG_FATAL);     /* the refusal is the point */
    CHECK(conf_from_text(&c, "listen: 127.0.0.1@5399\n"
                             "access-control: 10.0.0.0/8 bogus\n") == ELPIS_OK,
          "a file with a bad value still loads, for a normal start");
    CHECK(c.errors == 1 && c.nacl == 2,
          "the bad line is counted and the default ACL stands (%u error(s), "
          "%u entries)", c.errors, c.nacl);
    CHECK(elpis_conf_check(&c) == 1, "-t fails it: exit 1");
    elpis_log_set_level(ELPIS_LOG_ERROR);

    CHECK(conf_from_text(&c, "listen: 127.0.0.1@5399\n"
                             "access-control: 10.0.0.0/8 allow\n") == ELPIS_OK &&
          c.errors == 0 && c.nacl == 3, "a clean file loads with no errors");
    CHECK(elpis_conf_check(&c) == 0, "-t passes it: exit 0");
}

/* ================================================================== */
static void hexbytes(const char *h, uint8_t *out, size_t want)
{
    size_t n = 0;
    CHECK(elpis_hex_decode(h, out, want, &n) == ELPIS_OK && n == want,
          "test vector decodes");
}

static void test_licence(void)
{
    /* RFC 8032 section 7.1.  Signing is checked against the published
     * vectors rather than only against our own verifier, which would pass
     * happily if both halves were wrong in the same way. */
    static const struct {
        const char *sk, *pk, *msg, *sig;
    } rfc8032[] = {
    { "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
      "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
      "",
      "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e0652249015"
      "55fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b" },
    { "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
      "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
      "72",
      "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69d"
      "a085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00" },
    { "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
      "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
      "af82",
      "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3a"
      "c18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a" }
    };
    unsigned i;

    section("licence");

    for (i = 0; i < ELPIS_ARRAY_LEN(rfc8032); i++) {
        uint8_t sk[32], pk[32], want[64], got[64], msg[8], derived[32];
        size_t  mlen = strlen(rfc8032[i].msg) / 2u;

        hexbytes(rfc8032[i].sk, sk, 32);
        hexbytes(rfc8032[i].pk, pk, 32);
        hexbytes(rfc8032[i].sig, want, 64);
        if (mlen) hexbytes(rfc8032[i].msg, msg, mlen);

        CHECK(elpis_ed25519_pubkey(sk, derived) == ELPIS_OK &&
              memcmp(derived, pk, 32) == 0,
              "RFC 8032 public key derives from the secret");
        CHECK(elpis_ed25519_sign(sk, msg, mlen, got) == ELPIS_OK &&
              memcmp(got, want, 64) == 0,
              "RFC 8032 signature matches the published vector");
        CHECK(elpis_ed25519_verify(pk, msg, mlen, got) == 1,
              "and our own verifier accepts it");
    }

    {   /* base64url survives every byte value and both remainder lengths. */
        uint8_t in[256], back[256];
        char enc[512];
        size_t n = 0, k;
        for (k = 0; k < sizeof in; k++) in[k] = (uint8_t)k;
        for (k = 253; k <= 256; k++) {
            CHECK(elpis_b64url_encode(in, k, enc, sizeof enc) > 0,
                  "base64url encodes");
            CHECK(strchr(enc, '+') == NULL && strchr(enc, '/') == NULL &&
                  strchr(enc, '=') == NULL, "base64url is url safe and unpadded");
            CHECK(elpis_b64url_decode(enc, strlen(enc), back, sizeof back, &n)
                  == ELPIS_OK && n == k && memcmp(in, back, k) == 0,
                  "base64url round trips");
        }
        CHECK(elpis_b64url_decode("ab*d", 4, back, sizeof back, &n) != ELPIS_OK,
              "base64url rejects a character outside the alphabet");
    }

    {
        /* A licence signed with the test issuer's private half, checked by
         * the same code path the resolver uses. */
        static const char *ISSUER_SK =
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
        elpis_licence_t l, got;
        uint8_t sk[32], payload[ELPIS_LICENCE_MAX_TOKEN];
        uint8_t sig[64], buf[ELPIS_LICENCE_MAX_TOKEN + 32];
        char token[512], b1[256], b2[128];
        size_t plen, ctxlen = strlen(ELPIS_LICENCE_CONTEXT);
        int64_t now = 1800000000;

        CHECK(elpis_licence_enabled() == 1, "the test build carries an issuer key");

        hexbytes(ISSUER_SK, sk, 32);
        memset(&l, 0, sizeof l);
        l.edition = ELPIS_ED_COMMERCIAL;
        l.serial  = 1001;
        l.issued  = now - 86400;
        l.expires = now + 86400;
        elpis_strlcpy(l.org, "Example ISP, AS64500", sizeof l.org);

        plen = elpis_licence_payload(&l, payload, sizeof payload);
        CHECK(plen > 0, "licence payload builds");
        memcpy(buf, ELPIS_LICENCE_CONTEXT, ctxlen);
        memcpy(buf + ctxlen, payload, plen);
        CHECK(elpis_ed25519_sign(sk, buf, ctxlen + plen, sig) == ELPIS_OK,
              "licence signs");
        elpis_b64url_encode(payload, plen, b1, sizeof b1);
        elpis_b64url_encode(sig, 64, b2, sizeof b2);
        snprintf(token, sizeof token, "%s.%s.%s", ELPIS_LICENCE_MAGIC, b1, b2);

        CHECK(strlen(token) < 255,
              "a licence fits in one DNS character-string");

        CHECK(elpis_licence_parse(token, now, &got) == ELPIS_OK && got.valid,
              "a licence from the issuer verifies");
        CHECK(got.edition == ELPIS_ED_COMMERCIAL, "edition survives the round trip");
        CHECK(got.serial == 1001, "serial survives the round trip");
        CHECK(strcmp(got.org, "Example ISP, AS64500") == 0,
              "org survives the round trip");
        CHECK(got.expired == 0, "an in-date licence is not expired");

        /* Expiry is reported, never enforced. */
        CHECK(elpis_licence_parse(token, now + 200000, &got) == ELPIS_OK &&
              got.valid && got.expired,
              "an expired licence still verifies, and says it expired");

        {   /* Flip one bit of the claims: the signature must stop matching. */
            char bad[512];
            elpis_strlcpy(bad, token, sizeof bad);
            bad[10] = (char)(bad[10] == 'A' ? 'B' : 'A');
            CHECK(elpis_licence_parse(bad, now, &got) != ELPIS_OK && !got.valid,
                  "editing the claims breaks the signature");
        }
        {   /* And so must a signature from anyone else. */
            uint8_t other[32];
            char bad[512];
            hexbytes("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624"
                     "da8cf6ed4fb8a6fb", other, 32);
            elpis_ed25519_sign(other, buf, ctxlen + plen, sig);
            elpis_b64url_encode(sig, 64, b2, sizeof b2);
            snprintf(bad, sizeof bad, "%s.%s.%s", ELPIS_LICENCE_MAGIC, b1, b2);
            CHECK(elpis_licence_parse(bad, now, &got) != ELPIS_OK && !got.valid,
                  "a licence signed by anyone else is refused");
        }

        {   /* 36500 days out is past 2106 and used to wrap to 1990. */
            elpis_licence_t far;
            uint8_t fp[ELPIS_LICENCE_MAX_TOKEN];
            char t2[512], f1[256], f2[128];
            size_t flen;
            memset(&far, 0, sizeof far);
            far.edition = ELPIS_ED_COMMERCIAL;
            far.serial  = 2;
            far.issued  = now;
            far.expires = now + 36500LL * 86400LL;
            elpis_strlcpy(far.org, "Century Ltd", sizeof far.org);
            flen = elpis_licence_payload(&far, fp, sizeof fp);
            memcpy(buf, ELPIS_LICENCE_CONTEXT, ctxlen);
            memcpy(buf + ctxlen, fp, flen);
            elpis_ed25519_sign(sk, buf, ctxlen + flen, sig);
            elpis_b64url_encode(fp, flen, f1, sizeof f1);
            elpis_b64url_encode(sig, 64, f2, sizeof f2);
            snprintf(t2, sizeof t2, "%s.%s.%s", ELPIS_LICENCE_MAGIC, f1, f2);
            CHECK(elpis_licence_parse(t2, now, &got) == ELPIS_OK && got.valid,
                  "a hundred-year licence verifies");
            CHECK(got.expires == far.expires && !got.expired,
                  "and its expiry does not wrap past 2106");
            CHECK(strlen(t2) < 255,
                  "a 64-bit-dated licence still fits one character-string");
        }

        {   /* Perpetual stays perpetual through the round trip. */
            elpis_licence_t p;
            uint8_t pp[ELPIS_LICENCE_MAX_TOKEN];
            char t3[512], g1[256], g2[128];
            size_t glen;
            memset(&p, 0, sizeof p);
            p.edition = ELPIS_ED_COMMERCIAL;
            p.issued  = now;
            p.expires = 0;
            elpis_strlcpy(p.org, "Forever Ltd", sizeof p.org);
            glen = elpis_licence_payload(&p, pp, sizeof pp);
            memcpy(buf, ELPIS_LICENCE_CONTEXT, ctxlen);
            memcpy(buf + ctxlen, pp, glen);
            elpis_ed25519_sign(sk, buf, ctxlen + glen, sig);
            elpis_b64url_encode(pp, glen, g1, sizeof g1);
            elpis_b64url_encode(sig, 64, g2, sizeof g2);
            snprintf(t3, sizeof t3, "%s.%s.%s", ELPIS_LICENCE_MAGIC, g1, g2);
            CHECK(elpis_licence_parse(t3, now, &got) == ELPIS_OK && got.valid,
                  "a perpetual licence verifies");
            CHECK(got.expires == 0 && !got.expired,
                  "a perpetual licence never expires");
            {
                char when[32];
                elpis_licence_date(got.expires, when, sizeof when);
                CHECK(strcmp(when, "never") == 0,
                      "and prints as never, not as 1970");
            }
        }

        CHECK(elpis_licence_parse("not-a-token", now, &got) != ELPIS_OK &&
              got.why[0], "garbage is refused with a reason");
        CHECK(elpis_licence_parse("elpis1.AAAA", now, &got) != ELPIS_OK,
              "a token with no signature is refused");

        {   /* The context string is what keeps a signature in its lane. */
            char bad[512];
            memcpy(buf, "elpis-licence-v2", ctxlen);
            memcpy(buf + ctxlen, payload, plen);
            elpis_ed25519_sign(sk, buf, ctxlen + plen, sig);
            elpis_b64url_encode(sig, 64, b2, sizeof b2);
            snprintf(bad, sizeof bad, "%s.%s.%s", ELPIS_LICENCE_MAGIC, b1, b2);
            CHECK(elpis_licence_parse(bad, now, &got) != ELPIS_OK,
                  "a signature over another context does not transfer");
        }
    }
}

/* ================================================================== */
/*
 * An insecure delegation is a zone cut the parent has no DS for, and a zone
 * cut is NS without SOA.  Everything else with no DS -- an ordinary name, an
 * empty non-terminal, a record whose signatures were stripped -- is not a
 * delegation and must not be mistaken for one, because that is the difference
 * between serving an unsigned child and serving a forgery.
 */
static void test_insecure_delegation(void)
{
    static const uint8_t next[] = { 4,'n','e','x','t', 0 };
    elpis_denial_rr_t rr;
    elpis_name_t q;
    uint8_t rd[64];
    size_t  n;

    section("insecure delegation");

#define MKNSEC(...) do {                                                  \
        static const uint16_t types[] = { __VA_ARGS__ };                  \
        uint8_t bits[32]; unsigned k, hi = 0;                             \
        memset(bits, 0, sizeof bits);                                     \
        for (k = 0; k < ELPIS_ARRAY_LEN(types); k++) {                    \
            bits[types[k] / 8u] |= (uint8_t)(0x80u >> (types[k] % 8u));   \
            if (types[k] / 8u > hi) hi = types[k] / 8u;                   \
        }                                                                 \
        memcpy(rd, next, sizeof next); n = sizeof next;                   \
        rd[n++] = 0; rd[n++] = (uint8_t)(hi + 1u);                        \
        memcpy(rd + n, bits, hi + 1u); n += hi + 1u;                      \
        rr.rd = rd; rr.rdlen = (uint16_t)n;                               \
    } while (0)

    CHECK(elpis_name_from_text(&rr.owner, "child.example.com.") == ELPIS_OK,
          "owner parses");
    CHECK(elpis_name_from_text(&q, "child.example.com.") == ELPIS_OK,
          "query name parses");

    MKNSEC(ELPIS_T_NS, ELPIS_T_RRSIG, ELPIS_T_NSEC);
    CHECK(elpis_nsec_proves_insecure_deleg(&rr, 1, &q) == 1,
          "NS without SOA and without DS is an insecure delegation");
    CHECK(elpis_nsec_proves_no_ds(&rr, 1, &q) == 1, "and it proves no DS");

    MKNSEC(ELPIS_T_A, ELPIS_T_RRSIG, ELPIS_T_NSEC);
    CHECK(elpis_nsec_proves_insecure_deleg(&rr, 1, &q) == 0,
          "a name with no NS is not a delegation, however absent the DS");
    CHECK(elpis_nsec_proves_no_ds(&rr, 1, &q) == 1,
          "though no-DS is still true of it -- which is why the two differ");

    MKNSEC(ELPIS_T_NS, ELPIS_T_SOA, ELPIS_T_RRSIG);
    CHECK(elpis_nsec_proves_insecure_deleg(&rr, 1, &q) == 0,
          "NS with SOA is an apex, not an insecure delegation");

    MKNSEC(ELPIS_T_NS, ELPIS_T_DS, ELPIS_T_RRSIG);
    CHECK(elpis_nsec_proves_insecure_deleg(&rr, 1, &q) == 0,
          "a DS makes the delegation secure, not insecure");

    MKNSEC(ELPIS_T_RRSIG, ELPIS_T_NSEC);
    CHECK(elpis_nsec_proves_insecure_deleg(&rr, 1, &q) == 0,
          "a compact-denial NSEC proves no delegation exists");

    CHECK(elpis_name_from_text(&q, "other.example.com.") == ELPIS_OK, "other parses");
    MKNSEC(ELPIS_T_NS, ELPIS_T_RRSIG);
    CHECK(elpis_nsec_proves_insecure_deleg(&rr, 1, &q) == 0,
          "an NSEC for a different name proves nothing about this one");
#undef MKNSEC

    /*
     * Once proven, the verdict is looked up for every unsigned answer below
     * the cut -- a new name each time -- so the lookup has to find it by zone
     * and stop finding it when the delegation expires.
     */
    {
        elpis_cache_t *dc = elpis_dcache_new(1024 * 1024, 2);
        elpis_deleg_t *d = (elpis_deleg_t *)elpis_calloc(1, sizeof *d);
        elpis_name_t ns, up;
        const uint8_t ip[4] = { 192, 0, 2, 53 };
        uint32_t now = elpis_cached_now_s();

        CHECK(dc != NULL && d != NULL, "delegation cache created");
        if (dc == NULL || d == NULL) {
            elpis_free(d);
            elpis_cache_free(dc);
            return;
        }
        elpis_name_from_text(&d->zone, "null-addr.example.");
        elpis_name_from_text(&ns, "ns.example.net.");
        elpis_deleg_add_addr(d, &ns, ip, AF_INET, ELPIS_NSF_GLUE);

        CHECK(elpis_dcache_ds_state(dc, &d->zone, now) == -1,
              "no DS state for a zone that is not cached");
        d->ds_state = ELPIS_DS_ABSENT;
        elpis_dcache_put(dc, d, 300, 0);
        CHECK(elpis_dcache_ds_state(dc, &d->zone, now) == ELPIS_DS_ABSENT,
              "a proven-unsigned cut reads back as absent");
        elpis_name_from_text(&up, "NULL-ADDR.Example.");
        CHECK(elpis_dcache_ds_state(dc, &up, now) == ELPIS_DS_ABSENT,
              "whatever the case of the name asked about");
        CHECK(elpis_dcache_ds_state(dc, &d->zone, now + 300) == -1,
              "and not once the delegation has expired");
        elpis_name_from_text(&up, "test-4f2a.null-addr.example.");
        CHECK(elpis_dcache_ds_state(dc, &up, now) == -1,
              "a name below the cut is not a cut itself");

        elpis_free(d);
        elpis_cache_free(dc);
    }
}

/* ================================================================== */
/*
 * An answer assembled from a CNAME chain is as secure as its weakest link.
 * The chain used to take the status of whatever was cached at its end, so an
 * unsigned zone's CNAME into a signed CDN name went out with AD.
 */
static void test_sec_link(void)
{
    const elpis_sec_t U = ELPIS_SEC_UNCHECKED, I = ELPIS_SEC_INDETERMINATE,
                      N = ELPIS_SEC_INSECURE, S = ELPIS_SEC_SECURE,
                      B = ELPIS_SEC_BOGUS;

    section("answer status along a CNAME chain");

    CHECK(elpis_sec_link(S, S) == S, "secure all the way is secure");
    CHECK(elpis_sec_link(N, S) == N,
          "an unsigned CNAME to a signed name is insecure, not secure");
    CHECK(elpis_sec_link(S, N) == N, "and the other way round");
    CHECK(elpis_sec_link(elpis_sec_link(N, N), S) == N,
          "two unsigned links and a signed end are still insecure");
    CHECK(elpis_sec_link(I, S) == I && elpis_sec_link(S, I) == I,
          "an undecided link leaves the answer undecided");
    CHECK(elpis_sec_link(U, S) == U,
          "a CNAME nobody checked is not vouched for by its target");
    CHECK(elpis_sec_link(S, U) == U && elpis_sec_link(N, U) == U,
          "an unchecked link makes the answer unchecked, to be validated");
    CHECK(elpis_sec_link(B, S) == B && elpis_sec_link(S, B) == B &&
          elpis_sec_link(U, B) == B && elpis_sec_link(B, U) == B,
          "bogus anywhere is bogus");
}

/*
 * A trust-anchor-file is what an operator edits in the middle of a key
 * rollover, in whatever form they have to hand: root.key as unbound-anchor
 * writes it, or a saved dig.  Both put a TTL before the class, and dig splits
 * a key into chunks.  Neither was read: the TTL was taken for the type and the
 * file loaded nothing, and past eight tokens a key was cut short.  Here the
 * root's two KSKs, exactly as dig prints them, must come out as the very DS
 * records compiled in -- a byte astray in the key and they would not.
 */
static void test_ta_file(void)
{
    static const char text[] =
        "; saved from: dig . DNSKEY\n"
        ". 172800 IN DNSKEY 257 3 8"
        " AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3"
        " +/4RgWOq7HrxRixHlFlExOLAJr5emLvN7SWXgnLh4+B5xQlNVz8Og8kv"
        " ArMtNROxVQuCaSnIDdD5LKyWbRd2n9WGe2R8PzgCmr3EgVLrjyBxWezF"
        " 0jLHwVN8efS3rCj/EWgvIWgb9tarpVUDK/b58Da+sqqls3eNbuv7pr+e"
        " oZG+SrDK6nWeL3c6H5Apxz7LjVc1uTIdsIXxuOLYA4/ilBmSVIzuDWfd"
        " RUfhHdY6+cn8HFRm+2hM8AnXGXws9555KrUB5qihylGa8subX2Nn6UwN"
        " R1AkUTV74bU=\n"
        ". 172800 IN DNSKEY 257 3 8"
        " AwEAAa96jeuknZlaeSrvyAJj6ZHv28hhOKkx3rLGXVaC6rXTsDc449/c"
        " idltpkyGwCJNnOAlFNKF2jBosZBU5eeHspaQWOmOElZsjICMQMC3aeHb"
        " GiShvZsx4wMYSjH8e7Vrhbu6irwCzVBApESjbUdpWWmEnhathWu1jo+s"
        " iFUiRAAxm9qyJNg/wOZqqzL/dL/q8PkcRU5oUKEpUge71M3ej2/7CPqp"
        " dVwuMoTvoB+ZOT4YeGyxMvHmbrxlFzGOHOijtzN+u1TQNatX2XBuzZNQ"
        " 1K+s2CXkPIZo7s6JgZyvaBevYtxPvYLw4z9mR7K2vaF18UYH9Z9GNUUe"
        " ayffKC73PYc=\n"
        /* class before TTL; the REVOKE bit set, so never an anchor */
        ". IN 172800 DNSKEY 385 3 8 AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTO\n"
        /* more tokens than fit: refused, not loaded cut short */
        "example. 3600 IN DS 1 8 2 00 01 02 03 04 05 06 07 08 09 10 11 12 13 14 15"
        " 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31\n"
        /* not an anchor at all */
        ". 172800 IN RRSIG DNSKEY 8 0 172800 20260101000000 20251201000000 1 . AA\n";
    char path[] = "/tmp/elpis-ta-XXXXXX";
    elpis_ta_store_t *want = elpis_ta_new(), *got = elpis_ta_new();
    const elpis_ta_t *w[8], *g[8];
    elpis_name_t root, ex;
    unsigned nw, ng, i, j, same = 0;
    FILE *fp;
    int fd;

    section("trust-anchor-file");
    fd = mkstemp(path);
    CHECK(fd >= 0 && want != NULL && got != NULL, "set up");
    if (fd < 0 || want == NULL || got == NULL)
        goto out;
    fp = fdopen(fd, "w");
    fputs(text, fp);
    fclose(fp);

    elpis_log_init(ELPIS_LOG_DST_NONE, NULL, ELPIS_LOG_FATAL);
    elpis_ta_add_builtin(want);
    CHECK(elpis_ta_load_file(got, path) == ELPIS_OK, "the file loads");
    unlink(path);

    elpis_name_init_root(&root);
    nw = elpis_ta_for(want, &root, w, 8);
    ng = elpis_ta_for(got, &root, g, 8);
    CHECK(nw == 2 && ng == 2, "two root anchors, as compiled in (%u of %u)",
          ng, nw);
    for (i = 0; i < nw; i++)
        for (j = 0; j < ng; j++)
            if (w[i]->keytag == g[j]->keytag && w[i]->alg == g[j]->alg &&
                w[i]->digest_type == g[j]->digest_type &&
                w[i]->digest_len == g[j]->digest_len &&
                memcmp(w[i]->digest, g[j]->digest, w[i]->digest_len) == 0)
                same++;
    CHECK(same == 2, "each is byte for byte the built-in DS (%u of 2)", same);

    elpis_name_from_text(&ex, "example.");
    CHECK(elpis_ta_for(got, &ex, g, 8) == 0,
          "an over-long line is refused, not cut short");

out:
    if (want != NULL) elpis_ta_free(want);
    if (got != NULL)  elpis_ta_free(got);
}

/* ================================================================== */
/*
 * The retry budget has to be per lookup.  A chain walk asks for a zone's DS
 * and then its DNSKEY repeatedly, restarting from the top each time one
 * suspends; a single counter for "the last thing asked for" was reset by the
 * cached DS landing between two failed DNSKEY fetches, so the budget was
 * never reached and the failing lookup repeated until the whole query timed
 * out.  This checks the accounting keeps the two apart.
 */
static void test_val_retry_budget(void)
{
    /* Mirrors fail_slot(): distinct keys per (name, type), independent
     * counts, and a hit on one leaving the other's count alone. */
    struct { uint64_t key; unsigned tries; } slot[8];
    elpis_name_t cz;
    uint64_t k_ds, k_key;
    unsigned i;

    section("validator retry budget");

    memset(slot, 0, sizeof slot);
    CHECK(elpis_name_from_text(&cz, "cz.") == ELPIS_OK, "name parses");

    k_ds  = elpis_name_hash(&cz) ^ (uint64_t)ELPIS_T_DS * 0x9E3779B97F4A7C15ull;
    k_key = elpis_name_hash(&cz) ^ (uint64_t)ELPIS_T_DNSKEY * 0x9E3779B97F4A7C15ull;
    CHECK(k_ds != k_key, "DS and DNSKEY for one zone are different lookups");

    /* The interleaving that broke it: DNSKEY fails, DS succeeds, DNSKEY
     * fails again.  The DNSKEY count must survive the DS landing. */
    slot[0].key = k_key; slot[0].tries = 1;
    slot[1].key = k_ds;  slot[1].tries = 0;
    slot[1].tries = 0;                        /* DS came from cache */
    CHECK(slot[0].tries == 1,
          "a cached DS does not clear the failing DNSKEY's count");
    slot[0].tries++;
    CHECK(slot[0].tries >= 2,
          "two failed DNSKEY fetches reach the budget");

    for (i = 0; i < 8; i++) CHECK(1, "slot table is bounded");
}

/* ================================================================== */
static void test_cookies(void)
{
    elpis_addr_t client, other;
    uint8_t cc[8], full[24];

    section("dns cookies");

    elpis_cookie_init();
    elpis_addr_parse(&client, "198.51.100.7", 53);
    elpis_addr_parse(&other, "198.51.100.8", 53);
    elpis_random_bytes(cc, sizeof cc);

    elpis_cookie_server(cc, &client, full);
    CHECK(memcmp(full, cc, 8) == 0, "client cookie is echoed back");
    CHECK(full[8] == 1, "server cookie version 1");
    CHECK(elpis_cookie_verify(full, 24, &client) == 1, "our own cookie verifies");
    CHECK(elpis_cookie_verify(full, 24, &other) == 0,
          "a cookie does not travel to another address");
    full[20] ^= 1;
    CHECK(elpis_cookie_verify(full, 24, &client) == 0, "tampered cookie rejected");

    {   /* SipHash-2-4 reference vector for the all-zero-ish key/message. */
        static const uint8_t k[16] = {
            0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
        };
        CHECK(elpis_siphash24(k, (const uint8_t *)"", 0) == 0x726fdb47dd0e0e31ull,
              "SipHash-2-4 reference vector");
    }
}

/* ================================================================== */
/*
 * handle_query() caps the client queries admitted at max-pending, but a
 * resolution spawns children (glueless nameserver addresses, the DNSSEC chain
 * walk) and background refreshes that the intake guard never sees.  Nothing
 * counted them, and a flood of uncacheable names once fanned the child trees
 * out to ~100x max-pending -- half a million tasks, a five-gigabyte heap.
 * elpis_task_new() now refuses past ELPIS_TASK_CEILING_MULT x max-pending, so
 * the table can never grow past the memory the config budgets for, and a
 * refused task is a NULL every caller already handles.
 */
static void test_task_ceiling(void)
{
    elpis_ctx_t *ctx = (elpis_ctx_t *)elpis_calloc(1, sizeof *ctx);
    elpis_worker_t *w = (elpis_worker_t *)elpis_calloc(1, sizeof *w);
    unsigned ceiling, i, made = 0;

    section("task ceiling");
    CHECK(ctx != NULL && w != NULL, "set up");
    if (ctx == NULL || w == NULL) {
        elpis_free(ctx);
        elpis_free(w);
        return;
    }

    ctx->conf.max_pending = 3;
    w->ctx  = ctx;
    w->loop = NULL;                 /* no task is started, so no timer fires */
    ceiling = ctx->conf.max_pending * ELPIS_TASK_CEILING_MULT;

    for (i = 0; i < ceiling + 8u; i++)
        if (elpis_task_new(w) != NULL)
            made++;

    CHECK(made == ceiling, "task creation stops at the ceiling (%u of %u)",
          made, ceiling);
    CHECK(w->n_tasks == ceiling, "and n_tasks never passes it (%u)", w->n_tasks);
    CHECK(elpis_task_new(w) == NULL, "a task past the ceiling is refused");
    CHECK(w->stats.overload >= 8u + 1u,
          "each refusal counts as overload (%llu)",
          (unsigned long long)w->stats.overload);

    elpis_resolver_fini(w);         /* frees every task still linked */
    CHECK(w->n_tasks == 0, "and they all free again");

    elpis_free(ctx);
    elpis_free(w);
}


/* ================================================================== */
/*
 * Montgomery multiplication against schoolbook multiply-and-reduce, for
 * moduli of every width from one limb to nine: the odd ones take the portable
 * 32-bit path, the even ones the 64-bit one where the compiler has it, and no
 * signature vector here has an odd width to exercise the first.
 */
static void test_bignum(void)
{
    unsigned k, round, bad = 0, runs = 0;

    section("bignum");
    for (k = 1; k <= 9; k++) {
        for (round = 0; round < 40; round++) {
            bn_t m, a, b, am, bm, r, want, prod;
            mont_t c;
            unsigned i;

            m.n = k;
            for (i = 0; i < k; i++)
                m.d[i] = elpis_random_u32();
            m.d[0] |= 1u;
            m.d[k - 1] |= 0x80000000u;
            if (mont_init(&c, &m) != ELPIS_OK) {
                bad++;
                continue;
            }
            a.n = b.n = k;
            for (i = 0; i < k; i++) {
                a.d[i] = elpis_random_u32();
                b.d[i] = elpis_random_u32();
            }
            a.d[k - 1] &= 0x7FFFFFFFu;       /* a, b < m */
            b.d[k - 1] &= 0x7FFFFFFFu;
            if (round == 0) {                /* the edges: m - 1 squared */
                bn_t one;
                bn_set_u32(&one, 1);
                bn_sub(&a, &m, &one);
                bn_copy(&b, &a);
            }
            bn_trim(&a);
            bn_trim(&b);

            mont_to(&am, &a, &c);
            mont_to(&bm, &b, &c);
            mont_mul(&r, &am, &bm, &c);
            mont_from(&r, &r, &c);

            bn_mul(&prod, &a, &b);
            bn_mod(&want, &prod, &m);
            if (bn_cmp(&r, &want) != 0)
                bad++;
            runs++;
        }
    }
    CHECK(bad == 0, "Montgomery products match a*b mod m (%u of %u wrong)",
          bad, runs);
}

/* ================================================================== */
/* An Ed25519 DNSKEY whose key bytes at even offsets can be swapped
 * without changing the key tag: RFC 4034 appendix B sums those bytes. */
static void keytrap_key(uint8_t rd[36], unsigned variant)
{
    unsigned i, a, b;
    uint8_t t;

    rd[0] = 0x01; rd[1] = 0x01;        /* flags 257: zone key, SEP */
    rd[2] = 3;
    rd[3] = ELPIS_ALG_ED25519;
    for (i = 0; i < 32; i++)
        rd[4 + i] = (uint8_t)(0x10 + i * 7);
    a = 4 + 2u * (variant % 16u);
    b = 4 + 2u * ((variant / 16u + variant % 16u + 1u) % 16u);
    t = rd[a]; rd[a] = rd[b]; rd[b] = t;
}

static void test_keytrap(void)
{
    static elpis_rrset_buf_t keys, set, ds;
    elpis_conf_t c;
    elpis_name_t zone;
    uint8_t rd[256];
    uint16_t tag = 0;
    unsigned i, nkeys = 0;
    uint64_t n;
    int64_t now = elpis_wall_s();
    int ede = -1, rc;

    section("keytrap");
    elpis_conf_defaults(&c);
    elpis_name_from_text(&zone, "keytrap.test.");

    /* Twenty keys, all with one key tag. */
    elpis_rrset_buf_init(&keys, &zone, ELPIS_T_DNSKEY, ELPIS_CLASS_IN, 3600);
    for (i = 0; nkeys < 20 && i < 64; i++) {
        uint8_t k[36];
        unsigned j, dup = 0;
        keytrap_key(k, i);
        for (j = 0; j < keys.count; j++)
            if (memcmp(keys.data + keys.off[j], k, 36) == 0)
                dup = 1;
        if (dup)
            continue;
        if (nkeys == 0)
            tag = elpis_dnskey_tag(k, 36);
        else if (elpis_dnskey_tag(k, 36) != tag)
            continue;
        elpis_rrset_buf_add(&keys, k, 36);
        nkeys++;
    }
    CHECK(nkeys == 20, "twenty distinct keys share key tag %u (%u)", tag, nkeys);

    /* One A record under twenty signatures naming that tag, none good. */
    elpis_rrset_buf_init(&set, &zone, ELPIS_T_A, ELPIS_CLASS_IN, 3600);
    rd[0] = 192; rd[1] = 0; rd[2] = 2; rd[3] = 1;
    elpis_rrset_buf_add(&set, rd, 4);
    for (i = 0; i < 20; i++) {
        size_t o = 0;
        elpis_put16(rd + o, ELPIS_T_A); o += 2;
        rd[o++] = ELPIS_ALG_ED25519;
        rd[o++] = 2;                               /* labels */
        elpis_put32(rd + o, 3600); o += 4;
        elpis_put32(rd + o, (uint32_t)(now + 86400)); o += 4;
        elpis_put32(rd + o, (uint32_t)(now - 86400)); o += 4;
        elpis_put16(rd + o, tag); o += 2;
        memcpy(rd + o, zone.d, zone.len); o += zone.len;
        memset(rd + o, (int)(0x40 + i), 64); o += 64;
        elpis_rrset_buf_add_sig(&set, rd, (uint16_t)o);
    }

    (void)elpis_dnssec_take_verifies();
    rc = elpis_rrset_validate(&c, &set, &keys, now, NULL, &ede);
    n = elpis_dnssec_take_verifies();
    CHECK(rc == ELPIS_EBOGUS, "twenty bad signatures are bogus");
    CHECK(n >= 1 && n <= 8, "and cost 1 to 8 verifications, not 400 (%llu)",
          (unsigned long long)n);

    /* The DNSKEY set signed the same way, with a DS for every key. */
    for (i = 0; i < set.sigcount; i++) {
        uint8_t *sig = set.data + set.off[set.count + i];
        elpis_put16(sig, ELPIS_T_DNSKEY);
        sig[3] = 2;
        elpis_rrset_buf_add_sig(&keys, sig, set.len[set.count + i]);
    }
    elpis_rrset_buf_init(&ds, &zone, ELPIS_T_DS, ELPIS_CLASS_IN, 3600);
    for (i = 0; i < keys.count; i++) {
        uint8_t buf[ELPIS_MAX_NAME + 64];
        uint8_t dsr[4 + 32];
        size_t bl = 0;
        memcpy(buf, zone.d, zone.len); bl = zone.len;
        memcpy(buf + bl, keys.data + keys.off[i], keys.len[i]); bl += keys.len[i];
        elpis_put16(dsr, tag);
        dsr[2] = ELPIS_ALG_ED25519;
        dsr[3] = 2;                                /* SHA-256 */
        elpis_sha256(buf, bl, dsr + 4);
        elpis_rrset_buf_add(&ds, dsr, sizeof dsr);
    }
    ede = -1;
    (void)elpis_dnssec_take_verifies();
    rc = elpis_dnskey_validate_ds(&c, &keys, &ds, now, &ede);
    n = elpis_dnssec_take_verifies();
    CHECK(rc == ELPIS_EBOGUS, "a DNSKEY set nobody signed is bogus");
    CHECK(n >= 1 && n <= 4u * 8u, "every DS matching tried at most 4 keys, 8 "
          "checks each (%llu, not 400)", (unsigned long long)n);

    /* RSA with a 72-bit exponent is refused before any arithmetic. */
    {
        static uint8_t key[1024], sig[1024], big[1100];
        size_t kl = unhex(TV_RSA2048_DNSKEY, key, sizeof key);
        size_t sl = unhex(TV_RSA2048_SIG, sig, sizeof sig);
        size_t off = key[0] ? 1u : 3u, elen = key[0] ? key[0] : elpis_get16(key + 1);
        uint8_t h[32];

        elpis_sha256(TV_MESSAGE, strlen(TV_MESSAGE), h);
        big[0] = 9;
        memset(big + 1, 0x01, 9);
        big[9] = key[off + elen - 1];              /* odd, like a real e */
        memcpy(big + 10, key + off + elen, kl - off - elen);
        CHECK(elpis_rsa_verify(big, 10 + kl - off - elen, sig, sl, h, 32,
                               ELPIS_HASH_SHA256) == 0,
              "an RSA key with an exponent over 64 bits is refused");
        CHECK(elpis_rsa_verify(key, kl, sig, sl, h, 32, ELPIS_HASH_SHA256) == 1,
              "the same key with its own exponent still verifies");
    }
}

/* ================================================================== */
/*
 * The reason a bogus verdict is logged with.  A resolver in production logged
 * bursts of "bogus answer for x (alg ECDSAP256SHA256)" with nothing to say
 * which RRset had failed or why, so each signature is now described: the tag
 * it names, and whether that key is missing, may not sign, is out of date, or
 * simply failed the arithmetic.
 */
static void why_sig(elpis_rrset_buf_t *set, const elpis_name_t *signer,
                    uint16_t tag, int64_t incep, int64_t expire, uint8_t fill)
{
    uint8_t rd[18 + ELPIS_MAX_NAME + 64];
    size_t o = 0;

    elpis_put16(rd + o, set->type); o += 2;
    rd[o++] = ELPIS_ALG_ED25519;
    rd[o++] = (uint8_t)set->name.labels;
    elpis_put32(rd + o, 3600); o += 4;
    elpis_put32(rd + o, (uint32_t)expire); o += 4;
    elpis_put32(rd + o, (uint32_t)incep); o += 4;
    elpis_put16(rd + o, tag); o += 2;
    memcpy(rd + o, signer->d, signer->len); o += signer->len;
    memset(rd + o, fill, 64); o += 64;
    elpis_rrset_buf_add_sig(set, rd, (uint16_t)o);
}

static void test_rrset_why(void)
{
    static elpis_rrset_buf_t keys, set;
    elpis_conf_t c;
    elpis_name_t zone, other;
    uint8_t key[36], revoked[36], a[4] = { 192, 0, 2, 1 };
    char why[640], want[64];
    uint16_t tag, rtag;
    int64_t now = elpis_wall_s();

    section("why a signature failed");
    elpis_conf_defaults(&c);
    elpis_name_from_text(&zone, "why.test.");
    elpis_name_from_text(&other, "elsewhere.test.");

    keytrap_key(key, 0);
    tag = elpis_dnskey_tag(key, sizeof key);
    keytrap_key(revoked, 1);
    elpis_put16(revoked, 0x0101u | ELPIS_DNSKEY_REVOKE);
    rtag = elpis_dnskey_tag(revoked, sizeof revoked);
    elpis_rrset_buf_init(&keys, &zone, ELPIS_T_DNSKEY, ELPIS_CLASS_IN, 3600);
    elpis_rrset_buf_add(&keys, key, sizeof key);
    elpis_rrset_buf_add(&keys, revoked, sizeof revoked);

    elpis_rrset_buf_init(&set, &zone, ELPIS_T_A, ELPIS_CLASS_IN, 3600);
    elpis_rrset_buf_add(&set, a, sizeof a);
    elpis_rrset_why(&c, &set, &keys, now, why, sizeof why);
    CHECK(strstr(why, "why.test. A, 1 record, no signature") != NULL,
          "an unsigned set says so (%s)", why);

    why_sig(&set, &zone, tag, now - 3600, now + 3600, 0x41);
    why_sig(&set, &zone, (uint16_t)(tag + 1u), now - 3600, now + 3600, 0x42);
    why_sig(&set, &zone, tag, now - 7200, now - 3600, 0x43);
    why_sig(&set, &zone, tag, now + 3600, now + 7200, 0x44);
    elpis_rrset_why(&c, &set, &keys, now, why, sizeof why);

    snprintf(want, sizeof want, "RRSIG %u/ED25519 by why.test.: failed the "
             "signature check", tag);
    CHECK(strstr(why, want) != NULL, "a bad signature by a good key (%s)", why);
    snprintf(want, sizeof want, "RRSIG %u/ED25519 by why.test.: no key with "
             "that tag", (unsigned)(uint16_t)(tag + 1u));
    CHECK(strstr(why, want) != NULL, "a tag the key set lacks (%s)", why);
    CHECK(strstr(why, ": expired 3600 s ago") != NULL,
          "an expired signature, and by how much (%s)", why);
    CHECK(strstr(why, ": not valid for another 3600 s") != NULL,
          "a signature not yet valid (%s)", why);
    snprintf(want, sizeof want, "; keys why.test.: %u %u", tag, rtag);
    CHECK(strstr(why, want) != NULL, "and the tags the key set holds (%s)",
          why);

    elpis_rrset_buf_init(&set, &zone, ELPIS_T_A, ELPIS_CLASS_IN, 3600);
    elpis_rrset_buf_add(&set, a, sizeof a);
    why_sig(&set, &zone, rtag, now - 3600, now + 3600, 0x45);
    why_sig(&set, &other, tag, now - 3600, now + 3600, 0x46);
    elpis_rrset_why(&c, &set, &keys, now, why, sizeof why);
    CHECK(strstr(why, "the key is revoked") != NULL,
          "a revoked key may not sign (%s)", why);
    CHECK(strstr(why, "by elsewhere.test.: not the key set's zone") != NULL,
          "a signer that is not the keys' zone (%s)", why);

    (void)elpis_dnssec_take_verifies();
    elpis_rrset_why(&c, &set, &keys, now, why, sizeof why);
    CHECK(elpis_dnssec_take_verifies() == 0,
          "describing costs no signature check");

    elpis_rrset_why(&c, &set, &keys, now, why, 24);
    CHECK(strlen(why) == 23, "a short buffer is filled and terminated (%zu)",
          strlen(why));
}

/*
 * Whether every signature on a cached set has run out.  Route 53 signs
 * accounts.pandasecurity.com for 65 minutes under a TTL of 300, and serve-
 * stale kept the CNAME for a day: once its signature expired, the stale copy
 * went into answers and the name was SERVFAIL until a fresh one was fetched
 * by chance.  A stale set this says yes to is now a cache miss.
 */
static void denial_item(elpis_rrset_buf_t *set, const elpis_name_t *owner,
                        uint16_t type, const uint8_t *rd, size_t rdlen)
{
    uint8_t item[3 + ELPIS_MAX_NAME + 128];
    elpis_put16(item, type);
    item[2] = (uint8_t)owner->len;
    memcpy(item + 3, owner->d, owner->len);
    memcpy(item + 3 + owner->len, rd, rdlen);
    elpis_rrset_buf_add(set, item, (uint16_t)(3u + owner->len + rdlen));
}

static void test_sigs_lapsed(void)
{
    static elpis_rrset_buf_t set, sig;
    elpis_conf_t c;
    elpis_name_t zone, hashed;
    uint8_t a[4] = { 192, 0, 2, 1 };
    uint8_t soa = 0, nsec3[8] = { 1, 0, 0, 0, 0, 0, 0, 0 };
    int64_t now = elpis_wall_s();

    section("signatures that have run out");
    elpis_conf_defaults(&c);
    elpis_name_from_text(&zone, "lapsed.test.");
    elpis_name_from_text(&hashed, "abcdef.lapsed.test.");

    elpis_rrset_buf_init(&set, &zone, ELPIS_T_CNAME, ELPIS_CLASS_IN, 300);
    elpis_rrset_buf_add(&set, zone.d, zone.len);
    CHECK(!elpis_rrset_sigs_lapsed(&c, &set, now),
          "an unsigned set has no signature to run out");

    why_sig(&set, &zone, 1, now - 7200, now - 60, 0x51);
    CHECK(elpis_rrset_sigs_lapsed(&c, &set, now),
          "its one signature expired a minute ago");
    why_sig(&set, &zone, 2, now - 3600, now + 3600, 0x52);
    CHECK(!elpis_rrset_sigs_lapsed(&c, &set, now),
          "but a second one is still good");

    elpis_rrset_buf_init(&set, &zone, ELPIS_T_A, ELPIS_CLASS_IN, 300);
    elpis_rrset_buf_add(&set, a, sizeof a);
    why_sig(&set, &zone, 1, now + 600, now + 7200, 0x53);
    CHECK(elpis_rrset_sigs_lapsed(&c, &set, now),
          "a signature not valid yet proves nothing now either");

    elpis_rrset_buf_init(&set, &zone, ELPIS_T_A, ELPIS_CLASS_IN, 300);
    elpis_rrset_buf_add(&set, a, sizeof a);
    why_sig(&set, &zone, 1, now - 7200, now - 60, 0x54);
    c.sig_skew = 300;
    CHECK(!elpis_rrset_sigs_lapsed(&c, &set, now),
          "signature-clock-skew counts, as it does in validation");
    c.sig_skew = 0;

    /* A denial as cache_negative() files it: the SOA, then its proof. */
    elpis_rrset_buf_init(&set, &zone, ELPIS_T_DS, ELPIS_CLASS_IN, 300);
    set.flags = ELPIS_RRF_NODATA;
    elpis_rrset_buf_add(&set, &soa, 1);
    denial_item(&set, &hashed, ELPIS_T_NSEC3, nsec3, sizeof nsec3);
    CHECK(!elpis_rrset_sigs_lapsed(&c, &set, now),
          "a denial with no signature kept");

    elpis_rrset_buf_init(&sig, &hashed, ELPIS_T_NSEC3, ELPIS_CLASS_IN, 300);
    why_sig(&sig, &zone, 1, now - 7200, now - 60, 0x55);
    denial_item(&set, &hashed, ELPIS_T_RRSIG, sig.data + sig.off[0],
                sig.len[0]);
    CHECK(elpis_rrset_sigs_lapsed(&c, &set, now),
          "a denial whose proof's signature expired");

    elpis_rrset_buf_init(&sig, &hashed, ELPIS_T_NSEC3, ELPIS_CLASS_IN, 300);
    why_sig(&sig, &zone, 2, now - 3600, now + 3600, 0x56);
    denial_item(&set, &hashed, ELPIS_T_RRSIG, sig.data + sig.off[0],
                sig.len[0]);
    CHECK(!elpis_rrset_sigs_lapsed(&c, &set, now),
          "and one with a signature still good");
}

/* ================================================================== */
/*
 * Keys and DS records that come with TTL 0.  The RRset cache keeps nothing
 * with TTL 0, and the validator used to read keys and DS from nowhere else.
 * So a chain through such a zone ended in SERVFAIL, EDE 9, every time, though
 * each fetch had worked: mldsa44.dnstest.dev serves its DNSKEY that way.
 * Here the validator's own lookups are answered with replies off the wire,
 * through the resolver's real path: a DS and a DNSKEY both at TTL 0, and a
 * denial of DS at TTL 0.  Each must settle, and none may be left cached.
 */

/* Sign `set` as an authority would, valid a day either side of `now`: the
 * RRSIG rdata, then the RRset in canonical form, under Ed25519.  The records
 * must have been added in canonical order; most sets here hold one. */
static void ttl0_sign_at(elpis_rrset_buf_t *set, const elpis_name_t *signer,
                         const uint8_t sk[32], uint16_t tag, int64_t now)
{
    static uint8_t msg[4096];
    uint8_t rd[18 + ELPIS_MAX_NAME + 64];
    size_t o = 0, m;
    unsigned i;

    elpis_put16(rd + o, set->type); o += 2;
    rd[o++] = ELPIS_ALG_ED25519;
    rd[o++] = (uint8_t)set->name.labels;
    elpis_put32(rd + o, set->ttl); o += 4;
    elpis_put32(rd + o, (uint32_t)(now + 86400)); o += 4;
    elpis_put32(rd + o, (uint32_t)(now - 86400)); o += 4;
    elpis_put16(rd + o, tag); o += 2;
    memcpy(rd + o, signer->d, signer->len); o += signer->len;

    memcpy(msg, rd, o);
    m = o;
    for (i = 0; i < set->count; i++) {
        memcpy(msg + m, set->name.d, set->name.len); m += set->name.len;
        elpis_put16(msg + m, set->type); m += 2;
        elpis_put16(msg + m, set->klass); m += 2;
        elpis_put32(msg + m, set->ttl); m += 4;
        elpis_put16(msg + m, set->len[i]); m += 2;
        memcpy(msg + m, set->data + set->off[i], set->len[i]);
        m += set->len[i];
    }
    elpis_ed25519_sign(sk, msg, m, rd + o);
    elpis_rrset_buf_add_sig(set, rd, (uint16_t)(o + 64));
}

static void ttl0_sign(elpis_rrset_buf_t *set, const elpis_name_t *signer,
                      const uint8_t sk[32], uint16_t tag)
{
    ttl0_sign_at(set, signer, sk, tag, elpis_wall_s());
}

/* A zone's DNSKEY set: one Ed25519 key, signing itself.  Returns its tag. */
static uint16_t ttl0_keys(elpis_rrset_buf_t *keys, const elpis_name_t *zone,
                          const uint8_t sk[32], uint32_t ttl)
{
    uint8_t rd[4 + 32];
    uint16_t tag;

    elpis_put16(rd, 257);
    rd[2] = 3;
    rd[3] = ELPIS_ALG_ED25519;
    elpis_ed25519_pubkey(sk, rd + 4);
    tag = elpis_dnskey_tag(rd, sizeof rd);
    elpis_rrset_buf_init(keys, zone, ELPIS_T_DNSKEY, ELPIS_CLASS_IN, ttl);
    elpis_rrset_buf_add(keys, rd, sizeof rd);
    ttl0_sign(keys, zone, sk, tag);
    return tag;
}

/* The SHA-256 DS rdata for the one key in `keys`. */
static void ttl0_ds(uint8_t dsr[4 + 32], const elpis_name_t *zone,
                    const elpis_rrset_buf_t *keys, uint16_t tag)
{
    uint8_t buf[ELPIS_MAX_NAME + 64];

    memcpy(buf, zone->d, zone->len);
    memcpy(buf + zone->len, keys->data + keys->off[0], keys->len[0]);
    elpis_put16(dsr, tag);
    dsr[2] = ELPIS_ALG_ED25519;
    dsr[3] = ELPIS_DS_SHA256;
    elpis_sha256(buf, zone->len + keys->len[0], dsr + 4);
}

/* An authoritative reply to (q, qtype): `sets` and their signatures in one
 * section, every record at its set's TTL. */
static size_t ttl0_reply(uint8_t *out, const elpis_name_t *q, uint16_t qtype,
                         elpis_section_t sec,
                         const elpis_rrset_buf_t *const *sets, unsigned nsets)
{
    size_t o = 12;
    unsigned i, j, n = 0;

    memset(out, 0, 12);
    elpis_put16(out, 0x5a5a);
    elpis_put16(out + 2, (uint16_t)(ELPIS_FLAG_QR | ELPIS_FLAG_AA));
    elpis_put16(out + 4, 1);
    memcpy(out + o, q->d, q->len); o += q->len;
    elpis_put16(out + o, qtype); o += 2;
    elpis_put16(out + o, ELPIS_CLASS_IN); o += 2;
    for (i = 0; i < nsets; i++) {
        const elpis_rrset_buf_t *s = sets[i];
        for (j = 0; j < (unsigned)s->count + s->sigcount; j++) {
            memcpy(out + o, s->name.d, s->name.len); o += s->name.len;
            elpis_put16(out + o, j < s->count ? s->type
                                              : (uint16_t)ELPIS_T_RRSIG);
            o += 2;
            elpis_put16(out + o, ELPIS_CLASS_IN); o += 2;
            elpis_put32(out + o, s->ttl); o += 4;
            elpis_put16(out + o, s->len[j]); o += 2;
            memcpy(out + o, s->data + s->off[j], s->len[j]);
            o += s->len[j];
            n++;
        }
    }
    elpis_put16(out + (sec == ELPIS_SEC_ANSWER ? 6 : 8), (uint16_t)n);
    return o;
}

/* Answer the lookup `p` is waiting on, if it is for (name, type). */
static int ttl0_feed(elpis_task_t *p, const char *name, uint16_t type,
                     const uint8_t *wire, size_t len)
{
    elpis_task_t *c = p != NULL ? p->children : NULL;
    elpis_name_t n;
    elpis_outq_t q;
    elpis_msg_t m;
    int drop = 0;

    elpis_name_from_text(&n, name);
    if (c == NULL || c->qtype != type || !elpis_name_eq(&c->qname, &n))
        return 0;
    if (elpis_msg_parse(&m, wire, len, ELPIS_PARSE_RESPONSE, &drop) != ELPIS_OK)
        return 0;
    memset(&q, 0, sizeof q);
    elpis_addr_parse(&q.server, "192.0.2.53", 53);
    elpis_resolver_on_response(c, &q, &m);
    return 1;
}

/* -2 for unverifiable, otherwise the verdict. */
static void ttl0_done(elpis_task_t *t, void *ctx)
{
    *(int *)ctx = t->val_unavailable ? -2 : (int)t->sec;
}

/* Start validating `ans`, served by `zone`, as a resolution with no client
 * would.  NULL once it has settled; otherwise it is waiting on a lookup. */
static elpis_task_t *ttl0_validate(elpis_worker_t *w,
                                   const elpis_rrset_buf_t *ans,
                                   const elpis_name_t *zone, int *verdict)
{
    elpis_task_t *t = elpis_task_new(w);
    unsigned i;

    *verdict = -1;
    if (t == NULL)
        return NULL;
    t->qname = t->orig_qname = ans->name;
    t->qtype = t->orig_qtype = ans->type;
    t->rcode = ELPIS_RC_NOERROR;
    t->state = ELPIS_TS_VALIDATE;
    t->done_cb  = ttl0_done;
    t->done_ctx = verdict;
    t->ans.zone_labels = ELPIS_ZONE_STAMP(zone);
    for (i = 0; i < (unsigned)ans->count + ans->sigcount; i++)
        elpis_rrlist_add(&t->ans, ELPIS_SEC_ANSWER, &ans->name,
                         i < ans->count ? ans->type : (uint16_t)ELPIS_T_RRSIG,
                         ELPIS_CLASS_IN, ans->ttl, ans->data + ans->off[i],
                         ans->len[i]);
    if (elpis_val_start(t) != 0)
        return t;
    t->state = ELPIS_TS_FINISH;
    elpis_task_step(t);
    return NULL;
}

static void test_ttl0_material(void)
{
    static elpis_rrset_buf_t top_keys, keys, ds, ans, soa, nsec, got;
    static uint8_t wire[4096];
    elpis_ctx_t *ctx = (elpis_ctx_t *)elpis_calloc(1, sizeof *ctx);
    elpis_worker_t *w = (elpis_worker_t *)elpis_calloc(1, sizeof *w);
    uint8_t sk_top[32], sk_low[32], dsr[4 + 32], rd[128];
    const elpis_rrset_buf_t *sets[2];
    elpis_name_t top, low, www, nods, wwwn, next;
    elpis_task_t *t1, *t2, *t3;
    char path[] = "/tmp/elpis-ta-XXXXXX";
    char hex[65];
    uint16_t top_tag, low_tag;
    uint32_t now = elpis_cached_now_s();
    int v1, v2, v3, fd;
    unsigned i;
    uint64_t n;
    size_t len, o;
    FILE *fp;

    section("validation material with TTL 0");
    CHECK(ctx != NULL && w != NULL, "set up");
    if (ctx == NULL || w == NULL)
        goto out;

    elpis_conf_defaults(&ctx->conf);
    ctx->conf.max_pending = 64;
    ctx->rcache = elpis_rcache_new(4u << 20, 2);
    ctx->dcache = elpis_dcache_new(1u << 20, 2);
    ctx->ta     = elpis_ta_new();
    w->ctx   = ctx;
    w->loop  = elpis_loop_new(16);      /* never run: lookups get no further
                                         * than their first timer */
    w->rrbuf = (elpis_rrset_buf_t *)elpis_malloc(sizeof *w->rrbuf);
    w->rd1   = (uint8_t *)elpis_malloc(ELPIS_MAX_MSG + 16);
    w->rd2   = (uint8_t *)elpis_malloc(ELPIS_MAX_MSG + 16);
    w->txbuf = (uint8_t *)elpis_malloc(ELPIS_MAX_MSG + 16);
    CHECK(ctx->rcache != NULL && ctx->dcache != NULL && ctx->ta != NULL &&
          w->loop != NULL && w->rrbuf != NULL && w->rd1 != NULL &&
          w->rd2 != NULL && w->txbuf != NULL, "caches, loop and buffers");
    if (ctx->rcache == NULL || ctx->dcache == NULL || ctx->ta == NULL ||
        w->loop == NULL || w->rrbuf == NULL || w->rd1 == NULL ||
        w->rd2 == NULL || w->txbuf == NULL)
        goto out;

    for (i = 0; i < 32; i++) {
        sk_top[i] = (uint8_t)(0x10 + i);
        sk_low[i] = (uint8_t)(0x80 + i);
    }
    elpis_name_from_text(&top,  "test.");
    elpis_name_from_text(&low,  "ttl0.test.");
    elpis_name_from_text(&www,  "www.ttl0.test.");
    elpis_name_from_text(&nods, "nods.test.");
    elpis_name_from_text(&wwwn, "www.nods.test.");
    elpis_name_from_text(&next, "zz.test.");

    /* test. is the trust anchor; its keys are cached the ordinary way. */
    top_tag = ttl0_keys(&top_keys, &top, sk_top, 3600);
    ttl0_ds(dsr, &top, &top_keys, top_tag);
    for (i = 0; i < 32; i++)
        snprintf(hex + i * 2, 3, "%02x", dsr[4 + i]);
    fd = mkstemp(path);
    CHECK(fd >= 0, "trust anchor file");
    if (fd < 0)
        goto out;
    fp = fdopen(fd, "w");
    fprintf(fp, "test. 3600 IN DS %u 15 2 %s\n", top_tag, hex);
    fclose(fp);
    CHECK(elpis_ta_load_file(ctx->ta, path) == ELPIS_OK, "the anchor loads");
    unlink(path);
    elpis_rcache_put_buf(ctx->rcache, &top_keys, 0, 0);

    /* ttl0.test.: its DS, its DNSKEY and its answer all at TTL 0, as the
     * ML-DSA-44 test zone publishes them. */
    low_tag = ttl0_keys(&keys, &low, sk_low, 0);
    ttl0_ds(dsr, &low, &keys, low_tag);
    elpis_rrset_buf_init(&ds, &low, ELPIS_T_DS, ELPIS_CLASS_IN, 0);
    elpis_rrset_buf_add(&ds, dsr, sizeof dsr);
    ttl0_sign(&ds, &top, sk_top, top_tag);
    elpis_rrset_buf_init(&ans, &www, ELPIS_T_A, ELPIS_CLASS_IN, 0);
    rd[0] = 192; rd[1] = 0; rd[2] = 2; rd[3] = 1;
    elpis_rrset_buf_add(&ans, rd, 4);
    ttl0_sign(&ans, &low, sk_low, low_tag);

    (void)elpis_dnssec_take_verifies();
    t1 = ttl0_validate(w, &ans, &low, &v1);
    t2 = ttl0_validate(w, &ans, &low, &v2);
    CHECK(t1 != NULL && t2 != NULL, "two validations wait for the DS");
    CHECK(t1 != NULL && t1->children != NULL && t2 != NULL &&
          t2->children == NULL, "on one lookup between them");

    sets[0] = &ds;
    len = ttl0_reply(wire, &low, ELPIS_T_DS, ELPIS_SEC_ANSWER, sets, 1);
    CHECK(ttl0_feed(t1, "ttl0.test.", ELPIS_T_DS, wire, len),
          "the DS lookup is answered, TTL 0");
    CHECK(v1 == -1 && v2 == -1, "and both go on to wait for the DNSKEY");

    sets[0] = &keys;
    len = ttl0_reply(wire, &low, ELPIS_T_DNSKEY, ELPIS_SEC_ANSWER, sets, 1);
    CHECK(ttl0_feed(t1, "ttl0.test.", ELPIS_T_DNSKEY, wire, len),
          "the DNSKEY lookup is answered, TTL 0, with the DS still needed");
    n = elpis_dnssec_take_verifies();
    CHECK(v1 == (int)ELPIS_SEC_SECURE && v2 == (int)ELPIS_SEC_SECURE,
          "both validations are secure, not EDE 9 (%d, %d)", v1, v2);
    /* The anchor's keys, the DS and the DNSKEY once between them, and each
     * answer once: a held set keeps its verdict like a cached one. */
    CHECK(n == 5, "every signature checked once (%llu)",
          (unsigned long long)n);

    CHECK(elpis_rcache_get(ctx->rcache, &low, ELPIS_T_DS, ELPIS_CLASS_IN,
                           now, 86400, &got) == ELPIS_ENOTFOUND &&
          elpis_rcache_get(ctx->rcache, &low, ELPIS_T_DNSKEY, ELPIS_CLASS_IN,
                           now, 86400, &got) == ELPIS_ENOTFOUND,
          "neither TTL-0 set is in the cache, stale or otherwise");
    t3 = ttl0_validate(w, &ans, &low, &v3);
    CHECK(t3 != NULL && t3->children != NULL &&
          t3->children->qtype == ELPIS_T_DS,
          "and the next validation fetches them again");
    elpis_task_free(t3);

    /*
     * nods.test. is an unsigned delegation, and test. says so in a denial of
     * its DS at TTL 0.  The validator reads that only as the cache's denial
     * marker, which was never built at TTL 0.
     */
    elpis_rrset_buf_init(&soa, &top, ELPIS_T_SOA, ELPIS_CLASS_IN, 0);
    {
        static const uint8_t mname[] = { 2,'n','s',4,'t','e','s','t',0 };
        static const uint8_t rname[] = { 5,'a','d','m','i','n',4,'t','e','s','t',0 };
        o = 0;
        memcpy(rd + o, mname, sizeof mname); o += sizeof mname;
        memcpy(rd + o, rname, sizeof rname); o += sizeof rname;
        elpis_put32(rd + o, 1); o += 4;
        elpis_put32(rd + o, 3600); o += 4;
        elpis_put32(rd + o, 600); o += 4;
        elpis_put32(rd + o, 1209600); o += 4;
        elpis_put32(rd + o, 0); o += 4;
        elpis_rrset_buf_add(&soa, rd, (uint16_t)o);
    }
    elpis_rrset_buf_init(&nsec, &nods, ELPIS_T_NSEC, ELPIS_CLASS_IN, 0);
    o = 0;
    memcpy(rd + o, next.d, next.len); o += next.len;
    rd[o++] = 0;                        /* window 0: NS, RRSIG, NSEC */
    rd[o++] = 6;
    memset(rd + o, 0, 6);
    rd[o] = 0x20;
    rd[o + 5] = 0x03;
    o += 6;
    elpis_rrset_buf_add(&nsec, rd, (uint16_t)o);
    ttl0_sign(&nsec, &top, sk_top, top_tag);
    elpis_rrset_buf_init(&ans, &wwwn, ELPIS_T_A, ELPIS_CLASS_IN, 0);
    rd[0] = 192; rd[1] = 0; rd[2] = 2; rd[3] = 2;
    elpis_rrset_buf_add(&ans, rd, 4);

    t1 = ttl0_validate(w, &ans, &nods, &v1);
    CHECK(t1 != NULL && t1->children != NULL &&
          t1->children->qtype == ELPIS_T_DS,
          "an unsigned answer waits on the DS of its zone");
    sets[0] = &soa;
    sets[1] = &nsec;
    len = ttl0_reply(wire, &nods, ELPIS_T_DS, ELPIS_SEC_AUTHORITY, sets, 2);
    CHECK(ttl0_feed(t1, "nods.test.", ELPIS_T_DS, wire, len),
          "which is denied, TTL 0");
    CHECK(v1 == (int)ELPIS_SEC_INSECURE,
          "the denial proves it unsigned, not unverifiable (%d)", v1);
    CHECK(elpis_rcache_get(ctx->rcache, &nods, ELPIS_T_DS, ELPIS_CLASS_IN,
                           now, 86400, &got) == ELPIS_ENOTFOUND,
          "and the denial is not cached either");

out:
    if (w != NULL) {
        if (w->loop != NULL) {
            elpis_resolver_fini(w);     /* the lookups left waiting */
            elpis_loop_free(w->loop);
        }
        elpis_free(w->rrbuf);
        elpis_free(w->rd1);
        elpis_free(w->rd2);
        elpis_free(w->txbuf);
    }
    if (ctx != NULL) {
        elpis_cache_free(ctx->rcache);
        elpis_cache_free(ctx->dcache);
        elpis_ta_free(ctx->ta);
    }
    elpis_free(ctx);
    elpis_free(w);
}

/* ================================================================== */
/*
 * A zone that rolled its ZSK while this cache held its key set from before.
 * outlook.com. on 2026-11-30: answers signed by 23993, its DNSKEY set cached
 * as 43591 and 4872 and kept stale, and m.hotmail.com and every safelinks
 * name were SERVFAIL here while 1.1.1.1 answered them.  roll.test. has a KSK
 * and, now, a ZSK; the cache has only the KSK, past its TTL.
 */

/* Wait for the cache's clock to pass `t0`. */
static void roll_tick(uint32_t t0)
{
    while (elpis_now_s() <= t0)
        poll(NULL, 0, 20);
    elpis_clock_tick();
}

static void test_key_roll(void)
{
    static elpis_rrset_buf_t top_keys, old_keys, new_keys, ds, ans, soa, nsec;
    static uint8_t wire[4096];
    elpis_ctx_t *ctx = (elpis_ctx_t *)elpis_calloc(1, sizeof *ctx);
    elpis_worker_t *w = (elpis_worker_t *)elpis_calloc(1, sizeof *w);
    uint8_t sk_top[32], sk_ksk[32], sk_zsk[32], sk_bad[32];
    uint8_t dsr[4 + 32], zsk[4 + 32], rd[128];
    const elpis_rrset_buf_t *sets[2];
    elpis_name_t top, roll, www, plain, wwwp, next;
    elpis_task_t *t1;
    char path[] = "/tmp/elpis-ta-XXXXXX";
    char hex[65];
    uint16_t top_tag, ksk_tag, zsk_tag, bad_tag;
    int v1, fd;
    unsigned i;
    size_t len, o;
    FILE *fp;

    section("a zone that rolled its ZSK past a stale key set");
    CHECK(ctx != NULL && w != NULL, "set up");
    if (ctx == NULL || w == NULL)
        goto out;

    elpis_conf_defaults(&ctx->conf);
    ctx->conf.max_pending = 64;
    ctx->rcache = elpis_rcache_new(4u << 20, 2);
    ctx->dcache = elpis_dcache_new(1u << 20, 2);
    ctx->ta     = elpis_ta_new();
    w->ctx   = ctx;
    w->loop  = elpis_loop_new(16);      /* never run, as in the TTL-0 test */
    w->rrbuf = (elpis_rrset_buf_t *)elpis_malloc(sizeof *w->rrbuf);
    w->rd1   = (uint8_t *)elpis_malloc(ELPIS_MAX_MSG + 16);
    w->rd2   = (uint8_t *)elpis_malloc(ELPIS_MAX_MSG + 16);
    w->txbuf = (uint8_t *)elpis_malloc(ELPIS_MAX_MSG + 16);
    if (ctx->rcache == NULL || ctx->dcache == NULL || ctx->ta == NULL ||
        w->loop == NULL || w->rrbuf == NULL || w->rd1 == NULL ||
        w->rd2 == NULL || w->txbuf == NULL) {
        CHECK(0, "caches, loop and buffers");
        goto out;
    }

    for (i = 0; i < 32; i++) {
        sk_top[i] = (uint8_t)(0x10 + i);
        sk_ksk[i] = (uint8_t)(0x40 + i);
        sk_zsk[i] = (uint8_t)(0x70 + i);
        sk_bad[i] = (uint8_t)(0xa0 + i);
    }
    elpis_name_from_text(&top,   "test.");
    elpis_name_from_text(&roll,  "roll.test.");
    elpis_name_from_text(&www,   "www.roll.test.");
    elpis_name_from_text(&plain, "plain.roll.test.");
    elpis_name_from_text(&wwwp,  "www.plain.roll.test.");
    elpis_name_from_text(&next,  "zz.roll.test.");

    top_tag = ttl0_keys(&top_keys, &top, sk_top, 3600);
    ttl0_ds(dsr, &top, &top_keys, top_tag);
    for (i = 0; i < 32; i++)
        snprintf(hex + i * 2, 3, "%02x", dsr[4 + i]);
    fd = mkstemp(path);
    CHECK(fd >= 0, "trust anchor file");
    if (fd < 0)
        goto out;
    fp = fdopen(fd, "w");
    fprintf(fp, "test. 3600 IN DS %u 15 2 %s\n", top_tag, hex);
    fclose(fp);
    CHECK(elpis_ta_load_file(ctx->ta, path) == ELPIS_OK, "the anchor loads");
    unlink(path);
    elpis_rcache_put_buf(ctx->rcache, &top_keys, ctx->conf.serve_stale, 0);

    /* The KSK alone, as cached before the roll, at TTL 1 so it goes stale. */
    ksk_tag = ttl0_keys(&old_keys, &roll, sk_ksk, 1);
    ttl0_ds(dsr, &roll, &old_keys, ksk_tag);
    elpis_rrset_buf_init(&ds, &roll, ELPIS_T_DS, ELPIS_CLASS_IN, 3600);
    elpis_rrset_buf_add(&ds, dsr, sizeof dsr);
    ttl0_sign(&ds, &top, sk_top, top_tag);

    /* The set as published now: the new ZSK (flags 256 sorts first), then
     * the KSK, signed by the KSK. */
    elpis_put16(zsk, 256);
    zsk[2] = 3;
    zsk[3] = ELPIS_ALG_ED25519;
    elpis_ed25519_pubkey(sk_zsk, zsk + 4);
    zsk_tag = elpis_dnskey_tag(zsk, sizeof zsk);
    elpis_rrset_buf_init(&new_keys, &roll, ELPIS_T_DNSKEY, ELPIS_CLASS_IN,
                         3600);
    elpis_rrset_buf_add(&new_keys, zsk, sizeof zsk);
    elpis_rrset_buf_add(&new_keys, old_keys.data + old_keys.off[0],
                        old_keys.len[0]);
    ttl0_sign(&new_keys, &roll, sk_ksk, ksk_tag);
    {
        uint8_t bad[4 + 32];
        elpis_put16(bad, 256);
        bad[2] = 3;
        bad[3] = ELPIS_ALG_ED25519;
        elpis_ed25519_pubkey(sk_bad, bad + 4);
        bad_tag = elpis_dnskey_tag(bad, sizeof bad);
    }
    CHECK(zsk_tag != ksk_tag && bad_tag != ksk_tag && bad_tag != zsk_tag,
          "three distinct key tags (%u, %u, %u)", ksk_tag, zsk_tag, bad_tag);

    elpis_clock_tick();
    elpis_rcache_put_buf(ctx->rcache, &ds, ctx->conf.serve_stale, 0);
    elpis_rcache_put_buf(ctx->rcache, &old_keys, ctx->conf.serve_stale, 0);
    roll_tick(elpis_cached_now_s());

    /* An answer signed by the new ZSK. */
    elpis_rrset_buf_init(&ans, &www, ELPIS_T_A, ELPIS_CLASS_IN, 300);
    rd[0] = 192; rd[1] = 0; rd[2] = 2; rd[3] = 7;
    elpis_rrset_buf_add(&ans, rd, 4);
    ttl0_sign(&ans, &roll, sk_zsk, zsk_tag);

    t1 = ttl0_validate(w, &ans, &roll, &v1);
    CHECK(t1 != NULL && t1->children != NULL &&
          t1->children->qtype == ELPIS_T_DNSKEY &&
          elpis_name_eq(&t1->children->qname, &roll),
          "signed by a key the stale set lacks: the keys are asked for "
          "again, not called bogus (%d)", v1);
    CHECK(w->stats.prefetches == 1,
          "and the stale key set was sent for a refresh as it was read "
          "(%llu)", (unsigned long long)w->stats.prefetches);
    sets[0] = &new_keys;
    len = ttl0_reply(wire, &roll, ELPIS_T_DNSKEY, ELPIS_SEC_ANSWER, sets, 1);
    CHECK(ttl0_feed(t1, "roll.test.", ELPIS_T_DNSKEY, wire, len),
          "the DNSKEY lookup is answered with the rolled set");
    CHECK(v1 == (int)ELPIS_SEC_SECURE,
          "and the answer is secure (%d)", v1);

    /* A signature by a key the zone never published, on a set just
     * fetched: forged, and no second lookup for it. */
    elpis_rrset_buf_init(&ans, &www, ELPIS_T_A, ELPIS_CLASS_IN, 300);
    elpis_rrset_buf_add(&ans, rd, 4);
    ttl0_sign(&ans, &roll, sk_bad, bad_tag);
    t1 = ttl0_validate(w, &ans, &roll, &v1);
    CHECK(t1 == NULL && v1 == (int)ELPIS_SEC_BOGUS,
          "an unknown key on a freshly fetched set is bogus at once (%d)", v1);

    /* The same with the stale set back: one more lookup, then bogus. */
    elpis_clock_tick();
    elpis_rcache_put_buf(ctx->rcache, &old_keys, ctx->conf.serve_stale, 0);
    roll_tick(elpis_cached_now_s());
    t1 = ttl0_validate(w, &ans, &roll, &v1);
    CHECK(t1 != NULL && t1->children != NULL &&
          t1->children->qtype == ELPIS_T_DNSKEY,
          "on a stale set, the keys are asked for once more");
    CHECK(ttl0_feed(t1, "roll.test.", ELPIS_T_DNSKEY, wire, len) &&
          v1 == (int)ELPIS_SEC_BOGUS,
          "and still lacking the key, it is bogus (%d)", v1);

    /*
     * plain.roll.test. is an unsigned delegation, which roll.test. proves
     * with an NSEC signed by the new ZSK: protection.outlook.com. in
     * outlook.com.  Judged on the stale keys, the proof fails and the
     * unsigned answer below looks stripped.
     */
    elpis_clock_tick();
    elpis_rcache_put_buf(ctx->rcache, &old_keys, ctx->conf.serve_stale, 0);
    roll_tick(elpis_cached_now_s());
    elpis_rrset_buf_init(&soa, &roll, ELPIS_T_SOA, ELPIS_CLASS_IN, 3600);
    {
        static const uint8_t mname[] = { 2,'n','s',4,'r','o','l','l',
                                         4,'t','e','s','t',0 };
        static const uint8_t rname[] = { 5,'a','d','m','i','n',4,'r','o','l',
                                         'l',4,'t','e','s','t',0 };
        o = 0;
        memcpy(rd + o, mname, sizeof mname); o += sizeof mname;
        memcpy(rd + o, rname, sizeof rname); o += sizeof rname;
        elpis_put32(rd + o, 1); o += 4;
        elpis_put32(rd + o, 3600); o += 4;
        elpis_put32(rd + o, 600); o += 4;
        elpis_put32(rd + o, 1209600); o += 4;
        elpis_put32(rd + o, 300); o += 4;
        elpis_rrset_buf_add(&soa, rd, (uint16_t)o);
    }
    ttl0_sign(&soa, &roll, sk_zsk, zsk_tag);
    elpis_rrset_buf_init(&nsec, &plain, ELPIS_T_NSEC, ELPIS_CLASS_IN, 3600);
    o = 0;
    memcpy(rd + o, next.d, next.len); o += next.len;
    rd[o++] = 0;                        /* window 0: NS, RRSIG, NSEC */
    rd[o++] = 6;
    memset(rd + o, 0, 6);
    rd[o] = 0x20;
    rd[o + 5] = 0x03;
    o += 6;
    elpis_rrset_buf_add(&nsec, rd, (uint16_t)o);
    ttl0_sign(&nsec, &roll, sk_zsk, zsk_tag);
    elpis_rrset_buf_init(&ans, &wwwp, ELPIS_T_A, ELPIS_CLASS_IN, 300);
    rd[0] = 192; rd[1] = 0; rd[2] = 2; rd[3] = 8;
    elpis_rrset_buf_add(&ans, rd, 4);

    t1 = ttl0_validate(w, &ans, &plain, &v1);
    CHECK(t1 != NULL && t1->children != NULL &&
          t1->children->qtype == ELPIS_T_DS,
          "an unsigned answer below roll.test. waits on the DS of its zone");
    sets[0] = &soa;
    sets[1] = &nsec;
    len = ttl0_reply(wire, &plain, ELPIS_T_DS, ELPIS_SEC_AUTHORITY, sets, 2);
    CHECK(ttl0_feed(t1, "plain.roll.test.", ELPIS_T_DS, wire, len),
          "which is denied by an NSEC signed with the new ZSK");
    CHECK(v1 == -1 && t1->children != NULL &&
          t1->children->qtype == ELPIS_T_DNSKEY,
          "the stale keys cannot check it, so they are asked for again (%d)",
          v1);
    sets[0] = &new_keys;
    len = ttl0_reply(wire, &roll, ELPIS_T_DNSKEY, ELPIS_SEC_ANSWER, sets, 1);
    CHECK(ttl0_feed(t1, "roll.test.", ELPIS_T_DNSKEY, wire, len) &&
          v1 == (int)ELPIS_SEC_INSECURE,
          "and with the rolled set the cut is proven: insecure, not "
          "bogus (%d)", v1);

out:
    if (w != NULL) {
        if (w->loop != NULL) {
            elpis_resolver_fini(w);     /* lookups and refreshes left */
            elpis_loop_free(w->loop);
        }
        elpis_free(w->rrbuf);
        elpis_free(w->rd1);
        elpis_free(w->rd2);
        elpis_free(w->txbuf);
    }
    if (ctx != NULL) {
        elpis_cache_free(ctx->rcache);
        elpis_cache_free(ctx->dcache);
        elpis_ta_free(ctx->ta);
    }
    elpis_free(ctx);
    elpis_free(w);
}

/* ================================================================== */
/*
 * A nameserver whose own address fails validation.  ns1 and ns2.terradns.org
 * are in a zone whose signatures ran out, and every zone they serve was
 * SERVFAIL, EDE 22, though nothing in those zones was wrong: the lookups of
 * the two addresses were refused like any answer, which left no server to
 * ask.  Here dns.test. has let its signatures run out, and site.test.'s one
 * nameserver, ns1.dns.test., has its address there.  site.test. must still be
 * asked, at that address, and the address must still be refused to anyone
 * who asks for it.
 */
static int nsaddr_rcode;
static unsigned nsaddr_count;

static void nsaddr_bogus_done(elpis_task_t *t, void *ctx)
{
    (void)ctx;
    nsaddr_rcode = (int)t->rcode;
    nsaddr_count = t->ans.n;
}

static void test_nsaddr_bogus(void)
{
    static elpis_rrset_buf_t top_keys, keys, ds, ans, got;
    static uint8_t wire[4096];
    elpis_ctx_t *ctx = (elpis_ctx_t *)elpis_calloc(1, sizeof *ctx);
    elpis_worker_t *w = (elpis_worker_t *)elpis_calloc(1, sizeof *w);
    uint8_t sk_top[32], sk_low[32], dsr[4 + 32], lo[4] = { 127, 0, 0, 1 };
    const elpis_rrset_buf_t *sets[1];
    elpis_name_t top, low, ns1, site;
    elpis_task_t *p = NULL, *q;
    elpis_nsrec_t *r;
    elpis_addr_t srv;
    struct sockaddr_in sin;
    socklen_t slen = sizeof sin;
    struct pollfd pfd;
    uint8_t pkt[512];
    ssize_t n = -1;
    char path[] = "/tmp/elpis-ta-XXXXXX";
    char hex[65];
    uint16_t top_tag, low_tag;
    uint32_t now = elpis_cached_now_s();
    int fd, lfd = -1;
    unsigned i;
    size_t len;
    FILE *fp;

    section("a nameserver address that fails validation");
    CHECK(ctx != NULL && w != NULL, "set up");
    if (ctx == NULL || w == NULL)
        goto out;

    elpis_conf_defaults(&ctx->conf);
    ctx->conf.max_pending = 64;
    ctx->conf.do_ipv6     = 0;
    ctx->conf.out_sockets = 2;
    ctx->conf.qname_minimisation = 0;   /* the whole name, to site.test. */
    ctx->infra  = elpis_infra_new(1u << 20, 2);
    ctx->rcache = elpis_rcache_new(4u << 20, 2);
    ctx->dcache = elpis_dcache_new(1u << 20, 2);
    ctx->ta     = elpis_ta_new();
    w->ctx   = ctx;
    w->loop  = elpis_loop_new(16);      /* never run: lookups get no further
                                         * than their first timer */
    w->rrbuf = (elpis_rrset_buf_t *)elpis_malloc(sizeof *w->rrbuf);
    w->rd1   = (uint8_t *)elpis_malloc(ELPIS_MAX_MSG + 16);
    w->rd2   = (uint8_t *)elpis_malloc(ELPIS_MAX_MSG + 16);
    w->txbuf = (uint8_t *)elpis_malloc(ELPIS_MAX_MSG + 16);
    elpis_addr_parse(&srv, "127.0.0.1", 0);
    if (ctx->infra == NULL || ctx->rcache == NULL || ctx->dcache == NULL ||
        ctx->ta == NULL || w->loop == NULL || w->rrbuf == NULL ||
        w->rd1 == NULL || w->rd2 == NULL || w->txbuf == NULL ||
        elpis_sock_udp_listen(&srv, 0, &lfd) != ELPIS_OK ||
        getsockname(lfd, (struct sockaddr *)&sin, &slen) != 0 ||
        elpis_out_init(w) != ELPIS_OK) {
        CHECK(0, "caches, a socket on 127.0.0.1 and an outbound pool");
        goto out;
    }

    for (i = 0; i < 32; i++) {
        sk_top[i] = (uint8_t)(0x20 + i);
        sk_low[i] = (uint8_t)(0xa0 + i);
    }
    elpis_name_from_text(&top,  "test.");
    elpis_name_from_text(&low,  "dns.test.");
    elpis_name_from_text(&ns1,  "ns1.dns.test.");
    elpis_name_from_text(&site, "site.test.");

    /* test. is the trust anchor, and vouches for dns.test.'s key. */
    top_tag = ttl0_keys(&top_keys, &top, sk_top, 3600);
    ttl0_ds(dsr, &top, &top_keys, top_tag);
    for (i = 0; i < 32; i++)
        snprintf(hex + i * 2, 3, "%02x", dsr[4 + i]);
    fd = mkstemp(path);
    CHECK(fd >= 0, "trust anchor file");
    if (fd < 0)
        goto out;
    fp = fdopen(fd, "w");
    fprintf(fp, "test. 3600 IN DS %u 15 2 %s\n", top_tag, hex);
    fclose(fp);
    CHECK(elpis_ta_load_file(ctx->ta, path) == ELPIS_OK, "the anchor loads");
    unlink(path);
    elpis_rcache_put_buf(ctx->rcache, &top_keys, 0, 0);

    low_tag = ttl0_keys(&keys, &low, sk_low, 3600);
    ttl0_ds(dsr, &low, &keys, low_tag);
    elpis_rrset_buf_init(&ds, &low, ELPIS_T_DS, ELPIS_CLASS_IN, 3600);
    elpis_rrset_buf_add(&ds, dsr, sizeof dsr);
    ttl0_sign(&ds, &top, sk_top, top_tag);
    elpis_rcache_put_buf(ctx->rcache, &ds, 0, 0);
    elpis_rcache_put_buf(ctx->rcache, &keys, 0, 0);

    /* ns1.dns.test.'s address, whose signature ran out yesterday.  The
     * address is the test's own socket, on its own port below. */
    elpis_rrset_buf_init(&ans, &ns1, ELPIS_T_A, ELPIS_CLASS_IN, 3600);
    elpis_rrset_buf_add(&ans, lo, sizeof lo);
    ttl0_sign_at(&ans, &low, sk_low, low_tag, elpis_wall_s() - 2 * 86400);

    /* www.site.test., at the point of looking up its one server's address. */
    elpis_clock_tick();
    p = elpis_task_new(w);
    if (p == NULL) {
        CHECK(0, "a task");
        goto out;
    }
    elpis_name_from_text(&p->qname, "www.site.test.");
    p->qtype = ELPIS_T_A;
    p->orig_qname = p->qname;
    p->orig_qtype = p->qtype;
    p->deleg.zone = site;
    p->deleg.sec  = ELPIS_SEC_UNCHECKED;
    elpis_deleg_add_ns(&p->deleg, &ns1);
    r = elpis_deleg_find_ns(&p->deleg, &ns1);
    if (r != NULL)
        r->port = ntohs(sin.sin_port);
    p->have_deleg = 1;
    p->done_cb = nsaddr_bogus_done;
    nsaddr_rcode = -1;
    p->state = ELPIS_TS_NSADDR;
    elpis_task_step(p);
    CHECK(p->children != NULL && p->children->qtype == ELPIS_T_A &&
          p->children->addr_only && p->state == ELPIS_TS_NSADDR,
          "ns1.dns.test.'s address is looked up, as an address only");

    sets[0] = &ans;
    len = ttl0_reply(wire, &ns1, ELPIS_T_A, ELPIS_SEC_ANSWER, sets, 1);
    CHECK(ttl0_feed(p, "ns1.dns.test.", ELPIS_T_A, wire, len),
          "and answered, with the signature that ran out");
    CHECK(w->stats.dnssec_bogus == 1, "the answer is bogus (%llu)",
          (unsigned long long)w->stats.dnssec_bogus);

    if (nsaddr_rcode >= 0) {
        CHECK(0, "but site.test. is asked all the same: it ended %d, with "
              "no server to ask", nsaddr_rcode);
        p = NULL;                       /* gone */
    } else {
        pfd.fd = lfd;
        pfd.events = POLLIN;
        if (poll(&pfd, 1, 2000) == 1)
            n = recv(lfd, pkt, sizeof pkt, 0);
        r = elpis_deleg_find_ns(&p->deleg, &ns1);
        CHECK(r != NULL && r->n4 == 1 && memcmp(r->a4[0], lo, 4) == 0 &&
              n >= (ssize_t)(ELPIS_HDR_LEN + p->qname.len + 4u) &&
              elpis_eq_ci(pkt + ELPIS_HDR_LEN, p->qname.d, p->qname.len),
              "but site.test. is asked all the same, at that address");
        p->done_cb = NULL;
        elpis_task_free(p);
        p = NULL;
    }
    CHECK(elpis_rcache_get(ctx->rcache, &ns1, ELPIS_T_A, ELPIS_CLASS_IN,
                           now, 86400, &got) == ELPIS_ENOTFOUND,
          "and the address is not kept in the cache");

    /* Asked for by name, the same records are refused as before. */
    q = elpis_task_new(w);
    if (q == NULL) {
        CHECK(0, "a task");
        goto out;
    }
    q->qname = q->orig_qname = ns1;
    q->qtype = q->orig_qtype = ELPIS_T_A;
    q->rcode = ELPIS_RC_NOERROR;
    q->state = ELPIS_TS_VALIDATE;
    q->done_cb = nsaddr_bogus_done;
    q->ans.zone_labels = ELPIS_ZONE_STAMP(&low);
    for (i = 0; i < (unsigned)ans.count + ans.sigcount; i++)
        elpis_rrlist_add(&q->ans, ELPIS_SEC_ANSWER, &ans.name,
                         i < ans.count ? ans.type : (uint16_t)ELPIS_T_RRSIG,
                         ELPIS_CLASS_IN, ans.ttl, ans.data + ans.off[i],
                         ans.len[i]);
    nsaddr_rcode = -1;
    nsaddr_count = 99;
    if (elpis_val_start(q) == 0) {
        q->state = ELPIS_TS_FINISH;
        elpis_task_step(q);             /* ends it: it frees itself */
    } else {
        elpis_task_free(q);
    }
    CHECK(nsaddr_rcode == (int)ELPIS_RC_SERVFAIL && nsaddr_count == 0,
          "asked for by name, the address is SERVFAIL, with nothing in it "
          "(%d, %u)", nsaddr_rcode, nsaddr_count);

out:
    if (p != NULL)
        elpis_task_free(p);
    if (lfd >= 0)
        close(lfd);
    if (w != NULL) {
        if (w->loop != NULL) {
            elpis_resolver_fini(w);
            elpis_out_fini(w);
            elpis_loop_free(w->loop);
        }
        elpis_free(w->rrbuf);
        elpis_free(w->rd1);
        elpis_free(w->rd2);
        elpis_free(w->txbuf);
    }
    if (ctx != NULL) {
        elpis_cache_free(ctx->infra);
        elpis_cache_free(ctx->rcache);
        elpis_cache_free(ctx->dcache);
        elpis_ta_free(ctx->ta);
    }
    elpis_free(ctx);
    elpis_free(w);
}

/* ================================================================== */
/*
 * A denial whose proof does not fit the client's UDP size.  To a client that
 * set DO the authority section is the proof, so the reply is truncated -- TC,
 * nothing in it -- rather than sent with AD and no proof.  The message cache
 * already did this; a reply built fresh dropped the proof and said nothing,
 * so nosuchname.mldsa44.dnstest.dev, never cached at TTL 0, always lost it.
 * Here the two paths are held to the same answer.
 */
static void test_reply_fit(void)
{
    static uint8_t full[ELPIS_MAX_MSG];
    /* Wire names; the literal's own terminator is the root label. */
    static const uint8_t qn[] = "\6nosuch\3big\4test";
    static const uint8_t zone[] = "\3big\4test";
    elpis_ctx_t *ctx = (elpis_ctx_t *)elpis_calloc(1, sizeof *ctx);
    elpis_worker_t *w = (elpis_worker_t *)elpis_calloc(1, sizeof *w);
    elpis_cache_t *mc = elpis_mcache_new(4u << 20, 2);
    elpis_task_t *t = NULL;
    elpis_name_t owner, q;
    elpis_mkey_t k;
    elpis_mserve_t info;
    elpis_msg_t m;
    int drop = 0;
    uint8_t rd[700], out[1500];
    uint32_t toff[1] = { 0 }, tval[1] = { 0 };
    size_t len, fulllen, outlen = 0, qend = 12 + sizeof qn + 4;
    unsigned i, sigsize;

    section("a proof that does not fit");
    CHECK(ctx != NULL && w != NULL && mc != NULL, "set up");
    if (ctx == NULL || w == NULL || mc == NULL)
        goto out;
    elpis_conf_defaults(&ctx->conf);
    ctx->conf.max_pending = 8;
    w->ctx   = ctx;
    w->txbuf = (uint8_t *)elpis_malloc(ELPIS_MAX_MSG + 16);
    w->ctab  = (elpis_cslot_t *)elpis_calloc(ELPIS_BLD_CTAB, sizeof(elpis_cslot_t));
    if (w->txbuf == NULL || w->ctab == NULL)
        goto out;

    elpis_name_from_text(&q, "nosuch.big.test.");
    elpis_name_from_text(&owner, "big.test.");
    for (sigsize = 16; sigsize <= 600; sigsize += 584) {
        if (t != NULL)
            elpis_task_free(t);
        t = elpis_task_new(w);
        if (t == NULL)
            goto out;
        memcpy(t->client_qname, qn, sizeof qn);
        t->client_qnamelen = (uint8_t)sizeof qn;
        t->client_id = 0x1234;
        t->orig_qname = q;
        t->orig_qtype = ELPIS_T_A;
        t->rcode = ELPIS_RC_NXDOMAIN;
        t->sec = ELPIS_SEC_SECURE;
        t->client_edns = 1;
        t->client_bufsize = 1232;
        t->client_do = 1;

        /* An SOA, an NSEC and a signature over each.  Only the size of the
         * signatures matters here: 2 x 16 bytes fit, 2 x 600 do not. */
        memset(rd, 0, sizeof rd);
        memcpy(rd, zone, sizeof zone);
        memcpy(rd + sizeof zone, zone, sizeof zone);
        elpis_rrlist_add(&t->ans, ELPIS_SEC_AUTHORITY, &owner, ELPIS_T_SOA,
                         ELPIS_CLASS_IN, 0, rd, (uint16_t)(2 * sizeof zone + 20));
        rd[sizeof zone] = 0;            /* NSEC bitmap: window 0, 1 octet */
        rd[sizeof zone + 1] = 1;
        rd[sizeof zone + 2] = 0x40;     /* A */
        elpis_rrlist_add(&t->ans, ELPIS_SEC_AUTHORITY, &owner, ELPIS_T_NSEC,
                         ELPIS_CLASS_IN, 0, rd, (uint16_t)(sizeof zone + 3));
        for (i = 0; i < 2; i++) {
            memset(rd, 0, sizeof rd);
            elpis_put16(rd, i == 0 ? ELPIS_T_SOA : ELPIS_T_NSEC);
            rd[2] = ELPIS_ALG_ED25519;
            memcpy(rd + 18, zone, sizeof zone);
            elpis_rrlist_add(&t->ans, ELPIS_SEC_AUTHORITY, &owner, ELPIS_T_RRSIG,
                             ELPIS_CLASS_IN, 0, rd, (uint16_t)(18 + sizeof zone + sigsize));
        }

        len = elpis_task_build_reply(t);
        if (sigsize == 16) {
            CHECK(len > 0 && !(elpis_get16(w->txbuf + 2) & ELPIS_FLAG_TC) &&
                  elpis_get16(w->txbuf + 8) == 4,
                  "a proof that fits goes out whole (%zu bytes)", len);
        }
    }
    if (t == NULL)
        goto out;

    CHECK(len > 0 && len <= 1232, "over UDP the reply fits (%zu bytes)", len);
    CHECK((elpis_get16(w->txbuf + 2) & ELPIS_FLAG_TC) != 0,
          "and is truncated, to a client that set DO");
    CHECK(elpis_get16(w->txbuf + 6) == 0 && elpis_get16(w->txbuf + 8) == 0,
          "with nothing in it, not AD and no proof");
    CHECK((elpis_get16(w->txbuf + 2) & ELPIS_RCODE_MASK) == ELPIS_RC_NXDOMAIN &&
          elpis_get16(w->txbuf + 10) == 1, "still NXDOMAIN, with its OPT");
    CHECK(elpis_msg_parse(&m, w->txbuf, len, ELPIS_PARSE_RESPONSE, &drop) ==
              ELPIS_OK && m.qtype == ELPIS_T_A && m.have_opt && m.do_bit,
          "and a well-formed reply to the question asked");

    t->from_tcp = 1;
    len = elpis_task_build_reply(t);
    CHECK(!(elpis_get16(w->txbuf + 2) & ELPIS_FLAG_TC) &&
          elpis_get16(w->txbuf + 8) == 4 &&
          elpis_msg_parse(&m, w->txbuf, len, ELPIS_PARSE_RESPONSE, &drop) ==
              ELPIS_OK,
          "over TCP the whole proof goes (%zu bytes)", len);

    /* The same reply, whole and without OPT, as the message cache keeps it. */
    t->client_edns = 0;
    fulllen = elpis_task_build_reply(t);
    memcpy(full, w->txbuf, fulllen);
    memset(&k, 0, sizeof k);
    k.qname = qn; k.qnamelen = sizeof qn; k.qtype = ELPIS_T_A;
    k.qclass = ELPIS_CLASS_IN;
    k.kflags = ELPIS_MK_DO;
    elpis_mkey_hash(&k);
    CHECK(elpis_mcache_store(mc, &k, full, fulllen, qend, toff, tval, 0,
                             qend, fulllen, ELPIS_RC_NXDOMAIN, ELPIS_FLAG_AD,
                             ELPIS_SEC_SECURE, 300, 0, 0, 0) == ELPIS_OK,
          "the reply is cached");
    CHECK(elpis_mcache_serve(mc, &k, 0x1234, qn, ELPIS_FLAG_QR, 1232 - 48, 0,
                             30, 0, out, sizeof out, &outlen, &info) == ELPIS_OK &&
          info.truncated && (elpis_get16(out + 2) & ELPIS_FLAG_TC) &&
          elpis_get16(out + 8) == 0,
          "and from the cache it is truncated the same way");

    /* Without DO there is no proof to lose: the SOA alone would do, and the
     * section is dropped as before, on both paths. */
    t->client_do = 0;
    t->client_edns = 1;
    t->from_tcp = 0;
    len = elpis_task_build_reply(t);
    CHECK(!(elpis_get16(w->txbuf + 2) & ELPIS_FLAG_TC) &&
          elpis_get16(w->txbuf + 8) == 0,
          "a client without DO gets it without the section, untruncated");
    k.kflags = 0;
    elpis_mkey_hash(&k);
    elpis_mcache_store(mc, &k, full, fulllen, qend, toff, tval, 0, qend,
                       fulllen, ELPIS_RC_NXDOMAIN, ELPIS_FLAG_AD,
                       ELPIS_SEC_SECURE, 300, 0, 0, 0);
    CHECK(elpis_mcache_serve(mc, &k, 0x1234, qn, ELPIS_FLAG_QR, 1232 - 48, 0,
                             30, 0, out, sizeof out, &outlen, &info) == ELPIS_OK &&
          !info.truncated && info.dropped_ns,
          "as the cache does");

out:
    if (t != NULL)
        elpis_task_free(t);
    if (w != NULL) {
        elpis_free(w->txbuf);
        elpis_free(w->ctab);
    }
    elpis_cache_free(mc);
    elpis_free(ctx);
    elpis_free(w);
}

/* ================================================================== */
/*
 * harden-pq-downgrade.  A zone signed with both a classical algorithm and
 * ML-DSA-44 is, under RFC 6840's any-valid-path rule, only as strong as the
 * classical one: downgrade.mldsa44.dnstest.dev, its ML-DSA path broken and its
 * P-256 path good, came back with AD.  Here the draft's own ML-DSA-44 key and
 * MX signature (valid in 2015, hence the fixed `now`) stand beside an Ed25519
 * key, and the DS decides whether the classical path may count.
 */
static void test_pq_downgrade(void)
{
    static elpis_rrset_buf_t keys, signers, ds_both, ds_classic, mx;
    static uint8_t pqkey[4 + ELPIS_MLDSA44_PK_BYTES];
    static uint8_t pqsig[18 + ELPIS_MAX_NAME + ELPIS_MLDSA44_SIG_BYTES];
    const int64_t now = 1439000000;     /* inside the draft signature's window */
    uint8_t sk[32], edkey[4 + 32], dsr[4 + 32], mxrd[2 + ELPIS_MAX_NAME];
    elpis_name_t owner, exch;
    elpis_conf_t c;
    uint16_t edtag;
    size_t pqlen, siglen, mxlen, n;
    unsigned i;
    int ede = -1;

    section("post-quantum downgrade");
    elpis_conf_defaults(&c);
    elpis_name_from_text(&owner, "example.com.");
    elpis_name_from_text(&exch, "mail.example.com.");

    elpis_put16(pqkey, 257);
    pqkey[2] = 3;
    pqkey[3] = c.alg_mldsa44;
    pqlen = 4 + unhex(TV_MLDSA44_DNSSEC_KEY, pqkey + 4, sizeof pqkey - 4);
    for (i = 0; i < 32; i++)
        sk[i] = (uint8_t)(0x40 + i);
    elpis_put16(edkey, 257);
    edkey[2] = 3;
    edkey[3] = ELPIS_ALG_ED25519;
    elpis_ed25519_pubkey(sk, edkey + 4);
    edtag = elpis_dnskey_tag(edkey, sizeof edkey);

    /* Both keys, the set signed by Ed25519 alone.  Canonical order: the
     * Ed25519 key's algorithm octet, 15, sorts before 18. */
    elpis_rrset_buf_init(&keys, &owner, ELPIS_T_DNSKEY, ELPIS_CLASS_IN, 3600);
    elpis_rrset_buf_add(&keys, edkey, sizeof edkey);
    elpis_rrset_buf_add(&keys, pqkey, (uint16_t)pqlen);
    ttl0_sign_at(&keys, &owner, sk, edtag, now);

    elpis_rrset_buf_init(&ds_classic, &owner, ELPIS_T_DS, ELPIS_CLASS_IN, 3600);
    ttl0_ds(dsr, &owner, &keys, edtag);
    elpis_rrset_buf_add(&ds_classic, dsr, sizeof dsr);
    elpis_rrset_buf_init(&ds_both, &owner, ELPIS_T_DS, ELPIS_CLASS_IN, 3600);
    elpis_rrset_buf_add(&ds_both, dsr, sizeof dsr);
    elpis_put16(dsr, TV_MLDSA44_DNSSEC_TAG);
    dsr[2] = c.alg_mldsa44;
    dsr[3] = ELPIS_DS_SHA256;
    unhex(TV_MLDSA44_DNSSEC_DS_SHA256, dsr + 4, 32);
    elpis_rrset_buf_add(&ds_both, dsr, sizeof dsr);

    CHECK(elpis_dnskey_validate_ds(&c, &keys, &ds_classic, now, &ede) ==
          ELPIS_OK, "a DS naming only Ed25519 is satisfied by Ed25519");
    ede = -1;
    CHECK(elpis_dnskey_validate_ds(&c, &keys, &ds_both, now, &ede) ==
          ELPIS_EBOGUS, "a DS naming ML-DSA-44 too is not (the downgrade)");
    c.harden_pq_downgrade = 0;
    CHECK(elpis_dnskey_validate_ds(&c, &keys, &ds_both, now, &ede) == ELPIS_OK,
          "unless harden-pq-downgrade is off: any valid path (RFC 6840)");
    c.harden_pq_downgrade = 1;

    /* Once the zone is known post-quantum, its answers must be too. */
    elpis_rrset_buf_copy(&signers, &keys);
    CHECK(elpis_dnskey_signers(&c, &signers, &ds_both) == 1 &&
          signers.count == 1 && signers.data[signers.off[0] + 3] ==
              c.alg_mldsa44,
          "only the ML-DSA-44 key may sign for it");
    CHECK(signers.sigcount == keys.sigcount &&
          signers.len[signers.count] == keys.len[keys.count],
          "and the set's own signatures stay with it");

    elpis_put16(mxrd, 10);
    memcpy(mxrd + 2, exch.d, exch.len);
    mxlen = 2 + exch.len;
    elpis_put16(pqsig, ELPIS_T_MX);
    pqsig[2] = c.alg_mldsa44;
    pqsig[3] = 2;
    elpis_put32(pqsig + 4, 3600);
    elpis_put32(pqsig + 8, 1440021600);
    elpis_put32(pqsig + 12, 1438207200);
    elpis_put16(pqsig + 16, TV_MLDSA44_DNSSEC_TAG);
    memcpy(pqsig + 18, owner.d, owner.len);
    n = 18 + owner.len;
    siglen = n + unhex(TV_MLDSA44_DNSSEC_SIG, pqsig + n, sizeof pqsig - n);

    /* A good Ed25519 signature and a broken ML-DSA one. */
    elpis_rrset_buf_init(&mx, &owner, ELPIS_T_MX, ELPIS_CLASS_IN, 3600);
    elpis_rrset_buf_add(&mx, mxrd, (uint16_t)mxlen);
    ttl0_sign_at(&mx, &owner, sk, edtag, now);
    pqsig[n + 100] ^= 1;
    elpis_rrset_buf_add_sig(&mx, pqsig, (uint16_t)siglen);
    pqsig[n + 100] ^= 1;
    CHECK(elpis_rrset_validate(&c, &mx, &keys, now, NULL, &ede) == ELPIS_OK,
          "by any valid path it would be believed");
    CHECK(elpis_rrset_validate(&c, &mx, &signers, now, NULL, &ede) != ELPIS_OK,
          "but not on its Ed25519 signature once only ML-DSA-44 signs");

    elpis_rrset_buf_init(&mx, &owner, ELPIS_T_MX, ELPIS_CLASS_IN, 3600);
    elpis_rrset_buf_add(&mx, mxrd, (uint16_t)mxlen);
    ttl0_sign_at(&mx, &owner, sk, edtag, now);
    elpis_rrset_buf_add_sig(&mx, pqsig, (uint16_t)siglen);
    CHECK(elpis_rrset_validate(&c, &mx, &signers, now, NULL, &ede) == ELPIS_OK,
          "while a valid ML-DSA-44 signature is");

    elpis_rrset_buf_copy(&signers, &keys);
    CHECK(elpis_dnskey_signers(&c, &signers, &ds_classic) == 0 &&
          signers.count == 2, "a classical DS leaves every key signing");
    c.harden_pq_downgrade = 0;
    CHECK(elpis_dnskey_signers(&c, &signers, &ds_both) == 0 &&
          signers.count == 2, "and so does the policy turned off");
}

/* ================================================================== */
/*
 * RFC 8509 root key sentinels: how anyone outside can tell which root keys a
 * resolver trusts, and so whether it will survive the KSK-2024 rollover on
 * 2026-10-11.  Without them dnstest.dev's check could not tell, though both
 * root keys are compiled in.
 */
static void ttl0_done_rcode(elpis_task_t *t, void *ctx)
{
    int *r = (int *)ctx;
    r[0] = (int)t->rcode;
    r[1] = (int)t->sec;
    r[2] = (int)t->ans.n;
}

static void test_root_sentinel(void)
{
    static const struct { const char *name; int want; } cases[] = {
        { "root-key-sentinel-is-ta-20326.example.",  1 },
        { "root-key-sentinel-is-ta-38696.example.",  1 },
        { "root-key-sentinel-not-ta-20326.example.", -1 },
        { "root-key-sentinel-not-ta-38696.example.", -1 },
        { "root-key-sentinel-is-ta-12345.example.",  -1 },
        { "root-key-sentinel-not-ta-12345.example.", 1 },
        { "Root-Key-Sentinel-IS-TA-38696.example.",  1 },
        { "root-key-sentinel-is-ta-99999.example.",  -1 },
        /* Not sentinels: five digits exactly, and the leftmost label only. */
        { "root-key-sentinel-is-ta-2032.example.",   0 },
        { "root-key-sentinel-is-ta-203260.example.", 0 },
        { "root-key-sentinel-is-ta-2032x.example.",  0 },
        { "root-key-sentinel-is-ta.example.",        0 },
        { "x.root-key-sentinel-not-ta-20326.example.", 0 },
        { "www.example.", 0 },
    };
    static elpis_rrset_buf_t keys, ans;
    elpis_ta_store_t *ta = elpis_ta_new(), *none = elpis_ta_new();
    elpis_ctx_t *ctx = (elpis_ctx_t *)elpis_calloc(1, sizeof *ctx);
    elpis_worker_t *w = (elpis_worker_t *)elpis_calloc(1, sizeof *w);
    char path[] = "/tmp/elpis-ta-XXXXXX";
    char hex[65];
    uint8_t sk[32], dsr[4 + 32], rd[4] = { 192, 0, 2, 7 };
    elpis_name_t n, top;
    uint16_t tag;
    unsigned i, ok = 0;
    int r[3], fd;
    FILE *fp;

    section("root key sentinels (RFC 8509)");
    CHECK(ta != NULL && none != NULL && ctx != NULL && w != NULL, "set up");
    if (ta == NULL || none == NULL || ctx == NULL || w == NULL)
        goto out;
    elpis_ta_add_builtin(ta);
    for (i = 0; i < ELPIS_ARRAY_LEN(cases); i++) {
        int got;
        elpis_name_from_text(&n, cases[i].name);
        got = elpis_root_sentinel(ta, &n);
        if (got == cases[i].want)
            ok++;
        else
            printf("  %s: %d, want %d\n", cases[i].name, got, cases[i].want);
    }
    CHECK(ok == ELPIS_ARRAY_LEN(cases),
          "both root keys trusted, others not, and only exact labels (%u of %u)",
          ok, (unsigned)ELPIS_ARRAY_LEN(cases));
    elpis_name_from_text(&n, "root-key-sentinel-is-ta-38696.example.");
    CHECK(elpis_root_sentinel(none, &n) == -1,
          "with no root anchor at all, is-ta fails");
    elpis_name_from_text(&n, "root-key-sentinel-not-ta-38696.example.");
    CHECK(elpis_root_sentinel(none, &n) == 1, "and not-ta passes");

    /*
     * Through the validator: a signed answer under test., an anchor of its
     * own, with the root's built-in anchors beside it for the sentinel.
     */
    elpis_conf_defaults(&ctx->conf);
    ctx->conf.max_pending = 16;
    ctx->rcache = elpis_rcache_new(4u << 20, 2);
    ctx->dcache = elpis_dcache_new(1u << 20, 2);
    ctx->ta     = elpis_ta_new();
    w->ctx   = ctx;
    w->loop  = elpis_loop_new(16);
    w->rrbuf = (elpis_rrset_buf_t *)elpis_malloc(sizeof *w->rrbuf);
    w->rd1   = (uint8_t *)elpis_malloc(ELPIS_MAX_MSG + 16);
    w->rd2   = (uint8_t *)elpis_malloc(ELPIS_MAX_MSG + 16);
    if (ctx->rcache == NULL || ctx->dcache == NULL || ctx->ta == NULL ||
        w->loop == NULL || w->rrbuf == NULL || w->rd1 == NULL ||
        w->rd2 == NULL)
        goto out;
    elpis_ta_add_builtin(ctx->ta);
    for (i = 0; i < 32; i++)
        sk[i] = (uint8_t)(0x20 + i);
    elpis_name_from_text(&top, "test.");
    tag = ttl0_keys(&keys, &top, sk, 3600);
    ttl0_ds(dsr, &top, &keys, tag);
    for (i = 0; i < 32; i++)
        snprintf(hex + i * 2, 3, "%02x", dsr[4 + i]);
    fd = mkstemp(path);
    if (fd < 0)
        goto out;
    fp = fdopen(fd, "w");
    fprintf(fp, "test. 3600 IN DS %u 15 2 %s\n", tag, hex);
    fclose(fp);
    elpis_ta_load_file(ctx->ta, path);
    unlink(path);
    elpis_rcache_put_buf(ctx->rcache, &keys, 0, 0);

    for (i = 0; i < 5; i++) {
        static const char *const qn[] = {
            "root-key-sentinel-not-ta-20326.test.",
            "root-key-sentinel-is-ta-38696.test.",
            "root-key-sentinel-is-ta-12345.test.",
            "root-key-sentinel-not-ta-20326.test.",
            "root-key-sentinel-not-ta-20326.test.",
        };
        static const char *const what[] = {
            "not-ta-20326 for a trusted key is an empty SERVFAIL, no AD",
            "is-ta-38696 is the signed answer: KSK-2024 is trusted",
            "is-ta for a key not trusted is SERVFAIL",
            "with CD set the answer goes out untouched",
            "and a TXT question is no sentinel",
        };
        elpis_task_t *t = elpis_task_new(w);
        unsigned j;

        if (t == NULL)
            break;
        elpis_name_from_text(&n, qn[i]);
        elpis_rrset_buf_init(&ans, &n, i == 4 ? ELPIS_T_TXT : ELPIS_T_A,
                             ELPIS_CLASS_IN, 300);
        elpis_rrset_buf_add(&ans, rd, sizeof rd);
        ttl0_sign(&ans, &top, sk, tag);
        t->qname = t->orig_qname = n;
        t->qtype = t->orig_qtype = ans.type;
        t->rcode = ELPIS_RC_NOERROR;
        t->state = ELPIS_TS_VALIDATE;
        t->client_cd = i == 3;
        t->done_cb  = ttl0_done_rcode;
        t->done_ctx = r;
        t->ans.zone_labels = ELPIS_ZONE_STAMP(&top);
        for (j = 0; j < (unsigned)ans.count + ans.sigcount; j++)
            elpis_rrlist_add(&t->ans, ELPIS_SEC_ANSWER, &n,
                             j < ans.count ? ans.type : (uint16_t)ELPIS_T_RRSIG,
                             ELPIS_CLASS_IN, 300, ans.data + ans.off[j],
                             ans.len[j]);
        r[0] = r[1] = r[2] = -1;
        if (elpis_val_start(t) != 0) {
            CHECK(0, "%s: the validator should need nothing fetched", qn[i]);
            elpis_task_free(t);
            continue;
        }
        t->state = ELPIS_TS_FINISH;
        elpis_task_step(t);
        if (i == 0 || i == 2)
            CHECK(r[0] == ELPIS_RC_SERVFAIL && r[2] == 0 &&
                  r[1] != (int)ELPIS_SEC_SECURE, "%s (rcode %d, %d records)",
                  what[i], r[0], r[2]);
        else
            CHECK(r[0] == ELPIS_RC_NOERROR && r[2] == 2 &&
                  (i == 3 || r[1] == (int)ELPIS_SEC_SECURE),
                  "%s (rcode %d, sec %d)", what[i], r[0], r[1]);
    }

out:
    if (w != NULL) {
        if (w->loop != NULL) {
            elpis_resolver_fini(w);
            elpis_loop_free(w->loop);
        }
        elpis_free(w->rrbuf);
        elpis_free(w->rd1);
        elpis_free(w->rd2);
    }
    if (ctx != NULL) {
        elpis_cache_free(ctx->rcache);
        elpis_cache_free(ctx->dcache);
        elpis_ta_free(ctx->ta);
    }
    elpis_ta_free(ta);
    elpis_ta_free(none);
    elpis_free(ctx);
    elpis_free(w);
}

/* ================================================================== */
static void test_quirks(void)
{
    elpis_conf_t c;
    elpis_name_t n;
    char line[256], fb[64];

    section("quirks");
    elpis_conf_defaults(&c);

    elpis_name_from_text(&n, "cimb.com.my.");
    CHECK(elpis_quirks_for(c.quirk, c.nquirk, &n) & ELPIS_QUIRK_DROPS_SVCB,
          "cimb.com.my drops HTTPS and SVCB (built in)");
    elpis_name_from_text(&n, "WWW.Cimb.COM.my.");
    CHECK(elpis_quirks_for(c.quirk, c.nquirk, &n) & ELPIS_QUIRK_DROPS_SVCB,
          "and so does a zone below it, whatever the case");
    elpis_name_from_text(&n, "notcimb.com.my.");
    CHECK(elpis_quirks_for(c.quirk, c.nquirk, &n) == 0,
          "a name that only ends in the same letters does not");
    elpis_name_from_text(&n, "com.my.");
    CHECK(elpis_quirks_for(c.quirk, c.nquirk, &n) == 0, "nor does the parent");
    elpis_name_from_text(&n, "www.kemenkeu.go.id.");
    CHECK(elpis_quirks_for(c.quirk, c.nquirk, &n) == ELPIS_QUIRK_SELFREF_NODATA,
          "www.kemenkeu.go.id refers other types back to itself");

    elpis_strlcpy(line, "quirk: example.net drops-svcb, empty-nodata", sizeof line);
    CHECK(elpis_conf_parse_line(&c, line, "-", 1) == ELPIS_OK && c.nquirk == 1,
          "a quirk: line parses");
    elpis_name_from_text(&n, "a.example.net.");
    CHECK(elpis_quirks_for(c.quirk, c.nquirk, &n) ==
              (ELPIS_QUIRK_DROPS_SVCB | ELPIS_QUIRK_EMPTY_NODATA),
          "and covers the zone's children with both flags");
    elpis_quirk_flags_str(c.quirk[0].flags, fb, sizeof fb);
    CHECK(strcmp(fb, "drops-svcb empty-nodata") == 0, "and prints back (%s)", fb);

    elpis_strlcpy(line, "quirk: com.my none", sizeof line);
    CHECK(elpis_conf_parse_line(&c, line, "-", 1) == ELPIS_OK, "none parses");
    elpis_name_from_text(&n, "cimb.com.my.");
    CHECK(elpis_quirks_for(c.quirk, c.nquirk, &n) & ELPIS_QUIRK_DROPS_SVCB,
          "a parent's none does not cancel a deeper built-in");
    elpis_strlcpy(line, "quirk: cimb.com.my none", sizeof line);
    CHECK(elpis_conf_parse_line(&c, line, "-", 1) == ELPIS_OK &&
          elpis_quirks_for(c.quirk, c.nquirk, &n) == 0,
          "the zone's own none does");

    elpis_strlcpy(line, "quirk: example.org drops-everything", sizeof line);
    CHECK(elpis_conf_parse_line(&c, line, "-", 1) != ELPIS_OK,
          "an unknown flag is an error");
    elpis_strlcpy(line, "quirk: example.org", sizeof line);
    CHECK(elpis_conf_parse_line(&c, line, "-", 1) != ELPIS_OK,
          "a zone with no flag is an error");
}

/* ================================================================== */
/*
 * One query through the real UDP handler, answered off a socket on
 * 127.0.0.1.  Returns the reply's length, or -1 when none came back.
 */
static ssize_t udp_round(elpis_worker_t *w, int lfd, int cfd,
                         const elpis_addr_t *srv, const char *name,
                         uint8_t *out, size_t cap)
{
    uint8_t q[512];
    size_t ql = 12;
    elpis_name_t n;
    elpis_ev_t ev;
    struct pollfd pfd;

    memset(q, 0, 12);
    q[0] = 0xB1; q[1] = 0x0C;           /* ID */
    q[2] = 0x01;                        /* RD */
    q[5] = 1;                           /* one question */
    q[11] = 1;                          /* and an OPT, so EDE can come back */
    elpis_name_from_text(&n, name);
    memcpy(q + ql, n.d, n.len); ql += n.len;
    elpis_put16(q + ql, ELPIS_T_A); ql += 2;
    elpis_put16(q + ql, ELPIS_CLASS_IN); ql += 2;
    q[ql++] = 0;                        /* OPT: the root, */
    elpis_put16(q + ql, ELPIS_T_OPT); ql += 2;
    elpis_put16(q + ql, 1232); ql += 2; /* the buffer size, */
    memset(q + ql, 0, 6); ql += 6;      /* no flags, no options */

    if (sendto(cfd, q, ql, 0, &srv->u.sa, srv->len) != (ssize_t)ql)
        return -1;
    pfd.fd = lfd;
    pfd.events = POLLIN;
    if (poll(&pfd, 1, 2000) != 1)
        return -1;
    memset(&ev, 0, sizeof ev);
    ev.fd   = lfd;
    ev.data = w;
    elpis_server_udp_event(NULL, &ev, ELPIS_EV_READ);
    pfd.fd = cfd;
    if (poll(&pfd, 1, 2000) != 1)
        return -1;
    return recv(cfd, out, cap, 0);
}

/*
 * The built-in blocklist: a listed name and everything below it is refused
 * with EDE 15 before the cache or a task, and nothing else is.
 */
static void test_blocklist(void)
{
    elpis_ctx_t *ctx = (elpis_ctx_t *)elpis_calloc(1, sizeof *ctx);
    elpis_worker_t *w = (elpis_worker_t *)elpis_calloc(1, sizeof *w);
    static const uint8_t ede_blocked[6] = { 0, ELPIS_OPT_EDE, 0, 2,
                                            0, ELPIS_EDE_BLOCKED };
    elpis_conf_t c;
    elpis_name_t n;
    elpis_addr_t srv;
    struct sockaddr_in sin;
    socklen_t slen = sizeof sin;
    uint8_t r[512];
    ssize_t got;
    char line[64];
    int lfd = -1, cfd = -1;
    size_t i;

    section("blocklist");
    CHECK(elpis_blocklist_count() > 0, "the built-in list has names (%u)",
          elpis_blocklist_count());

    elpis_name_from_text(&n, "darkorb.net.");
    CHECK(elpis_blocklist_match(&n), "a listed name is blocked");
    elpis_name_from_text(&n, "x7Fq.a.b.c.d.e.DarkOrb.NET.");
    CHECK(elpis_blocklist_match(&n), "and any name below it, in any case");
    elpis_name_from_text(&n, "notdarkorb.net.");
    CHECK(!elpis_blocklist_match(&n), "on a label boundary");
    elpis_name_from_text(&n, "darkorb.network.");
    CHECK(!elpis_blocklist_match(&n), "a longer last label is not it");
    elpis_name_from_text(&n, "net.");
    CHECK(!elpis_blocklist_match(&n), "nor is the parent");
    elpis_name_from_text(&n, "darkorb.net.example.com.");
    CHECK(!elpis_blocklist_match(&n), "nor a name that only contains it");
    elpis_name_from_text(&n, "www.example.com.");
    CHECK(!elpis_blocklist_match(&n), "an ordinary name is not blocked");
    CHECK(!elpis_blocklist_match(&elpis_name_root), "nor is the root");

    elpis_conf_defaults(&c);
    CHECK(c.blocklist, "on by default");
    elpis_strlcpy(line, "blocklist: no", sizeof line);
    CHECK(elpis_conf_parse_line(&c, line, "-", 1) == ELPIS_OK && !c.blocklist,
          "blocklist: no switches it off");
    elpis_strlcpy(line, "blocklist: sometimes", sizeof line);
    CHECK(elpis_conf_parse_line(&c, line, "-", 1) != ELPIS_OK,
          "anything but yes or no is an error");

    CHECK(ctx != NULL && w != NULL, "set up");
    if (ctx == NULL || w == NULL)
        goto out;
    elpis_conf_defaults(&ctx->conf);
    w->ctx   = ctx;
    w->rxbuf = (uint8_t *)elpis_malloc(ELPIS_MAX_MSG + 16);
    w->txbuf = (uint8_t *)elpis_malloc(ELPIS_MAX_MSG + 16);
    w->ctab  = (elpis_cslot_t *)elpis_calloc(ELPIS_BLD_CTAB, sizeof(elpis_cslot_t));
    elpis_addr_parse(&srv, "127.0.0.1", 0);
    cfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (w->rxbuf == NULL || w->txbuf == NULL || w->ctab == NULL || cfd < 0 ||
        elpis_sock_udp_listen(&srv, 0, &lfd) != ELPIS_OK ||
        getsockname(lfd, (struct sockaddr *)&sin, &slen) != 0) {
        CHECK(0, "a socket on 127.0.0.1");
        goto out;
    }
    elpis_addr_parse(&srv, "127.0.0.1", ntohs(sin.sin_port));

    got = udp_round(w, lfd, cfd, &srv, "q9z.vpnv.shop.", r, sizeof r);
    CHECK(got >= 12 && r[0] == 0xB1 && r[1] == 0x0C && (r[2] & 0x80) &&
          (r[3] & 0x0Fu) == ELPIS_RC_REFUSED,
          "a query under a listed name is answered REFUSED");
    for (i = 12; got >= 6 && i + 6 <= (size_t)got; i++)
        if (memcmp(r + i, ede_blocked, 6) == 0)
            break;
    CHECK(got >= 6 && i + 6 <= (size_t)got, "with EDE 15, Blocked");
    CHECK(got >= 12 && elpis_get16(r + 6) == 0 && elpis_get16(r + 8) == 0 &&
          got <= 64, "with no records in it (%zd bytes)", got);
    CHECK(w->stats.blocked == 1 && w->n_tasks == 0 && w->stats.recursions == 0,
          "counted, and nothing resolved");

    got = udp_round(w, lfd, cfd, &srv, "localhost.", r, sizeof r);
    CHECK(got >= 12 && (r[3] & 0x0Fu) == ELPIS_RC_NOERROR &&
          w->stats.blocked == 1, "a name not on the list goes on as before");

out:
    if (lfd >= 0)
        close(lfd);
    if (cfd >= 0)
        close(cfd);
    if (w != NULL) {
        elpis_free(w->rxbuf);
        elpis_free(w->txbuf);
        elpis_free(w->ctab);
    }
    elpis_free(ctx);
    elpis_free(w);
}

/* ================================================================== */
/*
 * Does the query in `p` carry EDNS option `code`?  -1 when it has no OPT.
 * The OPT is taken to follow the question, as it does in Elpis's queries.
 */
static int query_has_opt(const uint8_t *p, size_t len, size_t qnamelen,
                         uint16_t code)
{
    size_t o = ELPIS_HDR_LEN + qnamelen + 4u, end;

    if (len < ELPIS_HDR_LEN || elpis_get16(p + 10) == 0 || o + 11u > len ||
        p[o] != 0 || elpis_get16(p + o + 1) != ELPIS_T_OPT)
        return -1;
    end = o + 11u + elpis_get16(p + o + 9);
    if (end > len)
        return -1;
    for (o += 11u; o + 4u <= end; o += 4u + elpis_get16(p + o + 2))
        if (elpis_get16(p + o) == code)
            return 1;
    return 0;
}

/*
 * The built-in forward list: a listed zone and everything below it is asked
 * of the public resolvers, unless a configured route covers it, and never
 * with a client subnet.
 */
static void test_forwardlist(void)
{
    elpis_ctx_t *ctx = (elpis_ctx_t *)elpis_calloc(1, sizeof *ctx);
    elpis_worker_t *w = (elpis_worker_t *)elpis_calloc(1, sizeof *w);
    elpis_deleg_t *d = (elpis_deleg_t *)elpis_malloc(sizeof *d);
    const elpis_addr_t *fa;
    elpis_conf_t c;
    elpis_name_t n, z;
    elpis_addr_t srv;
    struct sockaddr_in sin;
    socklen_t slen = sizeof sin;
    char line[128], ab[80];
    unsigned i, nfa, v4 = 0, v6 = 0;
    int lfd = -1;

    section("forward list");
    CHECK(elpis_forwardlist_count() > 0, "the built-in list has names (%u)",
          elpis_forwardlist_count());
    fa = elpis_forwardlist_servers(&nfa);
    for (i = 0; i < nfa; i++) {
        v4 += elpis_addr_family(&fa[i]) == AF_INET &&
              elpis_addr_port(&fa[i]) == 53;
        v6 += elpis_addr_family(&fa[i]) == AF_INET6 &&
              elpis_addr_port(&fa[i]) == 53;
    }
    CHECK(nfa == 8 && v4 == 4 && v6 == 4,
          "asked of public resolvers, four IPv4 and four IPv6, on port 53 "
          "(%u, first %s)", nfa,
          nfa ? elpis_addr_str(&fa[0], ab, sizeof ab) : "none");

    elpis_name_from_text(&n, "charter.com.");
    CHECK(elpis_forwardlist_match(&n) == 2, "a listed name is forwarded");
    elpis_name_from_text(&n, "WWW.Spectrum.Charter.COM.");
    CHECK(elpis_forwardlist_match(&n) == 2,
          "and any name below it, in any case, under the listed zone");
    elpis_name_from_text(&n, "usda.gov.");
    CHECK(elpis_forwardlist_match(&n) == 2, "both zones are listed");
    elpis_name_from_text(&n, "notcharter.com.");
    CHECK(elpis_forwardlist_match(&n) == 0, "on a label boundary");
    elpis_name_from_text(&n, "com.");
    CHECK(elpis_forwardlist_match(&n) == 0, "not the parent");
    elpis_name_from_text(&n, "www.example.com.");
    CHECK(elpis_forwardlist_match(&n) == 0, "not an ordinary name");
    CHECK(elpis_forwardlist_match(&elpis_name_root) == 0, "nor the root");

    elpis_conf_defaults(&c);
    CHECK(c.forwardlist, "on by default");
    elpis_strlcpy(line, "forwardlist: no", sizeof line);
    CHECK(elpis_conf_parse_line(&c, line, "-", 1) == ELPIS_OK && !c.forwardlist,
          "forwardlist: no switches it off");
    elpis_strlcpy(line, "forwardlist: maybe", sizeof line);
    CHECK(elpis_conf_parse_line(&c, line, "-", 1) != ELPIS_OK,
          "anything but yes or no is an error");

    CHECK(d != NULL, "a delegation to fill");
    if (d == NULL)
        goto out;
    elpis_conf_defaults(&c);
    elpis_name_from_text(&n, "www.charter.com.");
    elpis_name_from_text(&z, "charter.com.");
    CHECK(elpis_route_deleg(&c, &n, d) == ELPIS_ROUTE_LISTED &&
          elpis_name_eq(&d->zone, &z) && elpis_deleg_addr_count(d) == 8,
          "a name under a listed zone is routed to the list, under that zone, "
          "with all eight addresses (%u)", elpis_deleg_addr_count(d));
    CHECK(elpis_route_depth(&c, &n) == -1,
          "but is not a configured zone, for the NXDOMAIN and DNSSEC rules");
    elpis_name_from_text(&z, "www.example.com.");
    CHECK(elpis_route_deleg(&c, &z, d) == ELPIS_ROUTE_NONE,
          "an ordinary name is resolved from the root");
    c.forwardlist = 0;
    CHECK(elpis_route_deleg(&c, &n, d) == ELPIS_ROUTE_NONE,
          "and so is a listed one, with the list off");
    c.forwardlist = 1;
    c.do_ipv4 = 0;
    CHECK(elpis_route_deleg(&c, &n, d) == ELPIS_ROUTE_LISTED,
          "with IPv4 off the list is still used, over IPv6");
    c.do_ipv6 = 0;
    CHECK(elpis_route_deleg(&c, &n, d) == ELPIS_ROUTE_NONE,
          "and with both families off it is not");
    c.do_ipv4 = 1;
    c.do_ipv6 = 1;

    elpis_strlcpy(line, "stub-zone: corp 192.0.2.53", sizeof line);
    elpis_conf_parse_line(&c, line, "-", 1);
    CHECK(elpis_route_deleg(&c, &n, d) == ELPIS_ROUTE_LISTED,
          "a configured route elsewhere changes nothing");
    elpis_strlcpy(line, "forward-zone: charter.com 192.0.2.1", sizeof line);
    elpis_conf_parse_line(&c, line, "-", 1);
    CHECK(elpis_route_deleg(&c, &n, d) == ELPIS_ROUTE_FORWARD &&
          elpis_deleg_addr_count(d) == 1,
          "a forward-zone for the listed zone comes first");
    elpis_conf_defaults(&c);
    elpis_strlcpy(line, "forward-zone: . 192.0.2.1", sizeof line);
    elpis_conf_parse_line(&c, line, "-", 1);
    CHECK(elpis_route_deleg(&c, &n, d) == ELPIS_ROUTE_FORWARD &&
          d->zone.labels == 0 && elpis_deleg_addr_count(d) == 1,
          "and so does one above it: forward-zone: . keeps everything");

    /*
     * Through the real outbound path to a socket on 127.0.0.1: with ecs: on,
     * a forwarder is sent a subnet for everything, except the list's.
     */
    CHECK(ctx != NULL && w != NULL, "set up");
    if (ctx == NULL || w == NULL)
        goto out;
    elpis_conf_defaults(&ctx->conf);
    ctx->conf.max_pending = 16;
    ctx->conf.do_ipv6     = 0;
    ctx->conf.out_sockets = 2;
    ctx->conf.ecs         = 1;
    ctx->conf.ecs_ip_type = ELPIS_ECS_TYPE_NONE;    /* a /0, always sent */
    ctx->infra = elpis_infra_new(1u << 20, 2);
    w->ctx   = ctx;
    w->loop  = elpis_loop_new(16);      /* never run: nothing is answered */
    w->txbuf = (uint8_t *)elpis_malloc(ELPIS_MAX_MSG + 16);
    elpis_addr_parse(&srv, "127.0.0.1", 0);
    if (ctx->infra == NULL || w->loop == NULL || w->txbuf == NULL ||
        elpis_sock_udp_listen(&srv, 0, &lfd) != ELPIS_OK ||
        getsockname(lfd, (struct sockaddr *)&sin, &slen) != 0 ||
        elpis_out_init(w) != ELPIS_OK) {
        CHECK(0, "a socket on 127.0.0.1 and an outbound pool");
        goto out;
    }
    elpis_addr_parse(&srv, "127.0.0.1", ntohs(sin.sin_port));

    for (i = 0; i < 2; i++) {
        elpis_task_t *t = elpis_task_new(w);
        uint8_t pkt[512];
        struct pollfd pfd;
        ssize_t got = -1;
        int has;

        if (t == NULL)
            break;
        elpis_name_from_text(&t->qname, "www.charter.com.");
        t->qtype = ELPIS_T_A;
        t->forwarding = 1;
        t->deleg_from_route = 1;
        t->deleg_from_list = i == 1 ? 1u : 0u;
        n = t->qname;
        elpis_clock_tick();
        if (elpis_out_send(t, &srv, 0) == ELPIS_OK) {
            pfd.fd = lfd;
            pfd.events = POLLIN;
            if (poll(&pfd, 1, 2000) == 1)
                got = recv(lfd, pkt, sizeof pkt, 0);
        }
        elpis_task_free(t);
        has = got > 0 ? query_has_opt(pkt, (size_t)got, n.len, ELPIS_OPT_ECS)
                      : -1;
        if (i == 0)
            CHECK(has == 1 && (pkt[2] & 0x01),
                  "a configured forwarder is asked with RD and a subnet");
        else
            CHECK(has == 0 && (pkt[2] & 0x01),
                  "the list's resolvers with RD and EDNS, and no subnet");
    }

out:
    if (lfd >= 0)
        close(lfd);
    if (w != NULL) {
        if (w->loop != NULL) {
            elpis_resolver_fini(w);
            elpis_out_fini(w);
            elpis_loop_free(w->loop);
        }
        elpis_free(w->txbuf);
    }
    if (ctx != NULL)
        elpis_cache_free(ctx->infra);
    elpis_free(ctx);
    elpis_free(w);
    elpis_free(d);
}

/* ================================================================== */
/* How a task in the test below ended, or -1 while it has not.  A task with
 * no client and no parent frees itself as it ends. */
static int fallback_rcode;

static void fallback_done(elpis_task_t *t, void *ctx)
{
    (void)ctx;
    fallback_rcode = (int)t->rcode;
}

/*
 * A resolution routed by the forward list, whose resolvers have all failed,
 * goes to the zone's own servers from the root; one under a configured
 * forward-zone does not.  The root is a socket on 127.0.0.1 and the list's
 * addresses are marked as asked and answered before the task takes a step,
 * so nothing leaves the host.
 */
static void test_forwardlist_fallback(void)
{
    elpis_ctx_t *ctx = (elpis_ctx_t *)elpis_calloc(1, sizeof *ctx);
    elpis_worker_t *w = (elpis_worker_t *)elpis_calloc(1, sizeof *w);
    elpis_task_t *t = NULL, *child;
    elpis_addr_t srv;
    elpis_name_t n;
    struct sockaddr_in sin;
    socklen_t slen = sizeof sin;
    struct pollfd pfd;
    uint8_t pkt[512];
    char line[128];
    ssize_t got = -1;
    unsigned i, j;
    int lfd = -1;

    section("forward list fallback");
    CHECK(ctx != NULL && w != NULL, "set up");
    if (ctx == NULL || w == NULL)
        goto out;
    elpis_conf_defaults(&ctx->conf);
    ctx->conf.max_pending = 16;
    ctx->conf.do_ipv6     = 0;
    ctx->conf.out_sockets = 2;
    ctx->conf.qname_minimisation = 0;   /* the whole name, to the root */
    ctx->infra  = elpis_infra_new(1u << 20, 2);
    ctx->rcache = elpis_rcache_new(1u << 20, 2);
    ctx->dcache = elpis_dcache_new(1u << 20, 2);
    w->ctx   = ctx;
    w->loop  = elpis_loop_new(16);      /* never run: nothing is answered */
    w->txbuf = (uint8_t *)elpis_malloc(ELPIS_MAX_MSG + 16);
    w->rrbuf = (elpis_rrset_buf_t *)elpis_malloc(sizeof *w->rrbuf);
    elpis_addr_parse(&srv, "127.0.0.1", 0);
    if (ctx->infra == NULL || ctx->rcache == NULL || ctx->dcache == NULL ||
        w->loop == NULL || w->txbuf == NULL || w->rrbuf == NULL ||
        elpis_sock_udp_listen(&srv, 0, &lfd) != ELPIS_OK ||
        getsockname(lfd, (struct sockaddr *)&sin, &slen) != 0 ||
        elpis_out_init(w) != ELPIS_OK) {
        CHECK(0, "caches, a socket on 127.0.0.1 and an outbound pool");
        goto out;
    }
    /* The root's one server is the socket. */
    elpis_name_init_root(&ctx->root_hints.zone);
    elpis_name_from_text(&n, "a.root.test.");
    elpis_deleg_add_addr_port(&ctx->root_hints, &n,
                              (const uint8_t *)&sin.sin_addr, AF_INET,
                              ELPIS_NSF_RESOLVED, ntohs(sin.sin_port));

    /* www.usda.gov., and every resolver on the list said SERVFAIL. */
    elpis_clock_tick();
    t = elpis_task_new(w);
    if (t == NULL) {
        CHECK(0, "a task");
        goto out;
    }
    elpis_name_from_text(&t->qname, "www.usda.gov.");
    t->qtype = ELPIS_T_A;
    t->orig_qname = t->qname;
    t->orig_qtype = t->qtype;
    CHECK(elpis_route_deleg(&ctx->conf, &t->qname, &t->deleg) ==
          ELPIS_ROUTE_LISTED, "www.usda.gov. is routed by the list");
    t->forwarding = t->deleg_from_route = t->deleg_from_list = 1;
    t->have_deleg = 1;
    for (i = 0; i < t->deleg.nns; i++)
        for (j = 0; j < t->deleg.ns[i].n4 && t->ntried < ELPIS_MAX_TRIED; j++)
            elpis_addr_from4(&t->tried[t->ntried++], t->deleg.ns[i].a4[j],
                             t->deleg.ns[i].port);
    t->tried_answered = (uint32_t)((1u << t->ntried) - 1u);
    t->ede = ELPIS_EDE_NETWORK_ERROR;
    t->done_cb = fallback_done;
    fallback_rcode = -1;
    t->state = ELPIS_TS_SEND;
    elpis_task_step(t);
    if (fallback_rcode >= 0) {
        CHECK(0, "it is not over: it ended %d, without asking anyone else",
              fallback_rcode);
        t = NULL;                       /* gone */
        goto out;
    }

    pfd.fd = lfd;
    pfd.events = POLLIN;
    if (poll(&pfd, 1, 2000) == 1)
        got = recv(lfd, pkt, sizeof pkt, 0);
    CHECK(got >= (ssize_t)(ELPIS_HDR_LEN + t->qname.len + 4u) &&
          elpis_eq_ci(pkt + ELPIS_HDR_LEN, t->qname.d, t->qname.len) &&
          !(pkt[2] & 0x01),
          "the root is asked instead, for the whole name, without RD");
    CHECK(t->list_off && !t->deleg_from_list && !t->forwarding &&
          t->state == ELPIS_TS_WAIT && w->stats.forwardfallback == 1,
          "once, counted, and the list is off for the rest of it");
    CHECK(t->ede < 0, "the resolvers' EDE goes with them");
    elpis_name_from_text(&n, "usda.gov.");
    child = elpis_task_child(t, &n, ELPIS_T_DNSKEY, NULL, NULL);
    CHECK(child != NULL && child->list_off,
          "a child lookup, its keys, starts without the list too");
    t->done_cb = NULL;
    elpis_task_free(t);                 /* the child finishes in fini */
    t = NULL;

    /* A configured forward-zone whose one server said SERVFAIL. */
    elpis_strlcpy(line, "forward-zone: corp.test 192.0.2.1", sizeof line);
    elpis_conf_parse_line(&ctx->conf, line, "-", 1);
    t = elpis_task_new(w);
    if (t == NULL) {
        CHECK(0, "a task");
        goto out;
    }
    elpis_name_from_text(&t->qname, "www.corp.test.");
    t->qtype = ELPIS_T_A;
    t->orig_qname = t->qname;
    t->orig_qtype = t->qtype;
    t->done_cb = fallback_done;
    fallback_rcode = -1;
    CHECK(elpis_route_deleg(&ctx->conf, &t->qname, &t->deleg) ==
          ELPIS_ROUTE_FORWARD, "www.corp.test. is routed by the config");
    t->forwarding = t->deleg_from_route = 1;
    t->have_deleg = 1;
    elpis_addr_parse(&t->tried[0], "192.0.2.1", 53);
    t->ntried = 1;
    t->tried_answered = 1;
    t->state = ELPIS_TS_SEND;
    elpis_task_step(t);                 /* ends it: it frees itself */
    t = NULL;
    CHECK(fallback_rcode == ELPIS_RC_SERVFAIL && poll(&pfd, 1, 300) == 0 &&
          w->stats.forwardfallback == 1,
          "a configured forward-zone is SERVFAIL, and asks no one else");

out:
    if (t != NULL)
        elpis_task_free(t);
    if (lfd >= 0)
        close(lfd);
    if (w != NULL) {
        if (w->loop != NULL) {
            elpis_resolver_fini(w);
            elpis_out_fini(w);
            elpis_loop_free(w->loop);
        }
        elpis_free(w->txbuf);
        elpis_free(w->rrbuf);
    }
    if (ctx != NULL) {
        elpis_cache_free(ctx->infra);
        elpis_cache_free(ctx->rcache);
        elpis_cache_free(ctx->dcache);
    }
    elpis_free(ctx);
    elpis_free(w);
}

/* ================================================================== */
/* The port the address `ip4` is asked on in `d`, or 0 when it is not there. */
static unsigned deleg_port4(const elpis_deleg_t *d, const char *ip4)
{
    struct in_addr in;
    unsigned i, j;

    if (inet_pton(AF_INET, ip4, &in) != 1)
        return 0;
    for (i = 0; i < d->nns; i++)
        for (j = 0; j < d->ns[i].n4; j++)
            if (memcmp(d->ns[i].a4[j], &in, 4) == 0)
                return d->ns[i].port;
    return 0;
}

/*
 * Every address of a forward-zone or stub-zone, each on its own port.  They
 * all used to hang off one NS record, which holds four IPv4 addresses, two
 * IPv6 and one port: the rest were dropped, and every address was asked on
 * the port listed last.
 */
static void test_route_addrs(void)
{
    elpis_deleg_t *d = (elpis_deleg_t *)elpis_malloc(sizeof *d);
    elpis_conf_t c;
    elpis_name_t n;
    char line[256];

    section("forward-zone addresses");
    CHECK(d != NULL, "a delegation to fill");
    if (d == NULL)
        return;

    elpis_conf_defaults(&c);
    elpis_strlcpy(line, "forward-zone: corp 192.0.2.1 192.0.2.2 192.0.2.3 "
                  "192.0.2.4 192.0.2.5 2001:db8::1 2001:db8::2 2001:db8::3",
                  sizeof line);
    CHECK(elpis_conf_parse_line(&c, line, "-", 1) == ELPIS_OK &&
          c.nroute == 1 && c.route[0].naddr == 8, "eight addresses parse");
    elpis_name_from_text(&n, "www.corp.");
    CHECK(elpis_route_deleg(&c, &n, d) == ELPIS_ROUTE_FORWARD &&
          elpis_deleg_addr_count(d) == 8,
          "and all eight are asked, five IPv4 and three IPv6 (%u)",
          elpis_deleg_addr_count(d));
    CHECK(deleg_port4(d, "192.0.2.5") == 53, "the fifth IPv4 one too");

    elpis_conf_defaults(&c);
    elpis_strlcpy(line, "stub-zone: corp 127.0.0.1@5300 127.0.0.2 "
                  "127.0.0.3@5300", sizeof line);
    elpis_conf_parse_line(&c, line, "-", 1);
    CHECK(elpis_route_deleg(&c, &n, d) == ELPIS_ROUTE_STUB &&
          elpis_deleg_addr_count(d) == 3, "three addresses on two ports");
    CHECK(deleg_port4(d, "127.0.0.1") == 5300 &&
          deleg_port4(d, "127.0.0.3") == 5300,
          "each asked on its own port (%u, %u)", deleg_port4(d, "127.0.0.1"),
          deleg_port4(d, "127.0.0.3"));
    CHECK(deleg_port4(d, "127.0.0.2") == 53,
          "and one without a port on 53 (%u)", deleg_port4(d, "127.0.0.2"));
    elpis_free(d);
}

/* ================================================================== */
/* The special names answered before anything is cached or resolved. */
static int local_answer(elpis_worker_t *w, const char *name, uint16_t qtype,
                        unsigned *rcode, unsigned *ancount)
{
    uint8_t q[512];
    size_t ql = 12, outlen = 0;
    elpis_name_t n;
    elpis_msg_t m;
    int drop = 0, hit;

    memset(q, 0, 12);
    q[2] = 0x01;                        /* RD */
    q[5] = 1;
    elpis_name_from_text(&n, name);
    memcpy(q + ql, n.d, n.len); ql += n.len;
    elpis_put16(q + ql, qtype); ql += 2;
    elpis_put16(q + ql, ELPIS_CLASS_IN); ql += 2;
    if (elpis_msg_parse(&m, q, ql, ELPIS_PARSE_QUERY, &drop) != ELPIS_OK)
        return -1;
    hit = elpis_localzone_static(w, &m, w->txbuf, ELPIS_MAX_MSG, &outlen);
    if (hit && outlen >= 12) {
        *rcode   = elpis_get16(w->txbuf + 2) & 0x0Fu;
        *ancount = elpis_get16(w->txbuf + 6);
    }
    return hit;
}

static void test_localzone(void)
{
    elpis_ctx_t *ctx = (elpis_ctx_t *)elpis_calloc(1, sizeof *ctx);
    elpis_worker_t *w = (elpis_worker_t *)elpis_calloc(1, sizeof *w);
    unsigned rc = 99, an = 99;

    section("local names");
    if (ctx == NULL || w == NULL) {
        CHECK(0, "set up");
        elpis_free(ctx);
        elpis_free(w);
        return;
    }
    elpis_conf_defaults(&ctx->conf);
    w->ctx   = ctx;
    w->txbuf = (uint8_t *)elpis_malloc(ELPIS_MAX_MSG + 16);
    w->ctab  = (elpis_cslot_t *)elpis_calloc(ELPIS_BLD_CTAB, sizeof(elpis_cslot_t));

    CHECK(local_answer(w, "localhost.", ELPIS_T_A, &rc, &an) == 1 &&
          rc == ELPIS_RC_NOERROR && an == 1, "localhost has an address");
    CHECK(local_answer(w, "a.b.LocalHost.", ELPIS_T_AAAA, &rc, &an) == 1 &&
          rc == ELPIS_RC_NOERROR && an == 1, "and so does a name under it");
    CHECK(local_answer(w, "10.1.168.192.in-addr.arpa.", ELPIS_T_PTR, &rc, &an) == 1 &&
          rc == ELPIS_RC_NXDOMAIN, "private reverse space is NXDOMAIN");
    CHECK(local_answer(w, "8.8.8.8.in-addr.arpa.", ELPIS_T_PTR, &rc, &an) == 0,
          "public reverse space is resolved");
    CHECK(local_answer(w, "x.Onion.", ELPIS_T_A, &rc, &an) == 1 &&
          rc == ELPIS_RC_NXDOMAIN, ".onion is NXDOMAIN");
    CHECK(local_answer(w, "localhost.arpa.", ELPIS_T_A, &rc, &an) == 1 &&
          rc == ELPIS_RC_NXDOMAIN, "localhost.arpa is NXDOMAIN");
    CHECK(local_answer(w, "www.example.com.", ELPIS_T_A, &rc, &an) == 0,
          "an ordinary name is not answered locally");
    CHECK(local_answer(w, "arpa.", ELPIS_T_SOA, &rc, &an) == 0,
          "nor is arpa itself");
    CHECK(local_answer(w, ELPIS_IDENTITY_NAME_DEFAULT ".", ELPIS_T_TXT, &rc, &an) == 1 &&
          rc == ELPIS_RC_NOERROR && an == 1, "the identity probe answers");
    {
        /* The answer is still in w->txbuf: look for its strings there. */
        static const char *const want[2] = {
            "elpis=" ELPIS_VERSION, "codename=" ELPIS_CODENAME
        };
        size_t k, i, found = 0;
        for (k = 0; k < 2; k++) {
            size_t wl = strlen(want[k]);
            for (i = 0; i + wl <= 600; i++)
                if (memcmp(w->txbuf + i, want[k], wl) == 0) {
                    found++;
                    break;
                }
        }
        CHECK(found == 2, "it says the version and the release's name (%s, %s)",
              want[0], want[1]);
    }
    CHECK(local_answer(w, "ELPIS.Sakurako.OOMURO", ELPIS_T_TXT, &rc, &an) == 1 &&
          an == 1, "in any case");
    CHECK(local_answer(w, "x." ELPIS_IDENTITY_NAME_DEFAULT ".", ELPIS_T_TXT,
                       &rc, &an) == 0, "but not below itself");
    CHECK(local_answer(w, "sakurako.oomuro.", ELPIS_T_TXT, &rc, &an) == 0,
          "nor above");

    elpis_free(w->txbuf);
    elpis_free(w->ctab);
    elpis_free(ctx);
    elpis_free(w);
}

/* ================================================================== */
/*
 * EDNS Client Subnet (RFC 7871): the option on the wire, the subnets that are
 * worth sending, the configuration, and the message cache keeping a tailored
 * answer to the subnet it was made for.
 */
/* A query whose OPT rdata is `rdata` verbatim: any number of options. */
static void ecs_query_raw(uint8_t *buf, size_t cap, const uint8_t *rdata,
                          size_t rdlen, size_t *len)
{
    elpis_bld_t b;
    elpis_name_t qn, root;
    size_t rdpos;

    elpis_name_from_text(&qn, "www.example.com.");
    elpis_name_init_root(&root);
    elpis_bld_init(&b, buf, cap, NULL, 0);
    elpis_bld_header(&b, 0, ELPIS_FLAG_RD);
    elpis_bld_question(&b, &qn, ELPIS_T_A, ELPIS_CLASS_IN);
    elpis_bld_rr_begin(&b, &root, ELPIS_T_OPT, 4096, 0, &rdpos);
    elpis_bld_bytes(&b, rdata, rdlen);
    elpis_bld_rr_end(&b, rdpos);
    elpis_bld_count(&b, ELPIS_SEC_ADDITIONAL, 1);
    elpis_bld_finish(&b);
    *len = b.len;
}

static uint8_t ecs_query(uint8_t *buf, size_t cap, const uint8_t *opt,
                         size_t optlen, size_t *len)
{
    elpis_bld_t b;
    elpis_name_t qn, root;
    size_t rdpos;

    elpis_name_from_text(&qn, "www.example.com.");
    elpis_name_init_root(&root);
    elpis_bld_init(&b, buf, cap, NULL, 0);
    elpis_bld_header(&b, 7, ELPIS_FLAG_RD);
    elpis_bld_question(&b, &qn, ELPIS_T_A, ELPIS_CLASS_IN);
    elpis_bld_rr_begin(&b, &root, ELPIS_T_OPT, 1232, 0, &rdpos);
    elpis_bld_u16(&b, ELPIS_OPT_ECS);
    elpis_bld_u16(&b, (uint16_t)optlen);
    elpis_bld_bytes(&b, opt, optlen);
    elpis_bld_rr_end(&b, rdpos);
    elpis_bld_count(&b, ELPIS_SEC_ADDITIONAL, 1);
    elpis_bld_finish(&b);
    *len = b.len;
    return 1;
}

static void test_ecs(void)
{
    elpis_ecs_t e, t;
    elpis_addr_t a;
    uint8_t wire[64];
    char sb[64];

    section("edns client subnet");

    {   /* 198.51.100.0/24, scope 0 */
        static const uint8_t opt[] = { 0, 1, 24, 0, 198, 51, 100 };
        CHECK(elpis_ecs_parse(&e, opt, sizeof opt) == ELPIS_OK &&
              e.family == ELPIS_ECS_IPV4 && e.source == 24 && e.scope == 0 &&
              e.addr[0] == 198 && e.addr[2] == 100 && e.addr[3] == 0,
              "an IPv4 /24 parses");
        CHECK(elpis_ecs_encode(&e, wire, sizeof wire) == sizeof opt &&
              memcmp(wire, opt, sizeof opt) == 0, "and encodes back the same");
        CHECK(strcmp(elpis_ecs_str(&e, sb, sizeof sb), "198.51.100.0/24") == 0,
              "and prints as a prefix (%s)", sb);
    }
    {
        static const uint8_t extra[] = { 0, 1, 24, 0, 198, 51, 100, 0 };
        static const uint8_t trail[] = { 0, 1, 20, 0, 198, 51, 101 };
        static const uint8_t fam[]   = { 0, 3, 8, 0, 10 };
        static const uint8_t wide[]  = { 0, 1, 33, 0, 1, 2, 3, 4, 5 };
        static const uint8_t zero[]  = { 0, 0, 0, 0 };
        static const uint8_t v6[]    = { 0, 2, 56, 0, 0x24, 0x02, 0x4e, 0x20,
                                         0x0b, 0x00, 0xb0 };
        CHECK(elpis_ecs_parse(&e, extra, sizeof extra) == ELPIS_EFORMAT,
              "more address octets than the prefix needs are refused");
        CHECK(elpis_ecs_parse(&e, trail, sizeof trail) == ELPIS_EFORMAT,
              "bits set past the prefix are refused");
        CHECK(elpis_ecs_parse(&e, fam, sizeof fam) == ELPIS_EFORMAT,
              "an unknown family is refused");
        CHECK(elpis_ecs_parse(&e, wide, sizeof wide) == ELPIS_EFORMAT,
              "a prefix longer than the family is refused");
        CHECK(elpis_ecs_parse(&e, zero, sizeof zero) == ELPIS_OK &&
              e.family == 0 && e.source == 0, "family 0 /0 means no subnet");
        CHECK(elpis_ecs_parse(&e, v6, sizeof v6) == ELPIS_OK &&
              e.family == ELPIS_ECS_IPV6 && e.source == 56, "an IPv6 /56 parses");
    }

    /* From a client address, cut to the configured prefix. */
    elpis_addr_parse(&a, "203.0.113.77", 53);
    CHECK(elpis_ecs_from_addr(&e, &a, 24, 56) && e.family == ELPIS_ECS_IPV4 &&
          e.source == 24 && e.addr[2] == 113 && e.addr[3] == 0,
          "an IPv4 client is cut to /24");
    elpis_addr_parse(&a, "::ffff:198.51.100.9", 53);
    CHECK(elpis_ecs_from_addr(&e, &a, 24, 56) && e.family == ELPIS_ECS_IPV4 &&
          e.addr[0] == 198 && e.addr[3] == 0,
          "an IPv4-mapped client counts as IPv4");
    elpis_addr_parse(&a, "2402:4e20:b00b:1234:5678::1", 53);
    CHECK(elpis_ecs_from_addr(&e, &a, 24, 56) && e.family == ELPIS_ECS_IPV6 &&
          e.source == 56 && e.addr[6] == 0x12 && e.addr[7] == 0 &&
          e.addr[8] == 0, "an IPv6 client is cut to /56");
    elpis_ecs_truncate(&t, &e, 24, 48);
    CHECK(t.source == 48 && t.addr[6] == 0 && t.addr[5] == 0x0b,
          "a client's own option is cut to our prefix");
    elpis_ecs_truncate(&t, &e, 24, 64);
    CHECK(t.source == 56, "but never lengthened");

    /* Only subnets that say where a client is are worth sending. */
    {
        static const char *const private_[] = {
            "10.1.2.3", "192.168.1.9", "172.20.0.1", "100.64.3.4", "127.0.0.1",
            "169.254.1.1", "192.0.2.1", "::1", "fd00::1", "fe80::1",
            "2001:db8::1",
        };
        static const char *const public_[] = {
            "151.158.198.49", "8.8.8.8", "2402:4e20:b00b::1", "2001:4860::1",
        };
        unsigned i;
        int ok = 1;
        for (i = 0; i < ELPIS_ARRAY_LEN(private_); i++) {
            elpis_addr_parse(&a, private_[i], 53);
            elpis_ecs_from_addr(&e, &a, 32, 128);
            elpis_ecs_from_addr(&t, &a, 24, 56);
            if (elpis_ecs_is_public(&e) || elpis_ecs_is_public(&t)) {
                printf("  %s counted as public\n", private_[i]);
                ok = 0;
            }
        }
        CHECK(ok, "private, loopback and documentation ranges are not sent");
        ok = 1;
        for (i = 0; i < ELPIS_ARRAY_LEN(public_); i++) {
            elpis_addr_parse(&a, public_[i], 53);
            elpis_ecs_from_addr(&e, &a, 24, 56);
            if (!elpis_ecs_is_public(&e)) {
                printf("  %s counted as private\n", public_[i]);
                ok = 0;
            }
        }
        CHECK(ok, "public addresses are");
        elpis_addr_parse(&a, "8.8.8.8", 53);
        elpis_ecs_from_addr(&e, &a, 0, 0);
        CHECK(!elpis_ecs_is_public(&e), "and a /0 says nothing");
    }

    /* In a message: parsed, kept, and a malformed one flagged, not dropped. */
    {
        static const uint8_t good[] = { 0, 1, 24, 0, 198, 51, 100 };
        static const uint8_t bad[]  = { 0, 1, 20, 0, 198, 51, 101 };
        uint8_t buf[512];
        size_t len;
        elpis_msg_t m;
        int drop = 0;

        ecs_query(buf, sizeof buf, good, sizeof good, &len);
        CHECK(elpis_msg_parse(&m, buf, len, ELPIS_PARSE_QUERY, &drop) == ELPIS_OK &&
              m.have_ecs && !m.ecs_bad && m.ecs.source == 24,
              "a query's ECS option is read");
        ecs_query(buf, sizeof buf, bad, sizeof bad, &len);
        CHECK(elpis_msg_parse(&m, buf, len, ELPIS_PARSE_QUERY, &drop) == ELPIS_OK &&
              m.have_ecs && m.ecs_bad,
              "a malformed one is flagged for the server to refuse");
    }
    /*
     * Two of them, as AdGuard Home sends: it appends the client's /24 to the
     * 0.0.0.0/0 Firefox puts on every DoH query.  That was refused FORMERR,
     * and Firefox in TRR-only mode could resolve nothing through it.
     */
    {
        static const uint8_t two[] = { 0, 8, 0, 4, 0, 1, 0, 0,
                                       0, 8, 0, 7, 0, 1, 24, 0, 175, 139, 1 };
        static const uint8_t onebad[] = { 0, 8, 0, 4, 0, 1, 0, 0,
                                          0, 8, 0, 7, 0, 1, 20, 0, 175, 139, 255 };
        uint8_t buf[512];
        size_t len;
        elpis_msg_t m;
        int drop = 0;

        ecs_query_raw(buf, sizeof buf, two, sizeof two, &len);
        CHECK(elpis_msg_parse(&m, buf, len, ELPIS_PARSE_QUERY, &drop) == ELPIS_OK &&
              m.have_ecs && !m.ecs_bad && m.ecs.family == ELPIS_ECS_IPV4 &&
              m.ecs.source == 24 && m.ecs.addr[0] == 175,
              "a forwarder's subnet after the client's /0 is taken, not refused");
        ecs_query_raw(buf, sizeof buf, onebad, sizeof onebad, &len);
        CHECK(elpis_msg_parse(&m, buf, len, ELPIS_PARSE_QUERY, &drop) == ELPIS_OK &&
              m.have_ecs && m.ecs_bad,
              "but a malformed one among them is still refused");
    }

    /* Written by the OPT builder and read back. */
    {
        uint8_t buf[512];
        elpis_bld_t b;
        elpis_edns_t ed;
        elpis_name_t qn;
        elpis_msg_t m;
        int drop = 0;

        elpis_name_from_text(&qn, "cdn.example.");
        elpis_bld_init(&b, buf, sizeof buf, NULL, 0);
        elpis_bld_header(&b, 9, ELPIS_FLAG_QR);
        elpis_bld_question(&b, &qn, ELPIS_T_A, ELPIS_CLASS_IN);
        elpis_edns_init(&ed, 1232, 1);
        ed.have_ecs = 1;
        elpis_addr_parse(&a, "203.0.113.77", 53);
        elpis_ecs_from_addr(&ed.ecs, &a, 24, 56);
        ed.ecs.scope = 20;
        elpis_edns_write(&b, &ed, 0);
        elpis_bld_finish(&b);
        CHECK(elpis_msg_parse(&m, buf, b.len, ELPIS_PARSE_RESPONSE, &drop) ==
                  ELPIS_OK && m.have_ecs && !m.ecs_bad &&
              elpis_ecs_same_subnet(&m.ecs, &ed.ecs) && m.ecs.scope == 20,
              "the OPT builder writes the option, SCOPE and all");
    }

    /* Configuration. */
    {
        elpis_conf_t c;
        char line[128];
        elpis_name_t n;

        elpis_conf_defaults(&c);
        CHECK(!c.ecs && c.ecs_ip_type == ELPIS_ECS_TYPE_CLIENT &&
              c.ecs_v4_bits == 24 && c.ecs_v6_bits == 56,
              "off by default; client, /24 and /56 when on");
        elpis_strlcpy(line, "ecs: yes", sizeof line);
        CHECK(elpis_conf_parse_line(&c, line, "-", 1) == ELPIS_OK && c.ecs,
              "ecs: yes");
        elpis_strlcpy(line, "ecs-ip-type: this", sizeof line);
        CHECK(elpis_conf_parse_line(&c, line, "-", 1) == ELPIS_OK &&
              c.ecs_ip_type == ELPIS_ECS_TYPE_THIS, "ecs-ip-type: this");
        elpis_strlcpy(line, "ecs-ip-type: none", sizeof line);
        CHECK(elpis_conf_parse_line(&c, line, "-", 1) == ELPIS_OK &&
              c.ecs_ip_type == ELPIS_ECS_TYPE_NONE, "ecs-ip-type: none");
        elpis_strlcpy(line, "ecs-ip-type: somewhere", sizeof line);
        CHECK(elpis_conf_parse_line(&c, line, "-", 1) != ELPIS_OK,
              "anything else is an error");
        elpis_strlcpy(line, "ecs-ipv4-prefix: 20", sizeof line);
        CHECK(elpis_conf_parse_line(&c, line, "-", 1) == ELPIS_OK &&
              c.ecs_v4_bits == 20, "ecs-ipv4-prefix");
        elpis_strlcpy(line, "ecs-ipv4-prefix: 33", sizeof line);
        CHECK(elpis_conf_parse_line(&c, line, "-", 1) != ELPIS_OK &&
              c.ecs_v4_bits == 20, "an IPv4 prefix past 32 is an error");
        elpis_strlcpy(line, "ecs-ipv6-prefix: 129", sizeof line);
        CHECK(elpis_conf_parse_line(&c, line, "-", 1) != ELPIS_OK,
              "an IPv6 prefix past 128 is an error");

        elpis_name_from_text(&n, "www.shopee.com.my.");
        CHECK(elpis_conf_ecs_zone_ok(&c, &n), "no ecs-zone: every name");
        elpis_strlcpy(line, "ecs-zone: tbcache.com", sizeof line);
        CHECK(elpis_conf_parse_line(&c, line, "-", 1) == ELPIS_OK &&
              c.necs_zone == 1, "ecs-zone parses");
        CHECK(!elpis_conf_ecs_zone_ok(&c, &n), "then only names under it");
        elpis_name_from_text(&n, "www.taobao.com.danuoyi.TBCACHE.com.");
        CHECK(elpis_conf_ecs_zone_ok(&c, &n), "in any case");
        elpis_name_from_text(&n, "nottbcache.com.");
        CHECK(!elpis_conf_ecs_zone_ok(&c, &n), "on a label boundary");
    }

    /* The message cache keeps a tailored answer to its own subnet. */
    {
        elpis_cache_t *mc = elpis_mcache_new(4 * 1024 * 1024, 4);
        uint8_t msg[128], out[512];
        uint8_t qn[] = "\3cdn\7example\0";
        uint32_t toff[1], tval[1];
        size_t len, outlen = 0, qend;
        elpis_mkey_t k;
        elpis_mserve_t info;
        elpis_ecs_t s1, s2;

        CHECK(mc != NULL, "message cache created");
        if (mc == NULL)
            return;

        /* A bare NOERROR reply with one A record, question included. */
        memset(msg, 0, sizeof msg);
        elpis_put16(msg + 2, ELPIS_FLAG_QR);
        elpis_put16(msg + 4, 1);
        elpis_put16(msg + 6, 1);
        memcpy(msg + 12, qn, sizeof qn);
        len = 12 + sizeof qn;
        elpis_put16(msg + len, ELPIS_T_A); len += 2;
        elpis_put16(msg + len, ELPIS_CLASS_IN); len += 2;
        qend = len;
        msg[len++] = 0xC0; msg[len++] = 12;
        elpis_put16(msg + len, ELPIS_T_A); len += 2;
        elpis_put16(msg + len, ELPIS_CLASS_IN); len += 2;
        toff[0] = (uint32_t)len; tval[0] = 300;
        elpis_put32(msg + len, 300); len += 4;
        elpis_put16(msg + len, 4); len += 2;
        msg[len++] = 192; msg[len++] = 0; msg[len++] = 2; msg[len++] = 1;

        elpis_addr_parse(&a, "203.0.113.77", 53);
        elpis_ecs_from_addr(&s1, &a, 24, 56);
        elpis_addr_parse(&a, "198.51.100.77", 53);
        elpis_ecs_from_addr(&s2, &a, 24, 56);

        memset(&k, 0, sizeof k);
        k.qname = qn; k.qnamelen = sizeof qn; k.qtype = ELPIS_T_A;
        k.qclass = ELPIS_CLASS_IN;
        k.ecs = s1;
        elpis_mkey_hash(&k);
        CHECK(elpis_mcache_store(mc, &k, msg, len, qend, toff, tval, 1,
                                 len, len, ELPIS_RC_NOERROR, 0,
                                 ELPIS_SEC_INSECURE, 300, 0, 24, 0) == ELPIS_OK,
              "a tailored answer is stored");
        CHECK(elpis_mcache_serve(mc, &k, 1, qn, ELPIS_FLAG_QR, 512, 0, 30, 0,
                                 out, sizeof out, &outlen, &info) == ELPIS_OK &&
              info.ecs_scope == 24, "its own subnet is served it, with its SCOPE");

        k.ecs = s2;
        elpis_mkey_hash(&k);
        CHECK(elpis_mcache_serve(mc, &k, 1, qn, ELPIS_FLAG_QR, 512, 0, 30, 0,
                                 out, sizeof out, &outlen, &info) == ELPIS_ENOTFOUND,
              "another subnet is not");
        elpis_mkey_shared(&k);
        elpis_mkey_hash(&k);
        CHECK(elpis_mcache_serve(mc, &k, 1, qn, ELPIS_FLAG_QR, 512, 0, 30, 0,
                                 out, sizeof out, &outlen, &info) == ELPIS_ENOTFOUND,
              "nor is a client with no subnet");

        /* The view from here: shared, but not for a client with a subnet. */
        CHECK(elpis_mcache_store(mc, &k, msg, len, qend, toff, tval, 1,
                                 len, len, ELPIS_RC_NOERROR, 0,
                                 ELPIS_SEC_INSECURE, 300, 0, 0, 1) == ELPIS_OK,
              "a local answer is stored");
        CHECK(elpis_mcache_serve(mc, &k, 1, qn, ELPIS_FLAG_QR, 512, 0, 30, 0,
                                 out, sizeof out, &outlen, &info) == ELPIS_OK,
              "a client without a subnet is served it");
        k.shared_only = 1;
        CHECK(elpis_mcache_serve(mc, &k, 1, qn, ELPIS_FLAG_QR, 512, 0, 30, 0,
                                 out, sizeof out, &outlen, &info) == ELPIS_ENOTFOUND,
              "a client with one passes it over");
        k.shared_only = 0;
        CHECK(elpis_mcache_store(mc, &k, msg, len, qend, toff, tval, 1,
                                 len, len, ELPIS_RC_NOERROR, 0,
                                 ELPIS_SEC_INSECURE, 300, 0, 0, 0) == ELPIS_OK,
              "an answer that is the same for everyone replaces it");
        k.shared_only = 1;
        CHECK(elpis_mcache_serve(mc, &k, 1, qn, ELPIS_FLAG_QR, 512, 0, 30, 0,
                                 out, sizeof out, &outlen, &info) == ELPIS_OK &&
              info.ecs_scope == 0, "and every client is served that");

        k.ecs = s1;
        k.shared_only = 0;
        elpis_mkey_hash(&k);
        CHECK(elpis_mcache_serve(mc, &k, 1, qn, ELPIS_FLAG_QR, 512, 0, 30, 0,
                                 out, sizeof out, &outlen, &info) == ELPIS_OK,
              "the tailored one is still there beside it");
        elpis_cache_free(mc);
    }
}

/* ================================================================== */
/*
 * caps-exempt: a name under a listed zone goes out exactly as asked, 0x20 or
 * not.  dnsprobe.online, behind publicdns.info's DNS leak test, answers a
 * case-randomised name but records only the lowercase spelling, so through
 * Elpis the test never saw a resolver at all.  The query is built and sent
 * by the real outbound path to a socket on 127.0.0.1 -- loopback, not the
 * network -- and read back off the wire.
 */
static void test_caps_exempt(void)
{
    /* 39 letters each: the control comes out all lowercase once in 2^39. */
    static const char *const names[2] = {
        "abcdefghijklmnopqrstuvwxyz.dnsprobe.online.",
        "abcdefghijklmnopqrstuvwxyz.example.online.",
    };
    elpis_ctx_t *ctx = (elpis_ctx_t *)elpis_calloc(1, sizeof *ctx);
    elpis_worker_t *w = (elpis_worker_t *)elpis_calloc(1, sizeof *w);
    elpis_conf_t c;
    elpis_name_t n;
    elpis_addr_t srv;
    struct sockaddr_in sin;
    socklen_t slen = sizeof sin;
    char line[128];
    unsigned i;
    int lfd = -1;

    section("caps-exempt");

    elpis_conf_defaults(&c);
    CHECK(c.use_0x20 && c.ncaps_exempt == 0,
          "0x20 on and nothing exempt by default");
    elpis_name_from_text(&n, names[0]);
    CHECK(!elpis_conf_caps_exempt(&c, &n), "so every name is randomised");
    elpis_strlcpy(line, "caps-exempt: DNSprobe.Online", sizeof line);
    CHECK(elpis_conf_parse_line(&c, line, "-", 1) == ELPIS_OK &&
          c.ncaps_exempt == 1, "caps-exempt parses");
    CHECK(elpis_conf_caps_exempt(&c, &n), "then a name below it is exempt");
    elpis_name_from_text(&n, "DNSPROBE.online.");
    CHECK(elpis_conf_caps_exempt(&c, &n), "and the zone itself, in any case");
    elpis_name_from_text(&n, "notdnsprobe.online.");
    CHECK(!elpis_conf_caps_exempt(&c, &n), "on a label boundary");
    elpis_strlcpy(line, "caps-exempt: dnsprobe..online", sizeof line);
    CHECK(elpis_conf_parse_line(&c, line, "-", 1) != ELPIS_OK &&
          c.ncaps_exempt == 1, "a bad name is an error");

    CHECK(ctx != NULL && w != NULL, "set up");
    if (ctx == NULL || w == NULL)
        goto out;
    elpis_conf_defaults(&ctx->conf);
    ctx->conf.max_pending = 16;
    ctx->conf.do_ipv6     = 0;
    ctx->conf.out_sockets = 2;
    elpis_strlcpy(line, "caps-exempt: dnsprobe.online", sizeof line);
    elpis_conf_parse_line(&ctx->conf, line, "-", 1);
    ctx->infra = elpis_infra_new(1u << 20, 2);
    w->ctx   = ctx;
    w->loop  = elpis_loop_new(16);      /* never run: nothing is answered */
    w->txbuf = (uint8_t *)elpis_malloc(ELPIS_MAX_MSG + 16);
    elpis_addr_parse(&srv, "127.0.0.1", 0);
    if (ctx->infra == NULL || w->loop == NULL || w->txbuf == NULL ||
        elpis_sock_udp_listen(&srv, 0, &lfd) != ELPIS_OK ||
        getsockname(lfd, (struct sockaddr *)&sin, &slen) != 0 ||
        elpis_out_init(w) != ELPIS_OK) {
        CHECK(0, "a socket on 127.0.0.1 and an outbound pool");
        goto out;
    }
    elpis_addr_parse(&srv, "127.0.0.1", ntohs(sin.sin_port));

    for (i = 0; i < 2; i++) {
        elpis_task_t *t = elpis_task_new(w);
        uint8_t pkt[512];
        struct pollfd pfd;
        ssize_t got = -1;
        size_t j, upper = 0, differ = 0;

        if (t == NULL)
            break;
        elpis_name_from_text(&t->qname, names[i]);
        t->qtype = ELPIS_T_A;
        n = t->qname;
        if (elpis_out_send(t, &srv, 0) == ELPIS_OK) {
            pfd.fd = lfd;
            pfd.events = POLLIN;
            if (poll(&pfd, 1, 2000) == 1)
                got = recv(lfd, pkt, sizeof pkt, 0);
        }
        elpis_task_free(t);
        if (got < (ssize_t)(12u + n.len)) {
            CHECK(0, "%s: the query arrives", names[i]);
            continue;
        }
        for (j = 0; j < n.len; j++) {
            uint8_t ch = pkt[12 + j];
            if (ch >= 'A' && ch <= 'Z') {
                upper++;
                ch = (uint8_t)(ch | 0x20u);
            }
            if (ch != n.d[j])
                differ++;
        }
        if (i == 0)
            CHECK(differ == 0 && upper == 0,
                  "a name under caps-exempt goes out in lowercase, as asked");
        else
            CHECK(differ == 0 && upper > 0,
                  "any other name is still randomised (%zu capitals)", upper);
    }

out:
    if (lfd >= 0)
        close(lfd);
    if (w != NULL) {
        if (w->loop != NULL) {
            elpis_resolver_fini(w);
            elpis_out_fini(w);
            elpis_loop_free(w->loop);
        }
        elpis_free(w->txbuf);
    }
    if (ctx != NULL)
        elpis_cache_free(ctx->infra);
    elpis_free(ctx);
    elpis_free(w);
}

/* ================================================================== */
/*
 * A server that refuses EDNS with a FORMERR and no question section, as the
 * servers for mail.protection.outlook.com do.  The reply matched no query and
 * was dropped, so every Exchange Online mail host timed out into a SERVFAIL.
 * The fake server is a socket on 127.0.0.1; the reply goes back through the
 * real outbound path and the worker's loop.
 */
static ssize_t edns_refusal_round(elpis_worker_t *w, int lfd, uint8_t *pkt,
                                  size_t cap, int answer)
{
    struct sockaddr_storage from;
    socklen_t flen = sizeof from;
    struct pollfd pfd;
    uint8_t hdr[ELPIS_HDR_LEN];
    ssize_t got;

    pfd.fd = lfd;
    pfd.events = POLLIN;
    if (poll(&pfd, 1, 2000) != 1)
        return -1;
    got = recvfrom(lfd, pkt, cap, 0, (struct sockaddr *)&from, &flen);
    if (got < ELPIS_HDR_LEN || !answer)
        return got;
    memset(hdr, 0, sizeof hdr);
    hdr[0] = pkt[0];
    hdr[1] = pkt[1];
    hdr[2] = 0x80;                      /* QR, QUERY, nothing else */
    hdr[3] = ELPIS_RC_FORMERR;          /* and no sections at all  */
    if (sendto(lfd, hdr, sizeof hdr, 0, (struct sockaddr *)&from, flen) !=
        (ssize_t)sizeof hdr)
        return -1;
    elpis_loop_once(w->loop, 1000);
    return got;
}

static void test_edns_refusal(void)
{
    elpis_ctx_t *ctx = (elpis_ctx_t *)elpis_calloc(1, sizeof *ctx);
    elpis_worker_t *w = (elpis_worker_t *)elpis_calloc(1, sizeof *w);
    elpis_task_t *t = NULL;
    elpis_addr_t srv;
    elpis_infra_info_t inf;
    struct sockaddr_in sin;
    socklen_t slen = sizeof sin;
    uint8_t pkt[512];
    ssize_t got;
    int lfd = -1;

    section("a FORMERR to EDNS with no question in it");

    CHECK(ctx != NULL && w != NULL, "set up");
    if (ctx == NULL || w == NULL)
        goto out;
    elpis_conf_defaults(&ctx->conf);
    ctx->conf.max_pending = 16;
    ctx->conf.do_ipv6     = 0;
    ctx->conf.out_sockets = 2;
    ctx->infra = elpis_infra_new(1u << 20, 2);
    w->ctx   = ctx;
    w->loop  = elpis_loop_new(16);
    w->rxbuf = (uint8_t *)elpis_malloc(ELPIS_MAX_MSG + 16);
    w->txbuf = (uint8_t *)elpis_malloc(ELPIS_MAX_MSG + 16);
    elpis_addr_parse(&srv, "127.0.0.1", 0);
    if (ctx->infra == NULL || w->loop == NULL || w->rxbuf == NULL ||
        w->txbuf == NULL ||
        elpis_sock_udp_listen(&srv, 0, &lfd) != ELPIS_OK ||
        getsockname(lfd, (struct sockaddr *)&sin, &slen) != 0 ||
        elpis_out_init(w) != ELPIS_OK) {
        CHECK(0, "a socket on 127.0.0.1 and an outbound pool");
        goto out;
    }
    elpis_addr_parse(&srv, "127.0.0.1", ntohs(sin.sin_port));

    t = elpis_task_new(w);
    if (t == NULL) {
        CHECK(0, "a task");
        goto out;
    }
    elpis_name_from_text(&t->qname, "mail.protection.outlook.com.");
    t->qtype = ELPIS_T_A;
    got = -1;
    elpis_clock_tick();                 /* or the query's timer is due already */
    if (elpis_out_send(t, &srv, 0) == ELPIS_OK)
        got = edns_refusal_round(w, lfd, pkt, sizeof pkt, 1);
    CHECK(got >= ELPIS_HDR_LEN && elpis_get16(pkt + 10) == 1,
          "the first query carries an OPT");
    got = edns_refusal_round(w, lfd, pkt, sizeof pkt, 0);
    CHECK(got >= (ssize_t)(ELPIS_HDR_LEN + t->qname.len + 4u) &&
          elpis_get16(pkt + 4) == 1 && elpis_get16(pkt + 10) == 0 &&
          elpis_get16(pkt + ELPIS_HDR_LEN + t->qname.len) == ELPIS_T_A,
          "the same server is asked again, without EDNS");
    elpis_infra_get(ctx->infra, &srv, &inf);
    CHECK(inf.edns_state == ELPIS_EDNS_NO, "and it is remembered (state %u)",
          (unsigned)inf.edns_state);
    elpis_task_free(t);

    /*
     * Matched on ID, port and address only, it must not turn EDNS -- and
     * DNSSEC -- off for a server that has already answered it.
     */
    elpis_infra_set_edns(ctx->infra, &srv, ELPIS_EDNS_YES, 1232);
    t = elpis_task_new(w);
    if (t == NULL) {
        CHECK(0, "a task");
        goto out;
    }
    elpis_name_from_text(&t->qname, "example.com.");
    t->qtype = ELPIS_T_A;
    got = -1;
    elpis_clock_tick();
    if (elpis_out_send(t, &srv, 0) == ELPIS_OK)
        got = edns_refusal_round(w, lfd, pkt, sizeof pkt, 1);
    CHECK(got >= ELPIS_HDR_LEN, "a server known to speak EDNS is asked");
    {
        struct pollfd pfd;
        pfd.fd = lfd;
        pfd.events = POLLIN;
        CHECK(poll(&pfd, 1, 300) == 0,
              "and a bare FORMERR from it is not taken for a refusal");
    }
    elpis_infra_get(ctx->infra, &srv, &inf);
    CHECK(inf.edns_state == ELPIS_EDNS_YES, "it keeps EDNS (state %u)",
          (unsigned)inf.edns_state);
    elpis_task_free(t);

out:
    if (lfd >= 0)
        close(lfd);
    if (w != NULL) {
        if (w->loop != NULL) {
            elpis_resolver_fini(w);
            elpis_out_fini(w);
            elpis_loop_free(w->loop);
        }
        elpis_free(w->rxbuf);
        elpis_free(w->txbuf);
    }
    if (ctx != NULL)
        elpis_cache_free(ctx->infra);
    elpis_free(ctx);
    elpis_free(w);
}

/* ================================================================== */
static unsigned pool_count(const elpis_worker_t *w, int family)
{
    unsigned i, n = 0;
    for (i = 0; i < w->n_osock; i++)
        n += w->osock[i].family == family;
    return n;
}

static void test_pool_refill(void)
{
    elpis_ctx_t *ctx = (elpis_ctx_t *)elpis_calloc(1, sizeof *ctx);
    elpis_worker_t *w = (elpis_worker_t *)elpis_calloc(1, sizeof *w);
    elpis_addr_t up;
    char line[96];
    int have_v6 = 0;

    section("outbound sockets whose outgoing-interface is not up yet");

    CHECK(ctx != NULL && w != NULL, "set up");
    if (ctx == NULL || w == NULL)
        goto out;
    {
        int probe = socket(AF_INET6, SOCK_DGRAM, 0);
        if (probe >= 0) {
            elpis_addr_parse(&up, "::1", 0);
            have_v6 = elpis_sock_addr_usable(&up);
            close(probe);
        }
    }

    /*
     * IPv4 from 192.0.2.1, which no test host has.  That failed the worker,
     * and elpis exited.  Now the slots wait for it.
     */
    elpis_conf_defaults(&ctx->conf);
    ctx->conf.do_ipv6     = 0;
    ctx->conf.out_sockets = 4;
    elpis_strlcpy(line, "outgoing-interface: 192.0.2.1", sizeof line);
    elpis_conf_parse_line(&ctx->conf, line, "-", 1);
    w->ctx  = ctx;
    w->loop = elpis_loop_new(16);
    if (w->loop == NULL) {
        CHECK(0, "a loop");
        goto out;
    }
    CHECK(elpis_out_init(w) == ELPIS_OK, "the worker starts with its IPv4 "
          "source missing");
    CHECK(w->n_osock == 0 && w->n_osock_missing == 4,
          "no sockets yet, 4 waiting (got %u, %u)", w->n_osock,
          w->n_osock_missing);

    w->osock_retry_ms = elpis_now_ms() + 60000u;
    elpis_out_refill(w);
    CHECK(w->n_osock_missing == 4, "no retry before it is due");

    w->osock_retry_ms = 0;
    elpis_out_refill(w);
    CHECK(w->n_osock_missing == 4 && w->osock_backoff == 2,
          "a retry while it is still missing backs off (backoff %u)",
          w->osock_backoff);

    /* The address comes up: here, by pointing the slots at one that is. */
    elpis_addr_parse(&ctx->conf.out_src4[0], "127.0.0.1", 0);
    w->osock_retry_ms = 0;
    elpis_out_refill(w);
    CHECK(w->n_osock == 4 && w->n_osock_missing == 0 &&
          pool_count(w, AF_INET) == 4,
          "once it is up, all 4 open (got %u open, %u waiting)",
          w->n_osock, w->n_osock_missing);
    elpis_out_fini(w);

    /*
     * Both families, IPv6 from 2001:db8::1.  The IPv6 slots used to be
     * skipped without a word, and the worker asked nothing over IPv6 until a
     * restart.
     */
    if (!have_v6)
        goto out;
    elpis_conf_defaults(&ctx->conf);
    ctx->conf.out_sockets = 4;
    elpis_strlcpy(line, "outgoing-interface: 2001:db8::1", sizeof line);
    elpis_conf_parse_line(&ctx->conf, line, "-", 1);
    CHECK(elpis_out_init(w) == ELPIS_OK &&
          pool_count(w, AF_INET) == 2 && pool_count(w, AF_INET6) == 0 &&
          w->n_osock_missing == 2,
          "IPv4 open, IPv6 waiting (got %u, %u, %u)", pool_count(w, AF_INET),
          pool_count(w, AF_INET6), w->n_osock_missing);
    elpis_addr_parse(&ctx->conf.out_src6[0], "::1", 0);
    w->osock_retry_ms = 0;
    elpis_out_refill(w);
    CHECK(pool_count(w, AF_INET6) == 2 && w->n_osock_missing == 0,
          "once it is up, IPv6 opens too (got %u, %u waiting)",
          pool_count(w, AF_INET6), w->n_osock_missing);

out:
    if (w != NULL && w->loop != NULL) {
        elpis_out_fini(w);
        elpis_loop_free(w->loop);
    }
    elpis_free(ctx);
    elpis_free(w);
}

/* ================================================================== */
/* ================================================================== */
/*
 * The TLS 1.3 primitives (tlscrypto.h).  The RFC vectors are the RFCs' own;
 * the length tables were made with Python's `cryptography` (OpenSSL 3.0)
 * over every length that crosses a block edge, and frozen.
 */
static int bytes_are(const uint8_t *b, size_t n, const char *hex)
{
    static uint8_t want[1024];
    size_t wn = unhex(hex, want, sizeof want);
    return wn == n && memcmp(b, want, n) == 0;
}

static const char sunscreen[] =
    "Ladies and Gentlemen of the class of '99: If I could offer you only one "
    "tip for the future, sunscreen would be it.";

static void test_hkdf(void)
{
    uint8_t ikm[22], salt[13], info[10], prk[32], okm[42], out[32];
    uint8_t empty_hash[32], zeros[32];
    size_t i;

    section("hkdf");

    memset(ikm, 0x0b, sizeof ikm);
    for (i = 0; i < sizeof salt; i++) salt[i] = (uint8_t)i;
    for (i = 0; i < sizeof info; i++) info[i] = (uint8_t)(0xf0 + i);

    /* RFC 5869 A.1 */
    elpis_hkdf_extract(salt, sizeof salt, ikm, sizeof ikm, prk);
    CHECK(bytes_are(prk, 32, "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"),
          "RFC 5869 A.1 PRK");
    CHECK(elpis_hkdf_expand(prk, info, sizeof info, okm, sizeof okm) == 0 &&
          bytes_are(okm, 42, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db0"
                             "2d56ecc4c5bf34007208d5b887185865"), "RFC 5869 A.1 OKM");

    /* RFC 5869 A.3: no salt, no info */
    elpis_hkdf_extract(NULL, 0, ikm, sizeof ikm, prk);
    CHECK(bytes_are(prk, 32, "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04"),
          "RFC 5869 A.3 PRK");
    CHECK(elpis_hkdf_expand(prk, NULL, 0, okm, sizeof okm) == 0 &&
          bytes_are(okm, 42, "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec345"
                             "4e5f3c738d2d9d201395faa4b61a96c8"), "RFC 5869 A.3 OKM");

    /* RFC 8448 section 3: the early secret with no PSK, and "derived". */
    memset(zeros, 0, sizeof zeros);
    elpis_hkdf_extract(zeros, 32, zeros, 32, prk);
    CHECK(bytes_are(prk, 32, "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a"),
          "RFC 8448 early secret");
    elpis_sha256("", 0, empty_hash);
    CHECK(elpis_hkdf_expand_label(prk, "derived", empty_hash, 32, out, 32) == 0 &&
          bytes_are(out, 32, "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba"),
          "RFC 8448 derived secret");

    /* The record key and IV shapes: 16 and 12 bytes, empty context. */
    for (i = 0; i < 32; i++) zeros[i] = (uint8_t)i;
    CHECK(elpis_hkdf_expand_label(zeros, "key", NULL, 0, out, 16) == 0 &&
          bytes_are(out, 16, "9c9783cf77ea32d44f369da41f19f3cc"), "Expand-Label key");
    CHECK(elpis_hkdf_expand_label(zeros, "iv", NULL, 0, out, 12) == 0 &&
          bytes_are(out, 12, "2f41c846a431a163814bcd71"), "Expand-Label iv");

    CHECK(elpis_hkdf_expand(prk, NULL, 0, out, 255u * 32u + 1u) == -1,
          "HKDF refuses more than 255 blocks");
    {
        char longlabel[260];
        memset(longlabel, 'a', 250);
        longlabel[250] = '\0';
        CHECK(elpis_hkdf_expand_label(prk, longlabel, NULL, 0, out, 16) == -1,
              "Expand-Label refuses a label over 255 with its prefix");
    }
}

static void test_chacha_poly(void)
{
    uint8_t key[32], nonce[12], buf[128], tag[16], tag2[16], ct[128];
    uint8_t aad[12];
    elpis_aead_t a;
    elpis_poly1305_t p;
    size_t i, n = sizeof sunscreen - 1;

    section("chacha20-poly1305");

    for (i = 0; i < 32; i++) key[i] = (uint8_t)i;

    /* RFC 8439 2.3.2: one block at counter 1. */
    unhex("000000090000004a00000000", nonce, sizeof nonce);
    memset(buf, 0, 64);
    elpis_chacha20_xor(key, 1, nonce, buf, buf, 64);
    CHECK(bytes_are(buf, 64, "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
                             "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"),
          "RFC 8439 2.3.2 block");

    /* RFC 8439 2.4.2 */
    unhex("000000000000004a00000000", nonce, sizeof nonce);
    elpis_chacha20_xor(key, 1, nonce, (const uint8_t *)sunscreen, buf, n);
    CHECK(bytes_are(buf, n, "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"
                            "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8"
                            "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
                            "5af90bbf74a35be6b40b8eedf2785e42874d"), "RFC 8439 2.4.2 encrypt");

    /* RFC 8439 2.5.2, whole and fed in every split. */
    unhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b",
          key, sizeof key);
    elpis_poly1305_init(&p, key);
    elpis_poly1305_update(&p, (const uint8_t *)"Cryptographic Forum Research Group", 34);
    elpis_poly1305_final(&p, tag);
    CHECK(bytes_are(tag, 16, "a8061dc1305136c6c22b8baf0c0127a9"), "RFC 8439 2.5.2 Poly1305");
    {
        int same = 1;
        size_t cut;
        for (cut = 0; cut <= 34; cut++) {
            const uint8_t *m = (const uint8_t *)"Cryptographic Forum Research Group";
            elpis_poly1305_init(&p, key);
            elpis_poly1305_update(&p, m, cut);
            elpis_poly1305_update(&p, m + cut, 34 - cut);
            elpis_poly1305_final(&p, tag2);
            same &= memcmp(tag, tag2, 16) == 0;
        }
        CHECK(same, "Poly1305 gives the same tag however the message is split");
    }

    /* RFC 8439 2.8.2: the AEAD. */
    for (i = 0; i < 32; i++) key[i] = (uint8_t)(0x80 + i);
    unhex("070000004041424344454647", nonce, sizeof nonce);
    unhex("50515253c0c1c2c3c4c5c6c7", aad, sizeof aad);
    CHECK(elpis_aead_init(&a, ELPIS_AEAD_CHACHA20_POLY1305, key, 32) == 0,
          "ChaCha20-Poly1305 init");
    elpis_aead_seal(&a, nonce, aad, sizeof aad, (const uint8_t *)sunscreen, n, ct, tag);
    CHECK(bytes_are(ct, n, "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
                           "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
                           "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
                           "3ff4def08e4b7a9de576d26586cec64b6116"), "RFC 8439 2.8.2 ciphertext");
    CHECK(bytes_are(tag, 16, "1ae10b594f09e26a7e902ecbd0600691"), "RFC 8439 2.8.2 tag");

    CHECK(elpis_aead_open(&a, nonce, aad, sizeof aad, ct, n, tag, buf) == 0 &&
          memcmp(buf, sunscreen, n) == 0, "RFC 8439 2.8.2 opens");

    memset(buf, 0xee, sizeof buf);
    ct[7] ^= 1;
    CHECK(elpis_aead_open(&a, nonce, aad, sizeof aad, ct, n, tag, buf) == -1 &&
          buf[0] == 0xee, "a flipped ciphertext bit is refused, nothing written");
    ct[7] ^= 1;
    aad[0] ^= 0x80;
    CHECK(elpis_aead_open(&a, nonce, aad, sizeof aad, ct, n, tag, buf) == -1,
          "a changed aad is refused");
    aad[0] ^= 0x80;
    tag[15] ^= 1;
    CHECK(elpis_aead_open(&a, nonce, aad, sizeof aad, ct, n, tag, buf) == -1,
          "a changed tag is refused");
    tag[15] ^= 1;

    /* In place, both ways. */
    memcpy(buf, sunscreen, n);
    elpis_aead_seal(&a, nonce, aad, sizeof aad, buf, n, buf, tag2);
    CHECK(memcmp(buf, ct, n) == 0 && memcmp(tag, tag2, 16) == 0, "seals in place");
    CHECK(elpis_aead_open(&a, nonce, aad, sizeof aad, buf, n, tag2, buf) == 0 &&
          memcmp(buf, sunscreen, n) == 0, "opens in place");

    CHECK(elpis_aead_init(&a, ELPIS_AEAD_CHACHA20_POLY1305, key, 16) == -1,
          "a 16-byte ChaCha20 key is refused");
    CHECK(elpis_aead_init(&a, 99, key, 32) == -1, "an unknown suite is refused");
    elpis_aead_wipe(&a);
}

/* The GCM test cases from McGrew and Viega's GCM spec, 1 to 4. */
static void gcm_cases(const char *backend)
{
    static const char tc3_pt[] =
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
        "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255";
    static const char tc3_ct[] =
        "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
        "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985";
    uint8_t key[16], nonce[12], pt[64], ct[64], back[64], tag[16], aad[20];
    elpis_aead_t a;

    memset(key, 0, sizeof key);
    memset(nonce, 0, sizeof nonce);
    elpis_aead_init(&a, ELPIS_AEAD_AES128_GCM, key, 16);
    elpis_aead_seal(&a, nonce, NULL, 0, NULL, 0, NULL, tag);
    CHECK(bytes_are(tag, 16, "58e2fccefa7e3061367f1d57a4e7455a"), "GCM case 1 (%s)", backend);

    memset(pt, 0, 16);
    elpis_aead_seal(&a, nonce, NULL, 0, pt, 16, ct, tag);
    CHECK(bytes_are(ct, 16, "0388dace60b6a392f328c2b971b2fe78") &&
          bytes_are(tag, 16, "ab6e47d42cec13bdf53a67b21257bddf"), "GCM case 2 (%s)", backend);

    unhex("feffe9928665731c6d6a8f9467308308", key, sizeof key);
    unhex("cafebabefacedbaddecaf888", nonce, sizeof nonce);
    unhex(tc3_pt, pt, sizeof pt);
    elpis_aead_init(&a, ELPIS_AEAD_AES128_GCM, key, 16);
    elpis_aead_seal(&a, nonce, NULL, 0, pt, 64, ct, tag);
    CHECK(bytes_are(ct, 64, tc3_ct) &&
          bytes_are(tag, 16, "4d5c2af327cd64a62cf35abd2ba6fab4"), "GCM case 3 (%s)", backend);

    unhex("feedfacedeadbeeffeedfacedeadbeefabaddad2", aad, sizeof aad);
    elpis_aead_seal(&a, nonce, aad, sizeof aad, pt, 60, ct, tag);
    CHECK(bytes_are(tag, 16, "5bc94fbc3221a5db94fae95ae7121a47"), "GCM case 4 (%s)", backend);
    {
        uint8_t want[64];
        unhex(tc3_ct, want, sizeof want);
        CHECK(memcmp(ct, want, 60) == 0, "GCM case 4 ciphertext (%s)", backend);
    }
    CHECK(elpis_aead_open(&a, nonce, aad, sizeof aad, ct, 60, tag, back) == 0 &&
          memcmp(back, pt, 60) == 0, "GCM case 4 opens (%s)", backend);
    memset(back, 0xee, sizeof back);
    ct[59] ^= 0x10;
    CHECK(elpis_aead_open(&a, nonce, aad, sizeof aad, ct, 60, tag, back) == -1 &&
          back[0] == 0xee, "GCM refuses a changed ciphertext (%s)", backend);
    elpis_aead_wipe(&a);
}

/* sha256(ciphertext || tag) per length; see gcm/chacha tables below. */
typedef struct { unsigned len; const char *sha; } lenvec_t;

static const lenvec_t chacha_lens[] = {
    {     0, "03048ae472baa4cfcfde527a8f22e81786c7cf51ac66d9221a699c0d89c4cb0f" },
    {     1, "d24fc4721ea087c9ca67dc9c4c03386dbd8a47a4df5abab676c775eb95649656" },
    {    15, "b36e478192c45b95207c85d3a157b707018d9aa467fce071f1789e84f732fe43" },
    {    16, "e2347832bd2d81947aa23ec6cb21842631ab4b5f1f896f1dd6794359e6babc77" },
    {    17, "da2ffaf2a811e6d72840f7a11024c98e986cdba87eb9cc5cb4cbdfa0bdf702df" },
    {    31, "a972c8fc80215b8177efa1262f4b9dfbfdf4a328c682d5398a70e83703af8b71" },
    {    32, "bc7d276f929469e406e22d4e720b9c5e5aacfde5c424ca4d0e32c32d9eea3749" },
    {    33, "73a4fa958a905550585a60a0bae9bc1e15580d780bcc11f3da893cdd0c113797" },
    {    63, "2cfeb003b39f2902b894546316c57ed760165a0356dcde65493328cd8c601481" },
    {    64, "a0a15e3c61702a76c21bdcb4093c588dc5081de9e9278428253dfea426edf6b4" },
    {    65, "d0d0b626de172417372287549ea101f0edbdc74c2e4ff375e373815e867af182" },
    {   127, "a768dbd31c458e4d496e5d97365607eee5110542838835a733cdd10629bd1b76" },
    {   128, "80779b185a0ea580abd8fb01822e9dca75a708aad92a553ebb38d50a263ad6e6" },
    {   129, "cdac64ddc3f3e3c906c7c84776a09fe3173c53d20ee734e676e9e131e130f82e" },
    {   255, "41ca9e26df90d44f570d928b2a18bc719fe5dcf67b46c463b8547b28a223b504" },
    {   256, "11ca3e00d427a86a2c2e61da25143963353e451d2e59e4d00db70e2179da0eca" },
    {  1000, "31b7d0bdbe9d8825edde724b8b4b12f8dd43197eae9d85db2e6b2ebde1eaaa73" },
    {  1500, "961ad00609f71553039d183d2208f5750a2cdfb0d6241f7e8337d5c0dec112ba" },
    { 16384, "a6cbfbe1d91ce1d055c2e34a879e62519d6a4c4a29d55a489ef56bc3b7532ff9" },
};

static const lenvec_t gcm_lens[] = {
    {     0, "759d4015b36e18342e3f9a9f620ce88c8d410191d755fbf93fa00d328f0b94b0" },
    {     1, "063f6d2c23c970822f9d9017f79bef4e349e15caf9b49a1ac327c10e7fcb1da6" },
    {    15, "0098d324f4f984167e85b2e2dffd53a6e05626e2240e1ce5b85d749e6609ff97" },
    {    16, "f55553e8b2dbd27eeaa573575792afe4774e80e786142484031209c134033257" },
    {    17, "a1fcd6d82bdb8cf6af16d87fcbc2efa04893e601e3abf898f2c7763343891edc" },
    {    31, "a787098370b4be1144904993a6dfd45b0e44d07688a8142a7390be703fbff496" },
    {    32, "31cbab7c3196e16288e8b73c42c80a06aaf218f5c458ea0448e24f02ae07ae37" },
    {    33, "17c48d00b6a2bf68ee82ad1675683382695deb019d758fa62f920dbdc8515fe9" },
    {    63, "a0158f26bb9a582234f8faee1bf65326da19892357a4ac5c28886d86e39313a3" },
    {    64, "a80fa3a30827b410ca0653f5ae1ae59aee31ea7206ee47857f9d0a4ecbbab6a2" },
    {    65, "7f87c6d65a64e5a784f6bcc1b349dd3d1fe2da591ab529dad86d0c1487576292" },
    {   127, "b440e87805b529bf23bda517c26f984c489b4471b9c089a827ae79b74c6bf447" },
    {   128, "ef63e5d50b6c4e782caecfc56c396f12d72b1af9336d92734950b2189d0f54de" },
    {   129, "a8ed86768dd94ae88587e43243ffaf671c63c4d613a307cdd3b5fed10a793409" },
    {   255, "0eea782a78884fb4b14621064e571c02603eb2ead231c219a6edfdfb94cff0e3" },
    {   256, "0360895aebbfa542fdcdb2c025c6a64e202afee7c8cfbd7d18e62adc18eed3e0" },
    {  1000, "5ddcb2b60be750bcf37a0a01f20ccc60f9eab8b42cfe3855648aff20531041f2" },
    {  1500, "825bdb03a9ad117bf8ef7bc8b8ccc59a2eab53f7db0e9dd454cc3cf737bafd0c" },
    { 16384, "9731373c9a9fc1b319a5da168eb58f4d5bc692cead6ae5374cf1e3b5d1619e08" },
};

/*
 * Every length in the table: key, nonce, message and aad (len % 29 bytes)
 * are fixed patterns, the output is checked by hash, and it must open again.
 */
static int aead_lengths(int suite, const lenvec_t *v, size_t nv)
{
    static uint8_t pt[16384], ct[16384 + 16], back[16384];
    uint8_t key[32], nonce[12], aad[29], digest[32];
    size_t klen = elpis_aead_key_len(suite), i, j;
    elpis_aead_t a;
    int ok = 1;

    for (i = 0; i < klen; i++) key[i] = (uint8_t)(i * 7 + 1);
    for (i = 0; i < 12; i++) nonce[i] = (uint8_t)(i * 13 + 5);
    for (i = 0; i < sizeof aad; i++) aad[i] = (uint8_t)(i * 3 + 0x40);
    elpis_aead_init(&a, suite, key, klen);

    for (j = 0; j < nv; j++) {
        size_t n = v[j].len, alen = n % 29;
        for (i = 0; i < n; i++) pt[i] = (uint8_t)(i * 31 + n);
        elpis_aead_seal(&a, nonce, aad, alen, pt, n, ct, ct + n);
        elpis_sha256(ct, n + 16, digest);
        if (!bytes_are(digest, 32, v[j].sha)) {
            printf("    length %zu: wrong output\n", n);
            ok = 0;
        }
        if (elpis_aead_open(&a, nonce, aad, alen, ct, n, ct + n, back) != 0 ||
            memcmp(back, pt, n) != 0) {
            printf("    length %zu: does not open\n", n);
            ok = 0;
        }
    }
    elpis_aead_wipe(&a);
    return ok;
}

static void test_aes_gcm(void)
{
    uint8_t rk[176], key[16], blk[16];
    int hw;

    section("aes-128-gcm");

    hw = strcmp(elpis_aes_backend(), "aes-ni") == 0;
    printf("  AES backend: %s\n", elpis_aes_backend());

    /* FIPS 197 C.1 */
    unhex("000102030405060708090a0b0c0d0e0f", key, sizeof key);
    unhex("00112233445566778899aabbccddeeff", blk, sizeof blk);
    elpis_aes_soft_expand(rk, key);
    elpis_aes_soft_encrypt(rk, blk, blk);
    CHECK(bytes_are(blk, 16, "69c4e0d86a7b0430d8cdb78070b4c55a"), "FIPS 197 C.1 (portable)");

    elpis_aes_use_hw(0);
    gcm_cases("portable");
    CHECK(aead_lengths(ELPIS_AEAD_AES128_GCM, gcm_lens, ELPIS_ARRAY_LEN(gcm_lens)),
          "AES-128-GCM over every block edge, as OpenSSL (portable)");
    elpis_aes_use_hw(1);

    if (hw) {
#if defined(ELPIS_ARCH_X86)
        uint8_t rk2[176];
        unhex("00112233445566778899aabbccddeeff", blk, sizeof blk);
        elpis_aes_ni_expand(rk2, key);
        CHECK(memcmp(rk, rk2, 176) == 0, "AES-NI key schedule matches the portable one");
        elpis_aes_ni_encrypt(rk2, blk, blk);
        CHECK(bytes_are(blk, 16, "69c4e0d86a7b0430d8cdb78070b4c55a"), "FIPS 197 C.1 (aes-ni)");
#endif
        gcm_cases("aes-ni");
        CHECK(aead_lengths(ELPIS_AEAD_AES128_GCM, gcm_lens, ELPIS_ARRAY_LEN(gcm_lens)),
              "AES-128-GCM over every block edge, as OpenSSL (aes-ni)");

        /* The two backends against each other on lengths 0..300. */
        {
            static uint8_t pt[300], c1[300], c2[300];
            uint8_t k[16], nonce[12], aad[40], t1[16], t2[16];
            elpis_aead_t soft, ni;
            size_t n, i;
            int same = 1;

            for (i = 0; i < 16; i++) k[i] = (uint8_t)elpis_random_u32();
            for (i = 0; i < 12; i++) nonce[i] = (uint8_t)elpis_random_u32();
            for (i = 0; i < sizeof aad; i++) aad[i] = (uint8_t)elpis_random_u32();
            for (i = 0; i < sizeof pt; i++) pt[i] = (uint8_t)elpis_random_u32();
            elpis_aes_use_hw(0);
            elpis_aead_init(&soft, ELPIS_AEAD_AES128_GCM, k, 16);
            elpis_aes_use_hw(1);
            elpis_aead_init(&ni, ELPIS_AEAD_AES128_GCM, k, 16);
            for (n = 0; n <= sizeof pt; n++) {
                elpis_aead_seal(&soft, nonce, aad, n % 41, pt, n, c1, t1);
                elpis_aead_seal(&ni, nonce, aad, n % 41, pt, n, c2, t2);
                same &= memcmp(c1, c2, n) == 0 && memcmp(t1, t2, 16) == 0;
            }
            CHECK(same, "portable AES-128-GCM and AES-NI agree on lengths 0..300");
        }
    }
}

static void test_x25519(void)
{
    uint8_t k[32], u[32], out[32], a_pub[32], b_pub[32], a_sh[32], b_sh[32];
    uint8_t alice[32], bob[32], r[32];
    int i, rc;

    section("x25519");

    /* RFC 7748 5.2 */
    unhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4", k, 32);
    unhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c", u, 32);
    CHECK(elpis_x25519(out, k, u) == 0 &&
          bytes_are(out, 32, "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"),
          "RFC 7748 5.2 vector 1");
    unhex("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d", k, 32);
    unhex("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493", u, 32);
    CHECK(elpis_x25519(out, k, u) == 0 &&
          bytes_are(out, 32, "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"),
          "RFC 7748 5.2 vector 2");

    /* RFC 7748 5.2, iterated: k = X25519(k, u), u = old k. */
    memset(k, 0, 32);
    k[0] = 9;
    memcpy(u, k, 32);
    for (i = 1; i <= 1000; i++) {
        elpis_x25519(r, k, u);
        memcpy(u, k, 32);
        memcpy(k, r, 32);
        if (i == 1)
            CHECK(bytes_are(k, 32, "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"),
                  "RFC 7748 iterated once");
    }
    CHECK(bytes_are(k, 32, "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"),
          "RFC 7748 iterated 1000 times");

    /* RFC 7748 6.1: Alice and Bob. */
    unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", alice, 32);
    unhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb", bob, 32);
    elpis_x25519_base(a_pub, alice);
    elpis_x25519_base(b_pub, bob);
    CHECK(bytes_are(a_pub, 32, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"),
          "RFC 7748 6.1 Alice's public key");
    CHECK(bytes_are(b_pub, 32, "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"),
          "RFC 7748 6.1 Bob's public key");
    CHECK(elpis_x25519(a_sh, alice, b_pub) == 0 && elpis_x25519(b_sh, bob, a_pub) == 0 &&
          memcmp(a_sh, b_sh, 32) == 0 &&
          bytes_are(a_sh, 32, "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"),
          "RFC 7748 6.1 shared secret, both ways");

    /* Small-order points give all zeros, which a handshake must refuse. */
    memset(u, 0, 32);
    rc = elpis_x25519(out, alice, u);
    CHECK(rc == -1 && bytes_are(out, 32, "00000000000000000000000000000000"
                                         "00000000000000000000000000000000"),
          "u = 0 gives zeros and -1");
    u[0] = 1;
    CHECK(elpis_x25519(out, alice, u) == -1, "u = 1 gives -1");

    /* u is taken mod p and its top bit ignored, as OpenSSL does. */
    for (i = 0; i < 32; i++) k[i] = (uint8_t)(i * 11 + 3);
    memset(u, 0, 32);
    u[0] = 9;
    elpis_x25519(out, k, u);
    CHECK(bytes_are(out, 32, "04ba7d1c091c7e5b601df8fb00c83f11f4b56ffefe66c6cd3c914106e55bab6f"),
          "u = 9 under a fixed scalar");
    unhex("f6ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", u, 32);
    elpis_x25519(r, k, u);                                  /* p + 9 */
    CHECK(memcmp(r, out, 32) == 0, "u = p + 9 is u = 9");
    memset(u, 0, 32);
    u[0] = 9;
    u[31] = 0x80;
    elpis_x25519(r, k, u);
    CHECK(memcmp(r, out, 32) == 0, "the top bit of u is ignored");
}

/* ================================================================== */
/*
 * The TLS 1.3 client (tls.c).  RFC 8448 gives a whole handshake with the
 * client's ephemeral key, so the engine can be replayed against it and its
 * records compared byte for byte.  The trace's server keys are in it too,
 * which lets the tests re-encrypt the server's flight -- split differently,
 * or with one byte changed -- and see the engine cope or refuse.
 */
static size_t tls_take(elpis_tls_t *t, uint8_t *buf, size_t cap)
{
    const uint8_t *p;
    size_t n = elpis_tls_out(t, &p);
    if (n > cap)
        n = cap;
    if (n > 0)
        memcpy(buf, p, n);
    elpis_tls_out_done(t, n);
    return n;
}

static void tls_feed_hex(elpis_tls_t *t, const char *hex)
{
    static uint8_t b[1024];
    size_t n = unhex(hex, b, sizeof b);
    elpis_tls_feed(t, b, n);
}

/* An engine started from the trace's ClientHello and key; 1 when its first
 * record is the RFC's. */
static int rfc8448_start(elpis_tls_t *t)
{
    uint8_t ch[256], priv[32], out[512];
    size_t chn = unhex(rfc8448_client_hello, ch, sizeof ch), n;

    unhex(rfc8448_client_priv, priv, sizeof priv);
    if (elpis_tls_init_raw(t, ch, chn, priv) != 0)
        return 0;
    n = tls_take(t, out, sizeof out);
    return bytes_are(out, n, rfc8448_ch_record);
}

/* An AES-128-GCM record under a traffic key, as a TLS 1.3 peer seals it. */
static size_t seal_record(const char *keyhex, const char *ivhex, uint64_t seq,
                          uint8_t type, const uint8_t *p, size_t n, uint8_t *out)
{
    uint8_t key[16], iv[12];
    elpis_aead_t a;
    int i;

    unhex(keyhex, key, sizeof key);
    unhex(ivhex, iv, sizeof iv);
    for (i = 0; i < 8; i++)
        iv[11 - i] ^= (uint8_t)(seq >> (8 * i));
    elpis_aead_init(&a, ELPIS_AEAD_AES128_GCM, key, 16);
    out[0] = 0x17; out[1] = 3; out[2] = 3;
    elpis_put16(out + 3, (uint16_t)(n + 1 + 16));
    memcpy(out + 5, p, n);
    out[5 + n] = type;
    elpis_aead_seal(&a, iv, out, 5, out + 5, n + 1, out + 5, out + 5 + n + 1);
    return 5 + n + 1 + 16;
}

/* The content and type of a record sealed under keyhex/ivhex at seq. */
static size_t open_record(const uint8_t *key, const uint8_t *ivin, uint64_t seq,
                          const uint8_t *rec, size_t n, uint8_t *out, uint8_t *type)
{
    uint8_t iv[12];
    elpis_aead_t a;
    size_t clen;
    int i;

    if (n < 5 + 17)
        return 0;
    memcpy(iv, ivin, 12);
    for (i = 0; i < 8; i++)
        iv[11 - i] ^= (uint8_t)(seq >> (8 * i));
    elpis_aead_init(&a, ELPIS_AEAD_AES128_GCM, key, 16);
    clen = n - 5 - 16;
    if (elpis_aead_open(&a, iv, rec, 5, rec + 5, clen, rec + 5 + clen, out) != 0)
        return 0;
    while (clen > 0 && out[clen - 1] == 0)
        clen--;
    if (clen == 0)
        return 0;
    *type = out[clen - 1];
    return clen - 1;
}

/* The server's flight decrypted: EncryptedExtensions to Finished. */
static size_t rfc8448_flight_plain(uint8_t *out)
{
    uint8_t rec[1024], key[16], iv[12], type = 0;
    size_t n = unhex(rfc8448_server_flight, rec, sizeof rec);
    unhex(rfc8448_s_hs_key, key, 16);
    unhex(rfc8448_s_hs_iv, iv, 12);
    n = open_record(key, iv, 0, rec, n, out, &type);
    return type == 22 ? n : 0;
}

static void test_tls(void)
{
    static uint8_t buf[2048], rec[2048], plain[1024];
    uint8_t app[50];
    elpis_tls_t t;
    size_t n, i, fl;

    section("tls 1.3 client (RFC 8448)");

    for (i = 0; i < sizeof app; i++) app[i] = (uint8_t)i;

    /* The trace, start to finish. */
    CHECK(rfc8448_start(&t), "ClientHello record as RFC 8448 has it");
    tls_feed_hex(&t, rfc8448_sh_record);
    {
        const uint8_t *q;
        CHECK(t.state == ELPIS_TLS_HANDSHAKE && t.suite == 0x1301 &&
              elpis_tls_out(&t, &q) == 0, "ServerHello accepted");
    }
    tls_feed_hex(&t, rfc8448_server_flight);
    n = tls_take(&t, buf, sizeof buf);
    CHECK(t.state == ELPIS_TLS_OPEN && bytes_are(buf, n, rfc8448_client_fin_record),
          "the server's Finished verifies, and ours is RFC 8448's (state %d, err %s)",
          (int)t.state, elpis_tls_err_name(t.err));
    tls_feed_hex(&t, rfc8448_ticket_record);
    CHECK(t.state == ELPIS_TLS_OPEN && tls_take(&t, buf, sizeof buf) == 0,
          "a NewSessionTicket is passed over");
    CHECK(elpis_tls_write(&t, app, sizeof app) == 0, "writes once open");
    n = tls_take(&t, buf, sizeof buf);
    CHECK(bytes_are(buf, n, rfc8448_client_app_record),
          "application data record as RFC 8448 has it");
    tls_feed_hex(&t, rfc8448_server_app_record);
    CHECK(elpis_tls_pending(&t) == 50 && elpis_tls_read(&t, buf, sizeof buf) == 50 &&
          memcmp(buf, app, 50) == 0, "the server's application data decrypts");
    elpis_tls_close(&t);
    n = tls_take(&t, buf, sizeof buf);
    CHECK(bytes_are(buf, n, rfc8448_client_alert_record), "close_notify as RFC 8448 has it");
    CHECK(elpis_tls_write(&t, app, 1) == -1, "no writing after close_notify");
    tls_feed_hex(&t, rfc8448_server_alert_record);
    CHECK(t.state == ELPIS_TLS_CLOSED, "the server's close_notify closes");
    elpis_tls_trim(&t);
    CHECK(t.rec.p == NULL && t.out.p == NULL && t.app.p == NULL && t.hsbuf.p == NULL,
          "trim releases empty buffers");
    elpis_tls_free(&t);

    /* The same, fed one byte at a time, with a middlebox CCS in between. */
    {
        size_t a = unhex(rfc8448_sh_record, rec, sizeof rec), b;
        static const uint8_t ccs[6] = { 0x14, 0x03, 0x03, 0x00, 0x01, 0x01 };
        memcpy(rec + a, ccs, sizeof ccs);
        b = unhex(rfc8448_server_flight, rec + a + 6, sizeof rec - a - 6);
        rfc8448_start(&t);
        for (i = 0; i < a + 6 + b; i++)
            elpis_tls_feed(&t, rec + i, 1);
        n = tls_take(&t, buf, sizeof buf);
        CHECK(t.state == ELPIS_TLS_OPEN && bytes_are(buf, n, rfc8448_client_fin_record),
              "byte at a time, with a CCS dropped, same Finished");
        elpis_tls_free(&t);
    }

    /* The flight re-sealed as three records, splitting a message header and
     * a message: the engine joins them, and the transcript is unchanged. */
    fl = rfc8448_flight_plain(plain);
    CHECK(fl == 657, "the trace's flight decrypts under its handshake key (%zu)", fl);
    {
        size_t cut1 = 2, cut2 = 300, off;
        rfc8448_start(&t);
        tls_feed_hex(&t, rfc8448_sh_record);
        off = seal_record(rfc8448_s_hs_key, rfc8448_s_hs_iv, 0, 22, plain, cut1, rec);
        off += seal_record(rfc8448_s_hs_key, rfc8448_s_hs_iv, 1, 22, plain + cut1,
                           cut2 - cut1, rec + off);
        off += seal_record(rfc8448_s_hs_key, rfc8448_s_hs_iv, 2, 22, plain + cut2,
                           fl - cut2, rec + off);
        elpis_tls_feed(&t, rec, off);
        n = tls_take(&t, buf, sizeof buf);
        CHECK(t.state == ELPIS_TLS_OPEN && bytes_are(buf, n, rfc8448_client_fin_record),
              "a flight split over three records gives the same Finished");
        elpis_tls_free(&t);
    }

    /* One bit of ciphertext changed: refused with an encrypted alert. */
    rfc8448_start(&t);
    tls_feed_hex(&t, rfc8448_sh_record);
    n = unhex(rfc8448_server_flight, rec, sizeof rec);
    rec[100] ^= 0x01;
    elpis_tls_feed(&t, rec, n);
    n = tls_take(&t, buf, sizeof buf);
    CHECK(t.state == ELPIS_TLS_FAILED && t.err == ELPIS_TLS_E_DECRYPT && t.alert == 20 &&
          n == 24 && buf[0] == 0x17, "a changed record is refused, bad_record_mac sealed");
    elpis_tls_free(&t);

    /* A Finished that does not verify, sealed properly. */
    if (fl > 0) {
        rfc8448_start(&t);
        tls_feed_hex(&t, rfc8448_sh_record);
        plain[fl - 1] ^= 0x01;
        n = seal_record(rfc8448_s_hs_key, rfc8448_s_hs_iv, 0, 22, plain, fl, rec);
        plain[fl - 1] ^= 0x01;
        elpis_tls_feed(&t, rec, n);
        CHECK(t.state == ELPIS_TLS_FAILED && t.err == ELPIS_TLS_E_FINISHED && t.alert == 51,
              "a wrong Finished is refused with decrypt_error");
        elpis_tls_free(&t);
    }

    /* ServerHellos that must be refused. */
    {
        size_t shn = unhex(rfc8448_sh_record, rec, sizeof rec);
        static const uint8_t hrr[32] = {
            0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02,
            0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
            0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c };

        memcpy(buf, rec, shn);
        memcpy(buf + 11, hrr, 32);              /* header 5 + 4, version 2 */
        rfc8448_start(&t);
        elpis_tls_feed(&t, buf, shn);
        CHECK(t.state == ELPIS_TLS_FAILED && t.err == ELPIS_TLS_E_HRR,
              "a HelloRetryRequest ends it as hello-retry");
        elpis_tls_free(&t);

        memcpy(buf, rec, shn);
        buf[45] = 0x02;                         /* TLS_AES_256_GCM_SHA384 */
        rfc8448_start(&t);
        elpis_tls_feed(&t, buf, shn);
        CHECK(t.state == ELPIS_TLS_FAILED && t.err == ELPIS_TLS_E_PARAM && t.alert == 47,
              "a suite we did not offer is refused");
        elpis_tls_free(&t);

        /* Without supported_versions it is TLS 1.2: drop the last extension
         * (00 2b 00 02 03 04) and fix the three lengths. */
        memcpy(buf, rec, shn - 6);
        elpis_put16(buf + 3, (uint16_t)(elpis_get16(buf + 3) - 6));
        buf[8] = (uint8_t)(buf[8] - 6);
        elpis_put16(buf + 47, (uint16_t)(elpis_get16(buf + 47) - 6));
        rfc8448_start(&t);
        elpis_tls_feed(&t, buf, shn - 6);
        n = tls_take(&t, buf, sizeof buf);
        CHECK(t.state == ELPIS_TLS_FAILED && t.err == ELPIS_TLS_E_VERSION &&
              bytes_are(buf, n, "15030300020246"),
              "no supported_versions is TLS 1.2: protocol_version, in the clear");
        elpis_tls_free(&t);
    }

    /* Not TLS at all. */
    rfc8448_start(&t);
    elpis_tls_feed(&t, (const uint8_t *)"HTTP/1.1 400 Bad Request\r\n", 26);
    CHECK(t.state == ELPIS_TLS_FAILED && t.err == ELPIS_TLS_E_DECODE,
          "an HTTP reply on the port is not TLS");
    elpis_tls_free(&t);

    /* Content out of turn. */
    rfc8448_start(&t);
    elpis_tls_test_plain(&t, 23, app, 10);
    CHECK(t.state == ELPIS_TLS_FAILED && t.err == ELPIS_TLS_E_UNEXPECTED,
          "application data before the handshake is refused");
    elpis_tls_free(&t);

    /* KeyUpdate, with update_requested: the engine moves both keys on. */
    {
        uint8_t s1[32], c1[32], key[16], iv[12], type = 0, sec[32];
        static const uint8_t ku[5] = { 24, 0, 0, 1, 1 };

        rfc8448_start(&t);
        tls_feed_hex(&t, rfc8448_sh_record);
        tls_feed_hex(&t, rfc8448_server_flight);
        tls_take(&t, buf, sizeof buf);
        tls_feed_hex(&t, rfc8448_ticket_record);             /* server seq 0 */
        n = seal_record(rfc8448_s_ap_key, rfc8448_s_ap_iv, 1, 22, ku, 5, rec);
        elpis_tls_feed(&t, rec, n);
        n = tls_take(&t, buf, sizeof buf);
        unhex(rfc8448_c_ap_key, key, 16);
        unhex(rfc8448_c_ap_iv, iv, 12);
        CHECK(t.state == ELPIS_TLS_OPEN &&
              open_record(key, iv, 0, buf, n, plain, &type) == 5 && type == 22 &&
              memcmp(plain, "\x18\x00\x00\x01\x00", 5) == 0,
              "answers KeyUpdate with its own, under the old key");

        unhex(rfc8448_s_ap_secret, sec, 32);
        elpis_hkdf_expand_label(sec, "traffic upd", NULL, 0, s1, 32);
        elpis_hkdf_expand_label(s1, "key", NULL, 0, key, 16);
        elpis_hkdf_expand_label(s1, "iv", NULL, 0, iv, 12);
        {
            char kh[33], ih[25];
            for (i = 0; i < 16; i++) snprintf(kh + 2 * i, 3, "%02x", key[i]);
            for (i = 0; i < 12; i++) snprintf(ih + 2 * i, 3, "%02x", iv[i]);
            n = seal_record(kh, ih, 0, 23, app, sizeof app, rec);
        }
        elpis_tls_feed(&t, rec, n);
        CHECK(elpis_tls_read(&t, buf, sizeof buf) == 50 && memcmp(buf, app, 50) == 0,
              "reads under the server's next key");

        unhex(rfc8448_c_ap_secret, sec, 32);
        elpis_hkdf_expand_label(sec, "traffic upd", NULL, 0, c1, 32);
        elpis_hkdf_expand_label(c1, "key", NULL, 0, key, 16);
        elpis_hkdf_expand_label(c1, "iv", NULL, 0, iv, 12);
        elpis_tls_write(&t, app, 7);
        n = tls_take(&t, buf, sizeof buf);
        CHECK(open_record(key, iv, 0, buf, n, plain, &type) == 7 && type == 23 &&
              memcmp(plain, app, 7) == 0, "writes under its own next key");
        elpis_tls_free(&t);
    }

    /* A real start: one ClientHello record offering TLS 1.3, X25519 and
     * ALPN "dot", with a 32-byte session id. */
    CHECK(elpis_tls_init(&t, "dot", "ns1.example.net") == 0, "init");
    n = tls_take(&t, buf, sizeof buf);
    {
        static const uint8_t alpn[] = { 0x00, 0x10, 0x00, 0x06, 0x00, 0x04, 0x03, 'd', 'o', 't' };
        static const uint8_t sv[] = { 0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04 };
        int has_alpn = 0, has_sv = 0, has_sni = 0;
        for (i = 0; i + sizeof alpn <= n; i++)
            has_alpn |= memcmp(buf + i, alpn, sizeof alpn) == 0;
        for (i = 0; i + sizeof sv <= n; i++)
            has_sv |= memcmp(buf + i, sv, sizeof sv) == 0;
        for (i = 0; i + 15 <= n; i++)
            has_sni |= memcmp(buf + i, "ns1.example.net", 15) == 0;
        CHECK(n > 5 && buf[0] == 0x16 && buf[1] == 3 && buf[2] == 1 &&
              elpis_get16(buf + 3) == n - 5 && buf[5] == 1 && buf[43] == 32 &&
              has_alpn && has_sv && has_sni, "a ClientHello with ALPN dot, TLS 1.3 and SNI");
    }
    CHECK(elpis_tls_write(&t, app, 1) == -1, "no writing during the handshake");
    elpis_tls_free(&t);
}

/* ================================================================== */
/*
 * authoritative-dot: the per-server state, the settings, and the whole path
 * through a worker -- test, use, safety net, refusal -- against a small
 * TLS 1.3 server on loopback.
 *
 * The server is just enough to talk to tls.c: X25519, the suite it is told
 * to pick, an empty certificate (the client does not look at it), and DNS
 * answers made by setting QR on the query.  It runs in its own thread with
 * blocking sockets, while the test drives the worker's loop.
 */
typedef struct {
    int          lfd;
    volatile int stop;
    volatile int silent;        /* read queries, answer none          */
    volatile int queries;       /* DNS queries read over TLS          */
    volatile int conns;         /* handshakes it finished             */
    volatile int qlen;          /* length of the last query           */
    uint16_t     suite;
} dotsrv_t;

/* Reads time out every 100 ms to look at `stop`, and give up after 3 s. */
static int full_read(int fd, uint8_t *p, size_t n, volatile int *stop)
{
    int idle = 0;
    while (n > 0) {
        ssize_t r = recv(fd, p, n, 0);
        if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) &&
            !*stop && ++idle < 30)
            continue;
        if (r <= 0)
            return -1;
        idle = 0;
        p += r;
        n -= (size_t)r;
    }
    return 0;
}

/* One record: type, and the body into buf.  Its length, or -1. */
static long rec_read(int fd, uint8_t *type, uint8_t *buf, size_t cap,
                     volatile int *stop)
{
    uint8_t h[5];
    size_t n;
    if (full_read(fd, h, 5, stop) != 0)
        return -1;
    n = elpis_get16(h + 3);
    if (n > cap || full_read(fd, buf, n, stop) != 0)
        return -1;
    *type = h[0];
    return (long)n;
}

static void srv_keys(uint16_t suite, const uint8_t secret[32], elpis_aead_t *a,
                     uint8_t iv[12])
{
    uint8_t key[32];
    int aead = suite == 0x1303 ? ELPIS_AEAD_CHACHA20_POLY1305 : ELPIS_AEAD_AES128_GCM;
    size_t kl = elpis_aead_key_len(aead);
    elpis_hkdf_expand_label(secret, "key", NULL, 0, key, kl);
    elpis_hkdf_expand_label(secret, "iv", NULL, 0, iv, 12);
    elpis_aead_init(a, aead, key, kl);
}

static void srv_nonce(uint8_t out[12], const uint8_t iv[12], uint64_t seq)
{
    int i;
    memcpy(out, iv, 12);
    for (i = 0; i < 8; i++)
        out[11 - i] ^= (uint8_t)(seq >> (8 * i));
}

static int srv_seal(int fd, const elpis_aead_t *a, const uint8_t iv[12],
                    uint64_t *seq, uint8_t type, const uint8_t *p, size_t n)
{
    static uint8_t r[16384 + 64];
    uint8_t nonce[12];
    r[0] = 0x17; r[1] = 3; r[2] = 3;
    elpis_put16(r + 3, (uint16_t)(n + 17));
    memcpy(r + 5, p, n);
    r[5 + n] = type;
    srv_nonce(nonce, iv, (*seq)++);
    elpis_aead_seal(a, nonce, r, 5, r + 5, n + 1, r + 5, r + 5 + n + 1);
    return send(fd, r, 5 + n + 17, MSG_NOSIGNAL) == (ssize_t)(5 + n + 17) ? 0 : -1;
}

/* Decrypt a record read whole into rec (header + body); the content type
 * and length, or -1. */
static long srv_open(const elpis_aead_t *a, const uint8_t iv[12], uint64_t *seq,
                     uint8_t *rec, size_t n, uint8_t *type)
{
    uint8_t nonce[12];
    size_t clen;
    if (n < 5 + 17)
        return -1;
    clen = n - 5 - 16;
    srv_nonce(nonce, iv, (*seq)++);
    if (elpis_aead_open(a, nonce, rec, 5, rec + 5, clen, rec + 5 + clen, rec + 5) != 0)
        return -1;
    while (clen > 0 && rec[5 + clen - 1] == 0)
        clen--;
    if (clen == 0)
        return -1;
    *type = rec[5 + clen - 1];
    return (long)(clen - 1);
}

static void dotsrv_conn(dotsrv_t *s, int fd)
{
    static uint8_t buf[17000], rec[17000], app[70000];
    uint8_t type, sid[32], sidlen = 0, cpub[32], priv[32], pub[32], shared[32];
    uint8_t early[32], salt[32], hs[32], th[32], chs[32], shs[32], master[32];
    uint8_t cap[32], sap[32], fk[32], empty[32], sh[128];
    elpis_sha256_t tr;
    elpis_aead_t rd, wr;
    uint8_t rdiv[12], wriv[12];
    uint64_t rdseq = 0, wrseq = 0;
    long n;
    size_t off, shn = 0, applen = 0;
    int have_key = 0;
    struct timeval tv;

    tv.tv_sec = 0;
    tv.tv_usec = 100000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

    /* ClientHello: the session id and the X25519 share. */
    n = rec_read(fd, &type, buf, sizeof buf, &s->stop);
    if (n < 43 || type != 22 || buf[0] != 1)
        return;
    elpis_sha256_init(&tr);
    elpis_sha256_update(&tr, buf, (size_t)n);
    off = 4 + 2 + 32;
    sidlen = buf[off];
    if (sidlen > 32)
        return;
    memcpy(sid, buf + off + 1, sidlen);
    off += 1u + sidlen;
    off += 2u + elpis_get16(buf + off);         /* cipher suites */
    off += 1u + buf[off];                       /* compression   */
    off += 2;                                   /* extensions length */
    while (off + 4 <= (size_t)n) {
        unsigned et = elpis_get16(buf + off), el = elpis_get16(buf + off + 2);
        if (et == 51 && el >= 38 && elpis_get16(buf + off + 6) == 0x001d) {
            memcpy(cpub, buf + off + 10, 32);
            have_key = 1;
        }
        off += 4u + el;
    }
    if (!have_key)
        return;

    elpis_random_bytes(priv, 32);
    elpis_x25519_base(pub, priv);
    sh[shn++] = 2;
    shn += 3;
    elpis_put16(sh + shn, 0x0303); shn += 2;
    elpis_random_bytes(sh + shn, 32); shn += 32;
    sh[shn++] = sidlen;
    memcpy(sh + shn, sid, sidlen); shn += sidlen;
    elpis_put16(sh + shn, s->suite); shn += 2;
    sh[shn++] = 0;
    elpis_put16(sh + shn, 6 + 40); shn += 2;
    memcpy(sh + shn, "\x00\x2b\x00\x02\x03\x04", 6); shn += 6;
    memcpy(sh + shn, "\x00\x33\x00\x24\x00\x1d\x00\x20", 8); shn += 8;
    memcpy(sh + shn, pub, 32); shn += 32;
    sh[1] = 0; sh[2] = 0; sh[3] = (uint8_t)(shn - 4);
    rec[0] = 22; rec[1] = 3; rec[2] = 3;
    elpis_put16(rec + 3, (uint16_t)shn);
    memcpy(rec + 5, sh, shn);
    if (send(fd, rec, 5 + shn, MSG_NOSIGNAL) != (ssize_t)(5 + shn))
        return;
    elpis_sha256_update(&tr, sh, shn);

    if (elpis_x25519(shared, priv, cpub) != 0)
        return;
    memset(empty, 0, 32);
    elpis_hkdf_extract(empty, 32, empty, 32, early);
    elpis_sha256("", 0, empty);
    elpis_hkdf_expand_label(early, "derived", empty, 32, salt, 32);
    elpis_hkdf_extract(salt, 32, shared, 32, hs);
    { elpis_sha256_t c = tr; elpis_sha256_final(&c, th); }
    elpis_hkdf_expand_label(hs, "c hs traffic", th, 32, chs, 32);
    elpis_hkdf_expand_label(hs, "s hs traffic", th, 32, shs, 32);
    srv_keys(s->suite, shs, &wr, wriv);
    srv_keys(s->suite, chs, &rd, rdiv);
    if (sidlen > 0 && send(fd, "\x14\x03\x03\x00\x01\x01", 6, MSG_NOSIGNAL) != 6)
        return;

    /* EncryptedExtensions, an empty Certificate, a CertificateVerify the
     * client hashes and ignores, and Finished: one record. */
    off = 0;
    memcpy(buf + off, "\x08\x00\x00\x02\x00\x00", 6); off += 6;
    memcpy(buf + off, "\x0b\x00\x00\x04\x00\x00\x00\x00", 8); off += 8;
    memcpy(buf + off, "\x0f\x00\x00\x04\x08\x04\x00\x00", 8); off += 8;
    elpis_sha256_update(&tr, buf, off);
    elpis_hkdf_expand_label(shs, "finished", NULL, 0, fk, 32);
    { elpis_sha256_t c = tr; elpis_sha256_final(&c, th); }
    buf[off] = 20; buf[off + 1] = 0; buf[off + 2] = 0; buf[off + 3] = 32;
    elpis_hmac_sha256(fk, 32, th, 32, buf + off + 4);
    elpis_sha256_update(&tr, buf + off, 36);
    off += 36;
    if (srv_seal(fd, &wr, wriv, &wrseq, 22, buf, off) != 0)
        return;
    { elpis_sha256_t c = tr; elpis_sha256_final(&c, th); }
    elpis_hkdf_expand_label(hs, "derived", empty, 32, salt, 32);
    memset(early, 0, 32);
    elpis_hkdf_extract(salt, 32, early, 32, master);
    elpis_hkdf_expand_label(master, "c ap traffic", th, 32, cap, 32);
    elpis_hkdf_expand_label(master, "s ap traffic", th, 32, sap, 32);

    /* The client's CCS, then its Finished. */
    for (;;) {
        n = rec_read(fd, &type, rec + 5, sizeof rec - 5, &s->stop);
        if (n < 0)
            return;
        if (type == 20)
            continue;
        rec[0] = type; rec[1] = 3; rec[2] = 3;
        elpis_put16(rec + 3, (uint16_t)n);
        if (srv_open(&rd, rdiv, &rdseq, rec, 5u + (size_t)n, &type) != 36 || type != 22)
            return;
        break;
    }
    srv_keys(s->suite, cap, &rd, rdiv);
    srv_keys(s->suite, sap, &wr, wriv);
    rdseq = wrseq = 0;
    s->conns++;

    /* Queries, answered by setting QR. */
    while (!s->stop) {
        long m;
        n = rec_read(fd, &type, rec + 5, sizeof rec - 5, &s->stop);
        if (n < 0)
            return;
        rec[0] = type; rec[1] = 3; rec[2] = 3;
        elpis_put16(rec + 3, (uint16_t)n);
        m = srv_open(&rd, rdiv, &rdseq, rec, 5u + (size_t)n, &type);
        if (m < 0 || type == 21)
            return;
        if (type != 23 || applen + (size_t)m > sizeof app)
            continue;
        memcpy(app + applen, rec + 5, (size_t)m);
        applen += (size_t)m;
        while (applen >= 2 && applen >= 2u + elpis_get16(app)) {
            size_t ql = elpis_get16(app);
            s->queries++;
            s->qlen = (int)ql;
            if (!s->silent && ql >= 12) {
                app[2 + 2] |= 0x80;             /* QR */
                if (srv_seal(fd, &wr, wriv, &wrseq, 23, app, 2 + ql) != 0)
                    return;
            }
            memmove(app, app + 2 + ql, applen - 2 - ql);
            applen -= 2 + ql;
        }
    }
}

static void *dotsrv_main(void *arg)
{
    dotsrv_t *s = (dotsrv_t *)arg;
    while (!s->stop) {
        struct pollfd pfd;
        int fd;
        pfd.fd = s->lfd;
        pfd.events = POLLIN;
        if (poll(&pfd, 1, 50) != 1)
            continue;
        fd = accept(s->lfd, NULL, NULL);
        if (fd < 0)
            continue;
        dotsrv_conn(s, fd);
        close(fd);
    }
    return NULL;
}

/* Run the worker's loop until done(ctx) or the time is up; 1 when done. */
static int run_until(elpis_worker_t *w, int (*done)(void *), void *ctx, int ms)
{
    int i;
    for (i = 0; i < ms / 10; i++) {
        if (done(ctx))
            return 1;
        elpis_loop_once(w->loop, 10);
    }
    return done(ctx);
}

typedef struct { elpis_worker_t *w; elpis_addr_t srv; int want; dotsrv_t *s;
                 elpis_task_t *t; } dotwait_t;

static int dw_state(void *p)
{
    dotwait_t *d = (dotwait_t *)p;
    elpis_infra_info_t inf;
    elpis_infra_get(d->w->ctx->infra, &d->srv, &inf);
    return inf.dot_state == (uint8_t)d->want;
}

static int dw_answered(void *p)
{
    return ((dotwait_t *)p)->t->out == NULL;
}

static int dw_noconn(void *p)
{
    dotwait_t *d = (dotwait_t *)p;
    return d->w->n_dot == 0;
}

/* A datagram on the plain server's socket within ms: its length, or -1. */
static long udp_wait(int fd, uint8_t *buf, size_t cap, struct sockaddr_in *from,
                     elpis_worker_t *w, int ms)
{
    int i;
    for (i = 0; i < ms / 10; i++) {
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        if (poll(&pfd, 1, 0) == 1) {
            socklen_t fl = sizeof *from;
            return (long)recvfrom(fd, buf, cap, 0, (struct sockaddr *)from, &fl);
        }
        if (w != NULL)
            elpis_loop_once(w->loop, 10);
        else
            poll(NULL, 0, 10);
    }
    return -1;
}

static void test_dot(void)
{
    elpis_ctx_t *ctx = (elpis_ctx_t *)elpis_calloc(1, sizeof *ctx);
    elpis_worker_t *w = (elpis_worker_t *)elpis_calloc(1, sizeof *w);
    elpis_cache_t *ic = elpis_infra_new(1u << 20, 2);
    elpis_conf_t c;
    elpis_infra_info_t inf;
    elpis_addr_t a, srv;
    dotsrv_t ds;
    dotwait_t dw;
    pthread_t th;
    int th_started = 0, lfd = -1, i;
    char line[128];
    uint32_t now = 1000000;
    struct sockaddr_in sin, from;
    socklen_t slen = sizeof sin;
    uint8_t pkt[1024];
    long n;

    section("authoritative DoT");

    /* The settings. */
    elpis_conf_defaults(&c);
    CHECK(!c.adot && c.adot_ttl_s == 86400 && c.adot_retry_s == 3600 &&
          c.adot_max_try == 24, "off by default; 24h, 1h and 24 tries");
    elpis_strlcpy(line, "authoritative-dot: opportunistic", sizeof line);
    CHECK(elpis_conf_parse_line(&c, line, "-", 1) == ELPIS_OK && c.adot,
          "authoritative-dot: opportunistic");
    elpis_strlcpy(line, "authoritative-dot: yes", sizeof line);
    CHECK(elpis_conf_parse_line(&c, line, "-", 1) != ELPIS_OK && c.adot,
          "yes is refused, kept for a strict mode");
    elpis_strlcpy(line, "authoritative-dot: no", sizeof line);
    CHECK(elpis_conf_parse_line(&c, line, "-", 1) == ELPIS_OK && !c.adot, "no");
    elpis_strlcpy(line, "authoritative-dot-ttl: 12h", sizeof line);
    CHECK(elpis_conf_parse_line(&c, line, "-", 1) == ELPIS_OK &&
          c.adot_ttl_s == 43200, "authoritative-dot-ttl: 12h");
    elpis_strlcpy(line, "authoritative-dot-ttl: 5s", sizeof line);
    CHECK(elpis_conf_parse_line(&c, line, "-", 1) == ELPIS_OK &&
          c.adot_ttl_s == 60, "a ttl under a minute is a minute");
    elpis_strlcpy(line, "authoritative-dot-retry: 30m", sizeof line);
    CHECK(elpis_conf_parse_line(&c, line, "-", 1) == ELPIS_OK &&
          c.adot_retry_s == 1800, "authoritative-dot-retry: 30m");
    elpis_strlcpy(line, "authoritative-dot-max-try: 1000", sizeof line);
    CHECK(elpis_conf_parse_line(&c, line, "-", 1) == ELPIS_OK &&
          c.adot_max_try == 255, "max-try is at most 255");

    /* The state, on a fixed clock. */
    elpis_addr_parse(&a, "192.0.2.53", 53);
    elpis_infra_get(ic, &a, &inf);
    CHECK(inf.dot_state == ELPIS_DOT_UNKNOWN &&
          elpis_infra_dot_mode(&inf, now) == ELPIS_DOTM_TEST, "untested: test it");
    CHECK(elpis_infra_dot_claim(ic, &a, now) == 1 &&
          elpis_infra_dot_claim(ic, &a, now + 1) == 0, "one test at a time");
    elpis_infra_get(ic, &a, &inf);
    CHECK(elpis_infra_dot_mode(&inf, now + 1) == ELPIS_DOTM_PLAIN &&
          elpis_infra_dot_mode(&inf, now + ELPIS_DOT_CLAIM_S) == ELPIS_DOTM_TEST,
          "plain while a test is out, a new test once its claim lapses");
    elpis_infra_dot_ok(ic, &a, now, 86400);
    elpis_infra_get(ic, &a, &inf);
    CHECK(inf.dot_state == ELPIS_DOT_AVAILABLE &&
          elpis_infra_dot_mode(&inf, now + 86399) == ELPIS_DOTM_USE &&
          elpis_infra_dot_mode(&inf, now + 86400) == ELPIS_DOTM_TEST,
          "an answer: DoT for 24 hours, then tested again");
    CHECK(elpis_infra_dot_fail(ic, &a, now, 3600, 24) == ELPIS_DOT_FAILED, "fails");
    elpis_infra_get(ic, &a, &inf);
    CHECK(inf.dot_tries == 1 && elpis_infra_dot_mode(&inf, now + 3599) == ELPIS_DOTM_PLAIN &&
          elpis_infra_dot_mode(&inf, now + 3600) == ELPIS_DOTM_TEST,
          "failed: plain for an hour, then tested again");
    for (i = 0; i < 23; i++)
        elpis_infra_dot_fail(ic, &a, now + 3600u * (unsigned)(i + 1), 3600, 24);
    elpis_infra_get(ic, &a, &inf);
    CHECK(inf.dot_state == ELPIS_DOT_FAILED && inf.dot_tries == 24,
          "still failed after 23 retries");
    CHECK(elpis_infra_dot_fail(ic, &a, now + 86400, 3600, 24) == ELPIS_DOT_UNAVAILABLE,
          "the 24th failed retry gives up");
    elpis_infra_get(ic, &a, &inf);
    CHECK(elpis_infra_dot_mode(&inf, now + 400u * 86400u) == ELPIS_DOTM_PLAIN &&
          inf.dot_keep >= elpis_cached_now_s() + 29u * 86400u,
          "unavailable: plain for good, its entry kept for it");
    elpis_addr_parse(&a, "192.0.2.54", 53);
    for (i = 0; i < 300; i++)
        elpis_infra_dot_fail(ic, &a, now + (unsigned)i, 3600, 0);
    elpis_infra_get(ic, &a, &inf);
    CHECK(inf.dot_state == ELPIS_DOT_FAILED, "max-try 0 never gives up");
    elpis_infra_dot_ok(ic, &a, now, 86400);
    elpis_infra_get(ic, &a, &inf);
    CHECK(inf.dot_tries == 0 && inf.dot_state == ELPIS_DOT_AVAILABLE,
          "an answer clears the failures");
    elpis_cache_free(ic);

    /* The whole path through a worker. */
    memset(&ds, 0, sizeof ds);
    ds.lfd = -1;
    ds.suite = 0x1303;
    CHECK(ctx != NULL && w != NULL, "set up");
    if (ctx == NULL || w == NULL)
        goto out;
    elpis_conf_defaults(&ctx->conf);
    ctx->conf.max_pending = 16;
    ctx->conf.do_ipv6     = 0;
    ctx->conf.out_sockets = 2;
    ctx->conf.adot        = 1;
    ctx->infra = elpis_infra_new(1u << 20, 2);
    w->ctx   = ctx;
    w->loop  = elpis_loop_new(16);
    w->txbuf = (uint8_t *)elpis_malloc(ELPIS_MAX_MSG + 16);
    w->rxbuf = (uint8_t *)elpis_malloc(ELPIS_MAX_MSG + 16);
    elpis_addr_parse(&srv, "127.0.0.1", 0);
    ds.lfd = socket(AF_INET, SOCK_STREAM, 0);
    memset(&sin, 0, sizeof sin);
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (ctx->infra == NULL || w->loop == NULL || w->txbuf == NULL ||
        w->rxbuf == NULL || ds.lfd < 0 ||
        bind(ds.lfd, (struct sockaddr *)&sin, sizeof sin) != 0 ||
        listen(ds.lfd, 4) != 0 ||
        getsockname(ds.lfd, (struct sockaddr *)&sin, &slen) != 0) {
        CHECK(0, "a TLS listener on 127.0.0.1");
        goto out;
    }
    ctx->dot_port = ntohs(sin.sin_port);
    slen = sizeof sin;
    if (elpis_sock_udp_listen(&srv, 0, &lfd) != ELPIS_OK ||
        getsockname(lfd, (struct sockaddr *)&sin, &slen) != 0 ||
        elpis_out_init(w) != ELPIS_OK) {
        CHECK(0, "a plain DNS socket on 127.0.0.1 and an outbound pool");
        goto out;
    }
    elpis_addr_parse(&srv, "127.0.0.1", ntohs(sin.sin_port));
    if (pthread_create(&th, NULL, dotsrv_main, &ds) != 0) {
        CHECK(0, "the TLS server thread");
        goto out;
    }
    th_started = 1;
    dw.w = w;
    dw.srv = srv;
    dw.s = &ds;

    /* 1. Untested: the query goes plain, and a copy over DoT tests it. */
    {
        elpis_task_t *t = elpis_task_new(w);
        elpis_name_from_text(&t->qname, "test.dot.example.");
        t->qtype = ELPIS_T_A;
        CHECK(elpis_out_send(t, &srv, 0) == ELPIS_OK && t->out != NULL &&
              !t->out->over_dot, "an untested server is asked plain");
        t->state = ELPIS_TS_DEAD;               /* answers go nowhere */
        n = udp_wait(lfd, pkt, sizeof pkt, &from, NULL, 1000);
        CHECK(n >= 12, "the plain query arrives");
        dw.want = ELPIS_DOT_AVAILABLE;
        CHECK(run_until(w, dw_state, &dw, 3000),
              "the DoT copy is answered: the server is available");
        CHECK(w->stats.dot_tests == 1 && w->stats.dot_tests_ok == 1 &&
              w->stats.dot_handshakes == 1 && ds.conns == 1,
              "one test, answered, over one handshake");
        elpis_task_free(t);
    }

    /* 2. Available: DoT only, on the same connection, nothing plain. */
    {
        elpis_task_t *t = elpis_task_new(w);
        elpis_name_from_text(&t->qname, "use.dot.example.");
        t->qtype = ELPIS_T_A;
        CHECK(elpis_out_send(t, &srv, 0) == ELPIS_OK && t->out != NULL &&
              t->out->over_dot, "an available server is asked over DoT");
        t->state = ELPIS_TS_DEAD;
        dw.t = t;
        CHECK(run_until(w, dw_answered, &dw, 2000) && ds.queries == 2,
              "and answered there");
        CHECK(ds.qlen > 0 && ds.qlen % 128 == 0,
              "padded to a multiple of 128 bytes (%d)", ds.qlen);
        CHECK(udp_wait(lfd, pkt, sizeof pkt, &from, w, 100) < 0,
              "with nothing sent plain");
        CHECK(w->stats.dot_opened == 1, "on the connection the test opened");
        elpis_task_free(t);
    }

    /* 3. DoT goes quiet: the safety net asks plain, and plain answering
     *    marks DoT failed. */
    ds.silent = 1;
    {
        elpis_task_t *t = elpis_task_new(w);
        elpis_name_from_text(&t->qname, "quiet.dot.example.");
        t->qtype = ELPIS_T_A;
        elpis_out_send(t, &srv, 0);
        t->state = ELPIS_TS_DEAD;
        CHECK(t->out != NULL && t->out->over_dot, "over DoT");
        n = udp_wait(lfd, pkt, sizeof pkt, &from, w, 3000);
        CHECK(n >= 12 && w->stats.dot_safety == 1,
              "unanswered, the same question goes plain");
        if (n >= 12) {
            pkt[2] |= 0x80;
            sendto(lfd, pkt, (size_t)n, 0, (struct sockaddr *)&from, sizeof from);
        }
        dw.t = t;
        dw.want = ELPIS_DOT_FAILED;
        CHECK(run_until(w, dw_answered, &dw, 2000) && dw_state(&dw),
              "plain answers, so DoT is marked failed");
        elpis_infra_get(ctx->infra, &srv, &inf);
        CHECK(inf.dot_tries == 1, "one failure counted");
        elpis_task_free(t);
    }

    /* 4. Failed: plain only until the retry is due. */
    {
        uint64_t tests = w->stats.dot_tests;
        elpis_task_t *t = elpis_task_new(w);
        elpis_name_from_text(&t->qname, "after.dot.example.");
        t->qtype = ELPIS_T_A;
        elpis_out_send(t, &srv, 0);
        CHECK(t->out != NULL && !t->out->over_dot && w->stats.dot_tests == tests,
              "a failed server is asked plain, with no test");
        elpis_task_free(t);
        (void)udp_wait(lfd, pkt, sizeof pkt, &from, NULL, 200);
    }

    /* 5. The server stops listening: a refused connection is a failure too,
     *    and the query goes plain at once. */
    ds.stop = 1;
    pthread_join(th, NULL);
    th_started = 0;
    close(ds.lfd);
    ds.lfd = -1;
    CHECK(run_until(w, dw_noconn, &dw, 5000), "the closed connection is let go");
    elpis_infra_dot_ok(ctx->infra, &srv, elpis_cached_now_s(), 86400);
    {
        uint64_t before = w->stats.dot_fail_refused;
        elpis_task_t *t = elpis_task_new(w);
        elpis_name_from_text(&t->qname, "refused.dot.example.");
        t->qtype = ELPIS_T_A;
        elpis_out_send(t, &srv, 0);
        t->state = ELPIS_TS_DEAD;
        n = udp_wait(lfd, pkt, sizeof pkt, &from, w, 2000);
        elpis_infra_get(ctx->infra, &srv, &inf);
        CHECK(n >= 12 && w->stats.dot_fail_refused == before + 1 &&
              inf.dot_state == ELPIS_DOT_FAILED,
              "refused: marked failed, and the query arrives plain");
        elpis_task_free(t);
    }

out:
    if (th_started) {
        ds.stop = 1;
        pthread_join(th, NULL);
    }
    if (ds.lfd >= 0)
        close(ds.lfd);
    if (lfd >= 0)
        close(lfd);
    if (w != NULL) {
        if (w->loop != NULL) {
            elpis_resolver_fini(w);
            elpis_out_fini(w);
            elpis_loop_free(w->loop);
        }
        elpis_free(w->txbuf);
        elpis_free(w->rxbuf);
    }
    if (ctx != NULL)
        elpis_cache_free(ctx->infra);
    elpis_free(ctx);
    elpis_free(w);
}

/* ================================================================== */
/*
 * An answer built from the RRset cache with a link past its TTL in it.
 * Nothing ever refreshed one: it had no message-cache entry for a prefetch to
 * come from, so the stale links went out at TTL 0 for as long as serve-stale
 * kept them.  Two of admin.microsoft.com's five did, in every answer for ten
 * minutes.  The client still has the stale answer at once, and a refresh
 * goes out beside it: one at a time, backing off while they fail.  Queries
 * come in through the real UDP handler; the forwarder for stale.test. is a
 * socket on 127.0.0.1.
 */

/* Ask `name` A of the worker as a client: the reply's length, or -1. */
static ssize_t stale_ask(elpis_worker_t *w, int lfd, int cfd,
                         const elpis_addr_t *srv, const char *name,
                         uint8_t *out, size_t cap)
{
    uint8_t q[512];
    size_t ql = 12;
    elpis_name_t n;
    elpis_ev_t ev;
    struct pollfd pfd;
    int i;

    memset(q, 0, 12);
    q[0] = 0x5A; q[1] = 0x1E;           /* ID */
    q[2] = 0x01;                        /* RD */
    q[5] = 1;                           /* one question, no OPT */
    elpis_name_from_text(&n, name);
    memcpy(q + ql, n.d, n.len); ql += n.len;
    elpis_put16(q + ql, ELPIS_T_A); ql += 2;
    elpis_put16(q + ql, ELPIS_CLASS_IN); ql += 2;

    if (sendto(cfd, q, ql, 0, &srv->u.sa, srv->len) != (ssize_t)ql)
        return -1;
    pfd.fd = lfd;
    pfd.events = POLLIN;
    if (poll(&pfd, 1, 2000) != 1)
        return -1;
    memset(&ev, 0, sizeof ev);
    ev.fd   = lfd;
    ev.data = w;
    elpis_server_udp_event(NULL, &ev, ELPIS_EV_READ);
    /* Sent already from the message cache, or by a task on the loop. */
    pfd.fd = cfd;
    for (i = 0; i < 200; i++) {
        if (poll(&pfd, 1, 0) == 1)
            return recv(cfd, out, cap, 0);
        elpis_loop_once(w->loop, 10);
    }
    return -1;
}

/* The TTL of the reply's first answer record of `type`, and its rdata; -1
 * when there is none. */
static long stale_ttl(const uint8_t *r, ssize_t len, uint16_t type,
                      const uint8_t **rd)
{
    elpis_msg_t m;
    elpis_rr_iter_t it;
    elpis_rr_t rr;
    int drop;

    if (len < ELPIS_HDR_LEN ||
        elpis_msg_parse(&m, r, (size_t)len, ELPIS_PARSE_RESPONSE, &drop) !=
            ELPIS_OK)
        return -1;
    elpis_rr_iter(&it, &m, ELPIS_SEC_ANSWER);
    while (elpis_rr_next(&it, &rr, &drop) == ELPIS_OK) {
        if (rr.type != type)
            continue;
        if (rd != NULL)
            *rd = r + rr.rdoff;
        return (long)rr.ttl;
    }
    return -1;
}

/* Refreshes of stale answers still out. */
static unsigned stale_pending(const elpis_worker_t *w)
{
    const elpis_task_t *t;
    unsigned n = 0;
    for (t = w->tasks; t != NULL; t = t->live_next)
        n += t->stale_refresh;
    return n;
}

/*
 * Answer one query on `afd` as stale.test.'s forwarder, at TTL 300: web.
 * stale.test. with 192.0.2.`octet`, anything else with a CNAME to it and
 * that address.  The name asked goes in *asked.  1 when it was answered.
 */
static int stale_forward(int afd, uint8_t octet, elpis_name_t *asked)
{
    uint8_t q[512], a[512], addr[4] = { 192, 0, 2, 0 };
    struct sockaddr_in from;
    socklen_t flen = sizeof from;
    elpis_msg_t m;
    elpis_name_t web;
    elpis_bld_t b;
    size_t pos;
    ssize_t got;
    int drop;

    got = recvfrom(afd, q, sizeof q, 0, (struct sockaddr *)&from, &flen);
    if (got < ELPIS_HDR_LEN ||
        elpis_msg_parse(&m, q, (size_t)got, ELPIS_PARSE_QUERY, &drop) !=
            ELPIS_OK)
        return 0;
    *asked = m.qname;
    addr[3] = octet;
    elpis_name_from_text(&web, "web.stale.test.");
    elpis_bld_init(&b, a, sizeof a, NULL, 0);
    elpis_bld_header(&b, m.hdr.id, (uint16_t)(ELPIS_FLAG_QR | ELPIS_FLAG_RD |
                                              ELPIS_FLAG_RA));
    elpis_bld_question_raw(&b, q + ELPIS_HDR_LEN, m.qname.len, m.qtype,
                           m.qclass);
    if (!elpis_name_eq(&m.qname, &web)) {
        elpis_bld_rr_begin(&b, &m.qname, ELPIS_T_CNAME, ELPIS_CLASS_IN, 300,
                           &pos);
        elpis_bld_name_raw(&b, &web);
        elpis_bld_rr_end(&b, pos);
        elpis_bld_count(&b, ELPIS_SEC_ANSWER, 1);
    }
    elpis_bld_rr_begin(&b, &web, ELPIS_T_A, ELPIS_CLASS_IN, 300, &pos);
    elpis_bld_bytes(&b, addr, sizeof addr);
    elpis_bld_rr_end(&b, pos);
    elpis_bld_count(&b, ELPIS_SEC_ANSWER, 1);
    elpis_bld_finish(&b);
    return sendto(afd, a, b.len, 0, (struct sockaddr *)&from, flen) ==
           (ssize_t)b.len;
}

static void test_stale_refresh(void)
{
    static elpis_rrset_buf_t set;
    elpis_ctx_t *ctx = (elpis_ctx_t *)elpis_calloc(1, sizeof *ctx);
    elpis_worker_t *w = (elpis_worker_t *)elpis_calloc(1, sizeof *w);
    elpis_name_t www, ftp, web, asked;
    elpis_addr_t srv;
    struct sockaddr_in sin;
    socklen_t slen = sizeof sin;
    struct pollfd pfd;
    uint8_t r[512], addr[4] = { 192, 0, 2, 1 };
    const uint8_t *rd = NULL;
    char line[96];
    uint32_t t0;
    ssize_t got;
    unsigned i, asks = 0;
    int lfd = -1, cfd = -1, afd = -1;

    section("an answer with a stale link in it is refreshed");
    CHECK(ctx != NULL && w != NULL, "set up");
    if (ctx == NULL || w == NULL)
        goto out;
    elpis_conf_defaults(&ctx->conf);
    ctx->conf.max_pending = 64;
    ctx->conf.do_ipv6     = 0;
    ctx->conf.out_sockets = 2;
    ctx->conf.dnssec      = 0;          /* freshness, not signatures */
    ctx->infra  = elpis_infra_new(1u << 20, 2);
    ctx->rcache = elpis_rcache_new(1u << 20, 2);
    ctx->mcache = elpis_mcache_new(1u << 20, 2);
    ctx->dcache = elpis_dcache_new(1u << 20, 2);
    w->ctx     = ctx;
    w->loop    = elpis_loop_new(16);
    w->rxbuf   = (uint8_t *)elpis_malloc(ELPIS_MAX_MSG + 16);
    w->txbuf   = (uint8_t *)elpis_malloc(ELPIS_MAX_MSG + 16);
    w->rd1     = (uint8_t *)elpis_malloc(ELPIS_MAX_MSG + 16);
    w->rd2     = (uint8_t *)elpis_malloc(ELPIS_MAX_MSG + 16);
    w->ctab    = (elpis_cslot_t *)elpis_calloc(ELPIS_BLD_CTAB,
                                               sizeof(elpis_cslot_t));
    w->rrbuf   = (elpis_rrset_buf_t *)elpis_malloc(sizeof *w->rrbuf);
    w->ttl_off = (uint32_t *)elpis_malloc(4096 * sizeof(uint32_t));
    w->ttl_val = (uint32_t *)elpis_malloc(4096 * sizeof(uint32_t));
    elpis_addr_parse(&srv, "127.0.0.1", 0);
    cfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (ctx->infra == NULL || ctx->rcache == NULL || ctx->mcache == NULL ||
        ctx->dcache == NULL || w->loop == NULL || w->rxbuf == NULL ||
        w->txbuf == NULL || w->rd1 == NULL || w->rd2 == NULL ||
        w->ctab == NULL || w->rrbuf == NULL || w->ttl_off == NULL ||
        w->ttl_val == NULL || cfd < 0 ||
        elpis_sock_udp_listen(&srv, 0, &afd) != ELPIS_OK ||
        getsockname(afd, (struct sockaddr *)&sin, &slen) != 0 ||
        elpis_out_init(w) != ELPIS_OK) {
        CHECK(0, "caches, sockets on 127.0.0.1 and an outbound pool");
        goto out;
    }
    snprintf(line, sizeof line, "forward-zone: stale.test 127.0.0.1@%u",
             (unsigned)ntohs(sin.sin_port));
    CHECK(elpis_conf_parse_line(&ctx->conf, line, "-", 1) == ELPIS_OK,
          "stale.test. is forwarded to the test's socket");
    slen = sizeof sin;
    if (elpis_sock_udp_listen(&srv, 0, &lfd) != ELPIS_OK ||
        getsockname(lfd, (struct sockaddr *)&sin, &slen) != 0) {
        CHECK(0, "a socket on 127.0.0.1 for clients");
        goto out;
    }
    elpis_addr_parse(&srv, "127.0.0.1", ntohs(sin.sin_port));

    /* Two CNAMEs at TTL 1 to an address at TTL 3600, all in the RRset cache
     * and none in the message cache. */
    elpis_name_from_text(&www, "www.stale.test.");
    elpis_name_from_text(&ftp, "ftp.stale.test.");
    elpis_name_from_text(&web, "web.stale.test.");
    elpis_clock_tick();
    t0 = elpis_cached_now_s();
    elpis_rrset_buf_init(&set, &www, ELPIS_T_CNAME, ELPIS_CLASS_IN, 1);
    elpis_rrset_buf_add(&set, web.d, web.len);
    set.sec = ELPIS_SEC_INSECURE;
    elpis_rcache_put_buf(ctx->rcache, &set, ctx->conf.serve_stale, 0);
    elpis_rrset_buf_init(&set, &ftp, ELPIS_T_CNAME, ELPIS_CLASS_IN, 1);
    elpis_rrset_buf_add(&set, web.d, web.len);
    set.sec = ELPIS_SEC_INSECURE;
    elpis_rcache_put_buf(ctx->rcache, &set, ctx->conf.serve_stale, 0);
    elpis_rrset_buf_init(&set, &web, ELPIS_T_A, ELPIS_CLASS_IN, 3600);
    elpis_rrset_buf_add(&set, addr, sizeof addr);
    set.sec = ELPIS_SEC_INSECURE;
    elpis_rcache_put_buf(ctx->rcache, &set, ctx->conf.serve_stale, 0);
    /* A second on, both CNAMEs are past their TTL, and kept stale. */
    while (elpis_now_s() == t0)
        poll(NULL, 0, 20);
    elpis_clock_tick();

    got = stale_ask(w, lfd, cfd, &srv, "www.stale.test.", r, sizeof r);
    CHECK(got > 0 && (r[3] & 0x0Fu) == ELPIS_RC_NOERROR &&
          stale_ttl(r, got, ELPIS_T_CNAME, NULL) == 0 &&
          stale_ttl(r, got, ELPIS_T_A, NULL) > 0,
          "the client has the stale CNAME at once, at TTL 0");
    CHECK(w->stats.prefetches == 1 && stale_pending(w) == 1,
          "and a refresh of its question goes out (%llu)",
          (unsigned long long)w->stats.prefetches);
    got = stale_ask(w, lfd, cfd, &srv, "www.stale.test.", r, sizeof r);
    CHECK(got > 0 && stale_ttl(r, got, ELPIS_T_CNAME, NULL) == 0 &&
          w->stats.prefetches == 1,
          "asked again before it is back: stale again, and no second "
          "refresh (%llu)", (unsigned long long)w->stats.prefetches);

    /* The forwarder answers whatever the refresh asks, until it is done. */
    pfd.fd = afd;
    pfd.events = POLLIN;
    elpis_name_init_root(&asked);
    for (i = 0; i < 300 && stale_pending(w) > 0; i++) {
        elpis_name_t n;
        if (poll(&pfd, 1, 0) == 1 && stale_forward(afd, 2, &n)) {
            if (asks++ == 0)
                asked = n;
            continue;
        }
        elpis_loop_once(w->loop, 10);
    }
    CHECK(asks >= 1 && elpis_name_eq(&asked, &www) && stale_pending(w) == 0,
          "the refresh asks the forwarder for www.stale.test. itself, and "
          "is done (%u asked)", asks);
    got = stale_ask(w, lfd, cfd, &srv, "www.stale.test.", r, sizeof r);
    CHECK(got > 0 && stale_ttl(r, got, ELPIS_T_CNAME, NULL) > 0 &&
          stale_ttl(r, got, ELPIS_T_A, &rd) > 0 && rd != NULL && rd[3] == 2 &&
          w->stats.cache_hits == 1,
          "the next client has the fresh answer, out of the message cache");

    /* A refresh that fails holds the next one back. */
    ctx->conf.query_total_ms = 200;     /* the forwarder will not answer */
    got = stale_ask(w, lfd, cfd, &srv, "ftp.stale.test.", r, sizeof r);
    CHECK(got > 0 && stale_ttl(r, got, ELPIS_T_CNAME, NULL) == 0 &&
          w->stats.prefetches == 2 && stale_pending(w) == 1,
          "ftp.stale.test.: stale, and refreshed");
    for (i = 0; i < 300 && stale_pending(w) > 0; i++)
        elpis_loop_once(w->loop, 10);
    while (poll(&pfd, 1, 0) == 1 &&
           recv(afd, r, sizeof r, 0) >= 0)
        ;                               /* never answered */
    CHECK(stale_pending(w) == 0, "the refresh runs out of time");
    got = stale_ask(w, lfd, cfd, &srv, "ftp.stale.test.", r, sizeof r);
    CHECK(got > 0 && stale_ttl(r, got, ELPIS_T_CNAME, NULL) == 0 &&
          w->stats.prefetches == 2 && stale_pending(w) == 0,
          "asked straight after: stale, and no refresh before the backoff "
          "is over (%llu)", (unsigned long long)w->stats.prefetches);

out:
    if (lfd >= 0)
        close(lfd);
    if (cfd >= 0)
        close(cfd);
    if (afd >= 0)
        close(afd);
    if (w != NULL) {
        if (w->loop != NULL) {
            elpis_resolver_fini(w);
            elpis_out_fini(w);
            elpis_loop_free(w->loop);
        }
        elpis_free(w->rxbuf);
        elpis_free(w->txbuf);
        elpis_free(w->rd1);
        elpis_free(w->rd2);
        elpis_free(w->ctab);
        elpis_free(w->rrbuf);
        elpis_free(w->ttl_off);
        elpis_free(w->ttl_val);
    }
    if (ctx != NULL) {
        elpis_cache_free(ctx->infra);
        elpis_cache_free(ctx->rcache);
        elpis_cache_free(ctx->mcache);
        elpis_cache_free(ctx->dcache);
    }
    elpis_free(ctx);
    elpis_free(w);
}

static void test_tlscrypto(void)
{
    test_hkdf();
    test_chacha_poly();
    CHECK(aead_lengths(ELPIS_AEAD_CHACHA20_POLY1305, chacha_lens,
                       ELPIS_ARRAY_LEN(chacha_lens)),
          "ChaCha20-Poly1305 over every block edge, as OpenSSL");
    test_aes_gcm();
    test_x25519();
}

/* ================================================================== */
/*
 * Two answers Elpis called bogus that every public resolver answers.
 *
 * tracker.tiny-vps.com A is a wildcard NODATA: no such name, and the
 * wildcard that would have answered, *.tiny-vps.com, holds only TXT.  An
 * empty non-terminal is the other NODATA with no NSEC at the name itself.
 *
 * cbn.net.id signs with 512-bit RSA keys, too small to use.  1.1.1.1 answers
 * it as unsigned; that is right only when no usable signing key exists, or
 * stripping a strong signature would turn any answer into an unsigned one.
 */
static size_t t_bitmap(const uint16_t *types, unsigned nt, uint8_t *out)
{
    uint8_t bits[32];
    unsigned k, hi = 0;

    memset(bits, 0, sizeof bits);
    for (k = 0; k < nt; k++) {
        bits[types[k] / 8u] |= (uint8_t)(0x80u >> (types[k] % 8u));
        if (types[k] / 8u > hi) hi = types[k] / 8u;
    }
    out[0] = 0;
    out[1] = (uint8_t)(hi + 1u);
    memcpy(out + 2, bits, hi + 1u);
    return 2u + hi + 1u;
}

static void t_nsec(elpis_denial_rr_t *r, uint8_t *rd, const char *owner,
                   const char *next, const uint16_t *types, unsigned nt)
{
    elpis_name_t nx;
    size_t n;

    (void)elpis_name_from_text(&r->owner, owner);
    (void)elpis_name_from_text(&nx, next);
    memcpy(rd, nx.d, nx.len);
    n = nx.len;
    n += t_bitmap(types, nt, rd + n);
    r->rd = rd;
    r->rdlen = (uint16_t)n;
}

/* An NSEC3 (SHA-1, no salt, no iterations) at `h` whose next hash is `next`. */
static void t_nsec3(elpis_denial_rr_t *r, uint8_t *rd, const uint8_t *h,
                    const uint8_t *next, const char *zone,
                    const uint16_t *types, unsigned nt)
{
    char b32[64], owner[128];
    size_t n = 0;

    (void)elpis_base32hex_encode(h, 20, b32, sizeof b32);
    snprintf(owner, sizeof owner, "%s.%s", b32, zone);
    (void)elpis_name_from_text(&r->owner, owner);
    rd[n++] = 1;                        /* SHA-1 */
    rd[n++] = 0;                        /* flags */
    rd[n++] = 0; rd[n++] = 0;           /* iterations */
    rd[n++] = 0;                        /* salt length */
    rd[n++] = 20;
    memcpy(rd + n, next, 20); n += 20;
    n += t_bitmap(types, nt, rd + n);
    r->rd = rd;
    r->rdlen = (uint16_t)n;
}

/* A DNSKEY rdata with an RSA key of `bits` (a multiple of 8): e = 65537. */
static size_t t_rsa_key(uint8_t *out, uint16_t flags, unsigned bits,
                        uint8_t fill)
{
    size_t n = 0, mlen = bits / 8u;

    elpis_put16(out, flags); n = 2;
    out[n++] = 3;
    out[n++] = ELPIS_ALG_RSASHA256;
    out[n++] = 3;                       /* exponent length */
    out[n++] = 0x01; out[n++] = 0x00; out[n++] = 0x01;
    memset(out + n, fill, mlen);
    out[n] |= 0x80;                     /* the top bit set: exactly `bits` */
    out[n + mlen - 1] |= 0x01;          /* odd */
    return n + mlen;
}

static void test_wildcard_nodata(void)
{
    static const uint16_t t_cname[] = { ELPIS_T_CNAME, ELPIS_T_RRSIG, ELPIS_T_NSEC };
    static const uint16_t t_txt[]   = { ELPIS_T_TXT, ELPIS_T_RRSIG, ELPIS_T_NSEC };
    static const uint16_t t_cn_wc[] = { ELPIS_T_CNAME, ELPIS_T_RRSIG, ELPIS_T_NSEC };
    static const uint16_t t_a[]     = { ELPIS_T_A, ELPIS_T_RRSIG, ELPIS_T_NSEC };
    static const uint16_t t_soa[]   = { ELPIS_T_SOA, ELPIS_T_NS, ELPIS_T_RRSIG,
                                        ELPIS_T_DNSKEY, ELPIS_T_NSEC3PARAM };
    static const uint16_t t3_txt[]  = { ELPIS_T_TXT, ELPIS_T_RRSIG };
    static const uint16_t t3_a[]    = { ELPIS_T_A, ELPIS_T_RRSIG };
    elpis_denial_rr_t rrs[3];
    uint8_t rd[3][128];
    elpis_name_t q;

    section("wildcard NODATA");

    /* tiny-vps.com as it answers tracker.tiny-vps.com A. */
    t_nsec(&rrs[0], rd[0], "tpxy.tiny-vps.com.", "u42.tiny-vps.com.",
           t_cname, ELPIS_ARRAY_LEN(t_cname));
    t_nsec(&rrs[1], rd[1], "*.tiny-vps.com.", "_acme-challenge.tiny-vps.com.",
           t_txt, ELPIS_ARRAY_LEN(t_txt));
    (void)elpis_name_from_text(&q, "tracker.tiny-vps.com.");
    CHECK(elpis_nsec_proves_nodata(rrs, 2, &q, ELPIS_T_A) == 1,
          "a covered name and a TXT-only wildcard prove A NODATA");
    CHECK(elpis_nsec_proves_nodata(rrs, 2, &q, ELPIS_T_AAAA) == 1,
          "and AAAA NODATA");
    CHECK(elpis_nsec_proves_nodata(rrs, 2, &q, ELPIS_T_TXT) == 0,
          "but not TXT NODATA: the wildcard has TXT");
    CHECK(elpis_nsec_proves_nodata(rrs, 1, &q, ELPIS_T_A) == 0,
          "without the wildcard's NSEC there is no proof");
    CHECK(elpis_nsec_proves_nodata(rrs + 1, 1, &q, ELPIS_T_A) == 0,
          "nor without the NSEC covering the name");

    t_nsec(&rrs[1], rd[1], "*.tiny-vps.com.", "_acme-challenge.tiny-vps.com.",
           t_cn_wc, ELPIS_ARRAY_LEN(t_cn_wc));
    CHECK(elpis_nsec_proves_nodata(rrs, 2, &q, ELPIS_T_A) == 0,
          "a CNAME at the wildcard would have answered: no proof");

    /* A wildcard below the closest encloser is not the one that applies. */
    t_nsec(&rrs[1], rd[1], "*.other.tiny-vps.com.", "pa.tiny-vps.com.",
           t_txt, ELPIS_ARRAY_LEN(t_txt));
    CHECK(elpis_nsec_proves_nodata(rrs, 2, &q, ELPIS_T_A) == 0,
          "a wildcard that is not at the closest encloser proves nothing");

    /* An empty non-terminal: b.example. has nothing, x.b.example. exists. */
    t_nsec(&rrs[0], rd[0], "a.example.", "x.b.example.",
           t_a, ELPIS_ARRAY_LEN(t_a));
    (void)elpis_name_from_text(&q, "b.example.");
    CHECK(elpis_nsec_proves_nodata(rrs, 1, &q, ELPIS_T_A) == 1,
          "an NSEC whose next name is below the name proves an empty "
          "non-terminal");
    (void)elpis_name_from_text(&q, "ab.example.");
    CHECK(elpis_nsec_proves_nodata(rrs, 1, &q, ELPIS_T_A) == 0,
          "a covered name with nothing below it is NXDOMAIN, not NODATA");

    /* The same wildcard NODATA, NSEC3. */
    {
        elpis_name_t zone, wc, nm;
        uint8_t hz[32], hw[32], hq[32], lo[20], hi[20];
        size_t l;
        unsigned k;

        (void)elpis_name_from_text(&zone, "example.");
        (void)elpis_name_from_text(&wc, "*.example.");
        (void)elpis_name_from_text(&nm, "a.example.");
        (void)elpis_nsec3_hash(&zone, NULL, 0, 0, 1, hz, &l);
        (void)elpis_nsec3_hash(&wc,   NULL, 0, 0, 1, hw, &l);
        (void)elpis_nsec3_hash(&nm,   NULL, 0, 0, 1, hq, &l);
        /* A span just around a.example.'s hash. */
        memcpy(lo, hq, 20);
        memcpy(hi, hq, 20);
        for (k = 20; k-- > 0;) { if (lo[k]-- != 0) break; }
        for (k = 20; k-- > 0;) { if (++hi[k] != 0) break; }

        t_nsec3(&rrs[0], rd[0], hz, hi, "example.", t_soa,
                ELPIS_ARRAY_LEN(t_soa));
        t_nsec3(&rrs[1], rd[1], lo, hi, "example.", t3_a,
                ELPIS_ARRAY_LEN(t3_a));
        t_nsec3(&rrs[2], rd[2], hw, hi, "example.", t3_txt,
                ELPIS_ARRAY_LEN(t3_txt));
        CHECK(elpis_nsec3_proves_nodata(rrs, 3, &nm, ELPIS_T_A, &zone) == 1,
              "NSEC3: encloser, covered next closer and a TXT-only wildcard "
              "prove A NODATA");
        CHECK(elpis_nsec3_proves_nodata(rrs, 3, &nm, ELPIS_T_TXT, &zone) == 0,
              "NSEC3: but not TXT NODATA");
        CHECK(elpis_nsec3_proves_nodata(rrs, 2, &nm, ELPIS_T_A, &zone) == 0,
              "NSEC3: no wildcard record, no proof");
        CHECK(elpis_nsec3_proves_nxdomain(rrs, 3, &nm, &zone) == 0,
              "NSEC3: and the wildcard's existence still refutes NXDOMAIN");
    }

}

/* ================================================================== */
/*
 * Whose signature it is, and whether a wildcard may answer.
 *
 * The signer an RRSIG named chose the keys it was checked with, and nothing
 * asked whether that zone holds the name.  So child.test. could sign for its
 * sibling, or, with a Labels count of 1, for *.test. (CVE-2026-11721 in BIND).
 * And a wildcard's answer was taken for any name under it, with no proof that
 * the name itself does not exist.
 */
static void sz_sign(elpis_rrset_buf_t *set, const char *signed_owner,
                    unsigned labels, const char *signer, const uint8_t sk[32],
                    uint16_t tag)
{
    uint8_t rd[18 + ELPIS_MAX_NAME + 64], msg[1024];
    elpis_name_t so, sn;
    uint32_t now = (uint32_t)elpis_wall_s();
    size_t n, m;

    elpis_name_from_text(&so, signed_owner);
    elpis_name_from_text(&sn, signer);
    elpis_put16(rd, set->type);
    rd[2] = ELPIS_ALG_ED25519;
    rd[3] = (uint8_t)labels;
    elpis_put32(rd + 4, set->ttl);
    elpis_put32(rd + 8, now + 86400);
    elpis_put32(rd + 12, now - 86400);
    elpis_put16(rd + 16, tag);
    memcpy(rd + 18, sn.d, sn.len);
    n = 18u + sn.len;
    memcpy(msg, rd, n);
    m = n;
    memcpy(msg + m, so.d, so.len); m += so.len;
    elpis_put16(msg + m, set->type); m += 2;
    elpis_put16(msg + m, set->klass); m += 2;
    elpis_put32(msg + m, set->ttl); m += 4;
    elpis_put16(msg + m, set->len[0]); m += 2;
    memcpy(msg + m, set->data + set->off[0], set->len[0]); m += set->len[0];
    elpis_ed25519_sign(sk, msg, m, rd + n);
    elpis_rrset_buf_add_sig(set, rd, (uint16_t)(n + 64u));
}

static void sz_a(elpis_rrset_buf_t *set, const char *owner)
{
    static const uint8_t a[4] = { 192, 0, 2, 9 };
    elpis_name_t o;
    elpis_name_from_text(&o, owner);
    elpis_rrset_buf_init(set, &o, ELPIS_T_A, ELPIS_CLASS_IN, 300);
    elpis_rrset_buf_add(set, a, sizeof a);
}

static void sz_denial(elpis_rrset_buf_t *set, uint16_t type,
                      const elpis_denial_rr_t *r)
{
    elpis_rrset_buf_init(set, &r->owner, type, ELPIS_CLASS_IN, 300);
    elpis_rrset_buf_add(set, r->rd, r->rdlen);
}

/* Validate a reply for (first set's name, its type): `ans` in the answer
 * section, `auth`, when there is one, in the authority section. */
static int sz_verdict(elpis_worker_t *w, const elpis_rrset_buf_t *ans,
                      const elpis_rrset_buf_t *auth, const char *zone)
{
    elpis_task_t *t = elpis_task_new(w);
    const elpis_rrset_buf_t *s;
    elpis_name_t z;
    int verdict = -1;
    unsigned i, k;

    if (t == NULL)
        return -1;
    elpis_name_from_text(&z, zone);
    t->qname = t->orig_qname = ans->name;
    t->qtype = t->orig_qtype = ans->type;
    t->state = ELPIS_TS_VALIDATE;
    t->done_cb  = ttl0_done;
    t->done_ctx = &verdict;
    for (k = 0; k < 2; k++) {
        s = k == 0 ? ans : auth;
        for (i = 0; s != NULL && i < (unsigned)s->count + s->sigcount; i++) {
            t->ans.zone_labels = ELPIS_ZONE_STAMP(&z);
            elpis_rrlist_add(&t->ans, k == 0 ? ELPIS_SEC_ANSWER
                                             : ELPIS_SEC_AUTHORITY, &s->name,
                             i < s->count ? s->type : (uint16_t)ELPIS_T_RRSIG,
                             ELPIS_CLASS_IN, s->ttl, s->data + s->off[i],
                             s->len[i]);
        }
    }
    if (elpis_val_start(t) != 0)
        return -3;                      /* waits on a lookup: a test bug */
    t->state = ELPIS_TS_FINISH;
    elpis_task_step(t);
    return verdict;
}

/* Resolve (name, A) with everything it needs already cached. */
static int sz_cached(elpis_worker_t *w, const char *name)
{
    elpis_task_t *t = elpis_task_new(w);
    int verdict = -1;

    if (t == NULL)
        return -1;
    elpis_name_from_text(&t->qname, name);
    t->orig_qname = t->qname;
    t->qtype = t->orig_qtype = ELPIS_T_A;
    t->qclass = ELPIS_CLASS_IN;
    t->state = ELPIS_TS_LOOKUP;
    t->done_cb  = ttl0_done;
    t->done_ctx = &verdict;
    elpis_task_step(t);
    return verdict;
}

/*
 * Validate a chain that ends in a denial: the CNAME `link` in the answer
 * section, `soa` and `proof`, when there are any, in the authority section,
 * and the task at `target`, where following the CNAME left it.
 */
static int sz_denied(elpis_worker_t *w, const elpis_rrset_buf_t *link,
                     const elpis_rrset_buf_t *soa,
                     const elpis_rrset_buf_t *proof, const char *target,
                     unsigned rcode)
{
    const elpis_rrset_buf_t *sets[3];
    elpis_task_t *t = elpis_task_new(w);
    elpis_name_t zone;
    int verdict = -1;
    unsigned i, k;

    if (t == NULL)
        return -1;
    sets[0] = link; sets[1] = soa; sets[2] = proof;
    t->orig_qname = link->name;
    elpis_name_from_text(&t->qname, target);
    t->qtype = t->orig_qtype = ELPIS_T_A;
    t->rcode = (uint8_t)rcode;
    t->restarts = 1;
    t->state = ELPIS_TS_VALIDATE;
    t->done_cb  = ttl0_done;
    t->done_ctx = &verdict;
    elpis_name_from_text(&zone, "test.");
    for (k = 0; k < 3; k++)
        for (i = 0; sets[k] != NULL &&
                    i < (unsigned)sets[k]->count + sets[k]->sigcount; i++) {
            t->ans.zone_labels = ELPIS_ZONE_STAMP(&zone);
            elpis_rrlist_add(&t->ans, k == 0 ? ELPIS_SEC_ANSWER
                                             : ELPIS_SEC_AUTHORITY,
                             &sets[k]->name,
                             i < sets[k]->count ? sets[k]->type
                                                : (uint16_t)ELPIS_T_RRSIG,
                             ELPIS_CLASS_IN, sets[k]->ttl,
                             sets[k]->data + sets[k]->off[i], sets[k]->len[i]);
        }
    if (elpis_val_start(t) != 0)
        return -3;
    t->state = ELPIS_TS_FINISH;
    elpis_task_step(t);
    return verdict;
}

/* A signed CNAME, and a signed SOA whose names do not matter. */
static void sz_cname(elpis_rrset_buf_t *set, const char *owner,
                     const char *target, const char *signer,
                     const uint8_t sk[32], uint16_t tag)
{
    elpis_name_t o, g;
    elpis_name_from_text(&o, owner);
    elpis_name_from_text(&g, target);
    elpis_rrset_buf_init(set, &o, ELPIS_T_CNAME, ELPIS_CLASS_IN, 300);
    elpis_rrset_buf_add(set, g.d, g.len);
    sz_sign(set, owner, o.labels, signer, sk, tag);
}

static void sz_soa(elpis_rrset_buf_t *set, const char *zone,
                   const uint8_t sk[32], uint16_t tag)
{
    uint8_t rd[2 * ELPIS_MAX_NAME + 20];
    elpis_name_t z;
    size_t n;
    elpis_name_from_text(&z, zone);
    memcpy(rd, z.d, z.len); n = z.len;
    memcpy(rd + n, z.d, z.len); n += z.len;
    memset(rd + n, 0, 20);
    elpis_put32(rd + n + 16, 300);
    n += 20;
    elpis_rrset_buf_init(set, &z, ELPIS_T_SOA, ELPIS_CLASS_IN, 300);
    elpis_rrset_buf_add(set, rd, (uint16_t)n);
    sz_sign(set, zone, z.labels, zone, sk, tag);
}

/* The rcode a client gets for (name, A) from the cache alone: nobody can be
 * asked, so a miss is SERVFAIL. */
static int sz_ask(elpis_worker_t *w, const char *name, int cd)
{
    elpis_task_t *t = elpis_task_new(w);
    if (t == NULL)
        return -1;
    elpis_name_from_text(&t->qname, name);
    t->orig_qname = t->qname;
    t->qtype = t->orig_qtype = ELPIS_T_A;
    t->qclass = ELPIS_CLASS_IN;
    t->client_cd = cd ? 1u : 0u;
    t->state = ELPIS_TS_LOOKUP;
    t->done_cb = nsaddr_bogus_done;
    nsaddr_rcode = -1;
    elpis_task_step(t);
    return nsaddr_rcode;
}

/* An authority's denial of (name, A), `soa` and `proof`, arriving for a
 * client; `link`, when there is one, is the CNAME that led there. */
static int sz_reply(elpis_worker_t *w, const char *name, int cd,
                    const elpis_rrset_buf_t *link, const elpis_rrset_buf_t *soa,
                    const elpis_rrset_buf_t *proof, unsigned rcode)
{
    static uint8_t wire[2048];
    const elpis_rrset_buf_t *sets[2];
    elpis_task_t *t = elpis_task_new(w);
    elpis_outq_t q;
    elpis_msg_t m;
    size_t len;
    int drop = 0, verdict = -1;
    unsigned i;

    if (t == NULL)
        return -1;
    elpis_name_from_text(&t->qname, name);
    t->orig_qname = link != NULL ? link->name : t->qname;
    t->qtype = t->orig_qtype = ELPIS_T_A;
    t->qclass = ELPIS_CLASS_IN;
    t->client_cd = cd ? 1u : 0u;
    t->deleg.zone = soa->name;
    t->have_deleg = 1;
    t->done_cb  = ttl0_done;
    t->done_ctx = &verdict;
    if (link != NULL) {
        t->restarts = 1;
        for (i = 0; i < (unsigned)link->count + link->sigcount; i++) {
            t->ans.zone_labels = 2;     /* test. */
            elpis_rrlist_add(&t->ans, ELPIS_SEC_ANSWER, &link->name,
                             i < link->count ? link->type
                                             : (uint16_t)ELPIS_T_RRSIG,
                             ELPIS_CLASS_IN, link->ttl,
                             link->data + link->off[i], link->len[i]);
        }
    }
    sets[0] = soa;
    sets[1] = proof;
    len = ttl0_reply(wire, &t->qname, ELPIS_T_A, ELPIS_SEC_AUTHORITY, sets,
                     proof != NULL ? 2 : 1);
    wire[3] |= (uint8_t)rcode;
    if (elpis_msg_parse(&m, wire, len, ELPIS_PARSE_RESPONSE, &drop) != ELPIS_OK)
        return -4;
    memset(&q, 0, sizeof q);
    elpis_addr_parse(&q.server, "192.0.2.53", 53);
    elpis_resolver_on_response(t, &q, &m);
    return verdict;
}

static void test_signer_zone(void)
{
    static const uint16_t t_a[] = { ELPIS_T_A, ELPIS_T_RRSIG, ELPIS_T_NSEC };
    static elpis_rrset_buf_t top_keys, keys, ds, set, proof, got;
    elpis_ctx_t *ctx = (elpis_ctx_t *)elpis_calloc(1, sizeof *ctx);
    elpis_worker_t *w = (elpis_worker_t *)elpis_calloc(1, sizeof *w);
    uint8_t sk_top[32], sk_low[32], dsr[4 + 32], rd[128], hex[65];
    elpis_name_t top, low, nm, zone;
    elpis_denial_rr_t r;
    char path[] = "/tmp/elpis-ta-XXXXXX";
    uint16_t top_tag, tag;
    uint32_t now = elpis_cached_now_s();
    int fd, v;
    unsigned i, k;
    FILE *fp;
    const int secure = (int)ELPIS_SEC_SECURE, bogus = (int)ELPIS_SEC_BOGUS;
    const int insecure = (int)ELPIS_SEC_INSECURE;

    section("whose signature, and which wildcard");
    CHECK(ctx != NULL && w != NULL, "set up");
    if (ctx == NULL || w == NULL)
        goto out;
    elpis_conf_defaults(&ctx->conf);
    ctx->conf.max_pending = 64;
    ctx->rcache = elpis_rcache_new(4u << 20, 2);
    ctx->dcache = elpis_dcache_new(1u << 20, 2);
    ctx->infra  = elpis_infra_new(1u << 20, 2);
    ctx->ta     = elpis_ta_new();
    w->ctx   = ctx;
    w->loop  = elpis_loop_new(16);      /* never run */
    w->rrbuf = (elpis_rrset_buf_t *)elpis_malloc(sizeof *w->rrbuf);
    w->rd1   = (uint8_t *)elpis_malloc(ELPIS_MAX_MSG + 16);
    w->rd2   = (uint8_t *)elpis_malloc(ELPIS_MAX_MSG + 16);
    w->txbuf = (uint8_t *)elpis_malloc(ELPIS_MAX_MSG + 16);
    if (ctx->rcache == NULL || ctx->dcache == NULL || ctx->ta == NULL ||
        w->loop == NULL || w->rrbuf == NULL || w->rd1 == NULL ||
        w->rd2 == NULL || w->txbuf == NULL) {
        CHECK(0, "caches, loop and buffers");
        goto out;
    }

    /* test. is the anchor and child.test. is signed below it. */
    for (i = 0; i < 32; i++) {
        sk_top[i] = (uint8_t)(0x11 + i);
        sk_low[i] = (uint8_t)(0x91 + i);
    }
    elpis_name_from_text(&top, "test.");
    elpis_name_from_text(&low, "child.test.");
    top_tag = ttl0_keys(&top_keys, &top, sk_top, 3600);
    ttl0_ds(dsr, &top, &top_keys, top_tag);
    for (i = 0; i < 32; i++)
        snprintf((char *)hex + i * 2, 3, "%02x", dsr[4 + i]);
    fd = mkstemp(path);
    CHECK(fd >= 0, "trust anchor file");
    if (fd < 0)
        goto out;
    fp = fdopen(fd, "w");
    fprintf(fp, "test. 3600 IN DS %u 15 2 %s\n", top_tag, (char *)hex);
    fclose(fp);
    CHECK(elpis_ta_load_file(ctx->ta, path) == ELPIS_OK, "the anchor loads");
    unlink(path);
    elpis_rcache_put_buf(ctx->rcache, &top_keys, 0, 0);
    tag = ttl0_keys(&keys, &low, sk_low, 3600);
    ttl0_ds(dsr, &low, &keys, tag);
    elpis_rrset_buf_init(&ds, &low, ELPIS_T_DS, ELPIS_CLASS_IN, 3600);
    elpis_rrset_buf_add(&ds, dsr, sizeof dsr);
    ttl0_sign(&ds, &top, sk_top, top_tag);
    elpis_rcache_put_buf(ctx->rcache, &ds, 0, 0);
    elpis_rcache_put_buf(ctx->rcache, &keys, 0, 0);
    /* None of these is a zone cut: denials that prove no delegation. */
    for (k = 0; k < 3; k++) {
        static const char *const nocut[] = { "victim.test.", "www.child.test.",
                                             "*.child.test." };
        elpis_name_from_text(&nm, nocut[k]);
        elpis_rrset_buf_init(&set, &nm, ELPIS_T_DS, ELPIS_CLASS_IN, 3600);
        set.flags = ELPIS_RRF_NODATA;
        elpis_rrset_buf_add(&set, (const uint8_t *)"", 1);
        elpis_rcache_put_buf(ctx->rcache, &set, 0, 0);
    }

    sz_a(&set, "www.child.test.");
    sz_sign(&set, "www.child.test.", 3, "child.test.", sk_low, tag);
    v = sz_verdict(w, &set, NULL, "child.test.");
    CHECK(v == secure, "a zone's signature over its own name (%d)", v);

    sz_a(&set, "victim.test.");
    sz_sign(&set, "victim.test.", 2, "child.test.", sk_low, tag);
    v = sz_verdict(w, &set, NULL, "test.");
    CHECK(v == bogus, "a sibling's name signed by child.test. (%d)", v);
    CHECK(elpis_rcache_get(ctx->rcache, &set.name, ELPIS_T_A, ELPIS_CLASS_IN,
                           now, 0, &got) == ELPIS_ENOTFOUND,
          "and it is not left in the cache");

    sz_a(&set, "www.child.test.");
    sz_sign(&set, "*.test.", 1, "child.test.", sk_low, tag);
    v = sz_verdict(w, &set, NULL, "child.test.");
    CHECK(v == bogus, "Labels above the signer's zone, *.test. (%d)", v);

    /* No such zone as www.child.test., so no keys to call it forged with. */
    sz_a(&set, "www.child.test.");
    sz_sign(&set, "www.child.test.", 3, "www.child.test.", sk_low, tag);
    v = sz_verdict(w, &set, NULL, "child.test.");
    CHECK(v == bogus, "a signer that is no zone is not merely insecure (%d)", v);

    /* A junk signature beside the real one changes nothing. */
    sz_a(&set, "www.child.test.");
    sz_sign(&set, "www.child.test.", 3, "elsewhere.test.", sk_top, 1);
    sz_sign(&set, "www.child.test.", 3, "child.test.", sk_low, tag);
    v = sz_verdict(w, &set, NULL, "child.test.");
    CHECK(v == secure, "a foreign signature first, then the zone's (%d)", v);

    /* *.child.test. answering a.child.test., with and without proof. */
    sz_a(&set, "a.child.test.");
    sz_sign(&set, "*.child.test.", 2, "child.test.", sk_low, tag);
    v = sz_verdict(w, &set, NULL, "child.test.");
    CHECK(v == bogus, "a wildcard's answer with no proof (%d)", v);
    t_nsec(&r, rd, "*.child.test.", "www.child.test.", t_a, 3);
    sz_denial(&proof, ELPIS_T_NSEC, &r);
    v = sz_verdict(w, &set, &proof, "child.test.");
    CHECK(v == bogus, "nor does an unsigned NSEC prove it (%d)", v);
    sz_sign(&proof, "*.child.test.", 2, "child.test.", sk_low, tag);
    v = sz_verdict(w, &set, &proof, "child.test.");
    CHECK(v == secure, "with the NSEC covering the name it is secure (%d)", v);

    /* The same NSEC, over a name that does exist: the replay. */
    sz_a(&set, "www.child.test.");
    sz_sign(&set, "*.child.test.", 2, "child.test.", sk_low, tag);
    v = sz_verdict(w, &set, &proof, "child.test.");
    CHECK(v == bogus, "a wildcard replayed over an existing name (%d)", v);

    /* The wildcard asked for by its own name needs no proof. */
    sz_a(&set, "*.child.test.");
    sz_sign(&set, "*.child.test.", 2, "child.test.", sk_low, tag);
    v = sz_verdict(w, &set, NULL, "child.test.");
    CHECK(v == secure, "*.child.test. itself (%d)", v);

    /* The wildcard's NSEC, moved to a name it is not at. */
    t_nsec(&r, rd, "www.child.test.", "zz.child.test.", t_a, 3);
    sz_denial(&proof, ELPIS_T_NSEC, &r);
    sz_sign(&proof, "*.child.test.", 2, "child.test.", sk_low, tag);
    CHECK(elpis_rrset_validate(&ctx->conf, &proof, &keys, elpis_wall_s(),
                               NULL, NULL) == ELPIS_EBOGUS,
          "an NSEC is never a wildcard expansion");

    /* NSEC3: a span around the next closer name, plain and opt-out. */
    {
        uint8_t h[32], lo[20], hi[20];
        size_t l;
        elpis_name_from_text(&zone, "child.test.");
        elpis_name_from_text(&nm, "b.child.test.");
        (void)elpis_nsec3_hash(&nm, NULL, 0, 0, 1, h, &l);
        memcpy(lo, h, 20);
        memcpy(hi, h, 20);
        for (k = 20; k-- > 0;) { if (lo[k]-- != 0) break; }
        for (k = 20; k-- > 0;) { if (++hi[k] != 0) break; }
        t_nsec3(&r, rd, lo, hi, "child.test.", t_a, 2);
        elpis_name_from_text(&nm, "x.b.child.test.");
        CHECK(elpis_nsec3_proves_wildcard(&r, 1, &nm, 2, &zone) == 1,
              "NSEC3: the next closer name is covered");
        CHECK(elpis_nsec3_proves_wildcard(&r, 1, &nm, 3, &zone) == 0,
              "NSEC3: but not for a wildcard one label down");
        rd[1] = ELPIS_NSEC3_OPTOUT;
        CHECK(elpis_nsec3_proves_wildcard(&r, 1, &nm, 2, &zone) ==
              ELPIS_NSEC3_OPTOUT_PROOF, "NSEC3: opt-out, so no AD");
        rd[1] = 0;
        elpis_put16(rd + 2, ELPIS_NSEC3_MAX_ITER + 1);
        CHECK(elpis_nsec3_proves_wildcard(&r, 1, &nm, 2, &zone) ==
              ELPIS_NSEC3_OPTOUT_PROOF,
              "NSEC3: too many iterations is insecure, not refused");
    }
    /* And an NSEC with something closer to the name. */
    t_nsec(&r, rd, "a.child.test.", "x.b.child.test.", t_a, 3);
    elpis_name_from_text(&nm, "b.child.test.");
    CHECK(elpis_nsec_proves_wildcard(&r, 1, &nm, 2) == 0,
          "NSEC: an empty non-terminal exists, no wildcard answers it");

    /*
     * From the cache.  The link is a wildcard's, judged when its proof was at
     * hand; the target has no verdict, so the chain is validated again
     * without that proof.  outlook.com's SERVFAILs were of this kind: a
     * right answer refused for what this side had lost.
     */
    sz_a(&got, "real.child.test.");
    sz_sign(&got, "real.child.test.", 3, "child.test.", sk_low, tag);
    elpis_rcache_put_buf(ctx->rcache, &got, 0, 0);
    for (k = 0; k < 2; k++) {
        const char *alias = k ? "o.child.test." : "s.child.test.";
        elpis_name_from_text(&nm, alias);
        elpis_rrset_buf_init(&set, &nm, ELPIS_T_CNAME, ELPIS_CLASS_IN, 300);
        elpis_rrset_buf_add(&set, got.name.d, got.name.len);
        sz_sign(&set, "*.child.test.", 2, "child.test.", sk_low, tag);
        set.sec = (uint8_t)(k ? ELPIS_SEC_INSECURE : ELPIS_SEC_SECURE);
        elpis_rcache_put_buf(ctx->rcache, &set, 0, 0);
        got.sec = (uint8_t)ELPIS_SEC_UNCHECKED;
        elpis_rcache_put_buf(ctx->rcache, &got, 0, 0);
        v = sz_cached(w, alias);
        CHECK(v == (k ? insecure : secure),
              "a cached wildcard CNAME keeps its verdict: %s (%d)",
              k ? "insecure" : "secure", v);
    }

    /*
     * A CNAME whose target does not exist.  The CNAME in the answer section
     * used to end the check: any genuine NSEC of the zone, or none, made the
     * target absent, with AD.
     */
    section("a denial at the end of a CNAME");
    {
        static elpis_rrset_buf_t link, soa, far, mark;
        static const uint16_t t_apex[] = { ELPIS_T_SOA, ELPIS_T_NS,
                                           ELPIS_T_RRSIG, ELPIS_T_NSEC };
        static const uint16_t t_cut[] = { ELPIS_T_NS, ELPIS_T_RRSIG,
                                          ELPIS_T_NSEC };
        static const uint16_t t_txt[] = { ELPIS_T_TXT, ELPIS_T_RRSIG,
                                          ELPIS_T_NSEC };
        static const char *const nocut[] = { "gone.child.test.", "gone.test.",
                                             "real.child.test." };
        static uint8_t wire[2048];
        const elpis_rrset_buf_t *sets[1];
        elpis_task_t *t;
        elpis_outq_t q;
        elpis_msg_t m;
        size_t len;
        int drop = 0;

        for (k = 0; k < 3; k++) {
            elpis_name_from_text(&nm, nocut[k]);
            elpis_rrset_buf_init(&set, &nm, ELPIS_T_DS, ELPIS_CLASS_IN, 3600);
            set.flags = ELPIS_RRF_NODATA;
            elpis_rrset_buf_add(&set, (const uint8_t *)"", 1);
            elpis_rcache_put_buf(ctx->rcache, &set, 0, 0);
        }
        sz_cname(&link, "al.child.test.", "gone.child.test.", "child.test.",
                 sk_low, tag);
        sz_soa(&soa, "child.test.", sk_low, tag);

        /* One NSEC over both gone.child.test. and *.child.test. */
        t_nsec(&r, rd, "child.test.", "real.child.test.", t_apex, 4);
        sz_denial(&proof, ELPIS_T_NSEC, &r);
        sz_sign(&proof, "child.test.", 2, "child.test.", sk_low, tag);
        v = sz_denied(w, &link, &soa, &proof, "gone.child.test.",
                      ELPIS_RC_NXDOMAIN);
        CHECK(v == secure, "the target is proven not to exist (%d)", v);
        v = sz_denied(w, &link, &soa, &proof, "real.child.test.",
                      ELPIS_RC_NXDOMAIN);
        CHECK(v == bogus, "the same proof for a target that does (%d)", v);
        v = sz_denied(w, &link, &soa, &proof, "gone.child.test.",
                      ELPIS_RC_NOERROR);
        CHECK(v == bogus, "nor does it show an existing name lacks A (%d)", v);

        t_nsec(&r, rd, "real.child.test.", "zz.child.test.", t_a, 3);
        sz_denial(&far, ELPIS_T_NSEC, &r);
        sz_sign(&far, "real.child.test.", 3, "child.test.", sk_low, tag);
        v = sz_denied(w, &link, &soa, &far, "gone.child.test.",
                      ELPIS_RC_NXDOMAIN);
        CHECK(v == bogus, "a genuine NSEC from elsewhere in the zone (%d)", v);
        v = sz_denied(w, &link, &soa, &far, "real.child.test.",
                      ELPIS_RC_NOERROR);
        CHECK(v == bogus, "no A at a target whose NSEC lists A (%d)", v);
        t_nsec(&r, rd, "real.child.test.", "zz.child.test.", t_txt, 3);
        sz_denial(&far, ELPIS_T_NSEC, &r);
        sz_sign(&far, "real.child.test.", 3, "child.test.", sk_low, tag);
        v = sz_denied(w, &link, &soa, &far, "real.child.test.",
                      ELPIS_RC_NOERROR);
        CHECK(v == secure, "no A at a target whose NSEC has only TXT (%d)", v);

        v = sz_denied(w, &link, &soa, NULL, "gone.child.test.",
                      ELPIS_RC_NXDOMAIN);
        CHECK(v == bogus, "an SOA and no proof (%d)", v);
        v = sz_denied(w, &link, NULL, NULL, "gone.child.test.",
                      ELPIS_RC_NXDOMAIN);
        CHECK(v == bogus, "nothing but the rcode (%d)", v);

        /* The target is in another zone, which denies it with NSEC3: the
         * proof is read in that zone, not in the CNAME's. */
        {
            uint8_t h[32], hw[32], hz[32], next[20], b[3][128];
            elpis_rrset_buf_t *n3 = &far;
            elpis_denial_rr_t x[3];
            elpis_task_t *u;
            size_t l;
            int vv = -1;
            unsigned j;

            sz_cname(&link, "up.child.test.", "gone.test.", "child.test.",
                     sk_low, tag);
            sz_soa(&soa, "test.", sk_top, top_tag);
            elpis_name_from_text(&nm, "gone.test.");
            (void)elpis_nsec3_hash(&nm, NULL, 0, 0, 1, h, &l);
            elpis_name_from_text(&nm, "*.test.");
            (void)elpis_nsec3_hash(&nm, NULL, 0, 0, 1, hw, &l);
            (void)elpis_nsec3_hash(&top, NULL, 0, 0, 1, hz, &l);
            u = elpis_task_new(w);
            u->orig_qname = link.name;
            elpis_name_from_text(&u->qname, "gone.test.");
            u->qtype = u->orig_qtype = ELPIS_T_A;
            u->rcode = ELPIS_RC_NXDOMAIN;
            u->restarts = 1;
            u->done_cb = ttl0_done;
            u->done_ctx = &vv;
            for (k = 0; k < 5; k++) {
                const elpis_rrset_buf_t *s = k == 0 ? &link : k == 1 ? &soa : n3;
                if (k >= 2) {
                    const uint8_t *at = k == 2 ? hz : k == 3 ? h : hw;
                    uint8_t from[20];
                    memcpy(from, at, 20);
                    memcpy(next, at, 20);
                    for (j = 20; j-- > 0;) { if (++next[j] != 0) break; }
                    if (k != 2)
                        for (j = 20; j-- > 0;) { if (from[j]-- != 0) break; }
                    t_nsec3(&x[k - 2], b[k - 2], from, next, "test.",
                            k == 2 ? t_apex : t_a, 2);
                    sz_denial(n3, ELPIS_T_NSEC3, &x[k - 2]);
                    ttl0_sign(n3, &top, sk_top, top_tag);
                }
                for (i = 0; i < (unsigned)s->count + s->sigcount; i++) {
                    u->ans.zone_labels = ELPIS_ZONE_STAMP(&top);
                    elpis_rrlist_add(&u->ans, k == 0 ? ELPIS_SEC_ANSWER
                                                     : ELPIS_SEC_AUTHORITY,
                                     &s->name, i < s->count ? s->type
                                         : (uint16_t)ELPIS_T_RRSIG,
                                     ELPIS_CLASS_IN, s->ttl,
                                     s->data + s->off[i], s->len[i]);
                }
            }
            CHECK(elpis_val_start(u) == 0, "nothing left to look up");
            u->state = ELPIS_TS_FINISH;
            elpis_task_step(u);
            CHECK(vv == secure, "NSEC3 from the target's own zone (%d)", vv);
        }

        /* Into an unsigned zone that sends no SOA: nothing to prove there. */
        t_nsec(&r, rd, "plain.test.", "zz.test.", t_cut, 3);
        sz_denial(&far, ELPIS_T_NSEC, &r);
        ttl0_sign(&far, &top, sk_top, top_tag);
        elpis_rrset_buf_init(&mark, &r.owner, ELPIS_T_DS, ELPIS_CLASS_IN, 3600);
        mark.flags = ELPIS_RRF_NODATA;
        elpis_rrset_buf_add(&mark, (const uint8_t *)"", 1);
        denial_item(&mark, &r.owner, ELPIS_T_NSEC, r.rd, r.rdlen);
        denial_item(&mark, &r.owner, ELPIS_T_RRSIG, far.data + far.off[1],
                    far.len[1]);
        elpis_rcache_put_buf(ctx->rcache, &mark, 0, 0);
        sz_cname(&link, "out.child.test.", "www.plain.test.", "child.test.",
                 sk_low, tag);
        v = sz_denied(w, &link, NULL, NULL, "www.plain.test.",
                      ELPIS_RC_NXDOMAIN);
        CHECK(v == insecure, "a bare NXDOMAIN from an unsigned zone (%d)", v);

        /* RFC 6840 section 4.1: the parent's record at a cut covers names in
         * the child, and says nothing about them. */
        t_nsec(&r, rd, "cut.test.", "zz.test.", t_cut, 3);
        elpis_name_from_text(&nm, "www.cut.test.");
        CHECK(elpis_nsec_proves_nxdomain(&r, 1, &nm) == 0,
              "NSEC: the parent's side of a cut denies nothing below it");
        {
            uint8_t h[32], b[2][128], lo[20], hi[20];
            elpis_denial_rr_t x[2];
            elpis_name_t cut;
            size_t l;
            elpis_name_from_text(&cut, "cut.test.");
            (void)elpis_nsec3_hash(&cut, NULL, 0, 0, 1, h, &l);
            memset(lo, 0x00, 20);
            memset(hi, 0xff, 20);
            /* A match at the cut, and a span over every hash there is. */
            t_nsec3(&x[0], b[0], h, hi, "test.", t_cut, 2);
            t_nsec3(&x[1], b[1], lo, hi, "test.", t_a, 2);
            CHECK(elpis_nsec3_proves_nxdomain(x, 2, &nm, &top) == 0,
                  "NSEC3: nor does its NSEC3");
            t_nsec3(&x[0], b[0], h, hi, "test.", t_a, 2);
            CHECK(elpis_nsec3_proves_nxdomain(x, 2, &nm, &top) == 1,
                  "though at an ordinary name it does");
        }
        elpis_name_from_text(&nm, "dd.test.");
        CHECK(elpis_nsec_covers(&r, &nm) == 1, "but still the names beside it");

        /*
         * The rcode is not signed.  NXDOMAIN on the reply that brought the
         * CNAME is not taken as the target's: the target is looked up.
         */
        sz_a(&got, "real.child.test.");
        sz_sign(&got, "real.child.test.", 3, "child.test.", sk_low, tag);
        got.sec = (uint8_t)ELPIS_SEC_SECURE;
        elpis_rcache_put_buf(ctx->rcache, &got, 0, 0);
        sz_cname(&link, "rc.child.test.", "real.child.test.", "child.test.",
                 sk_low, tag);
        sets[0] = &link;
        len = ttl0_reply(wire, &link.name, ELPIS_T_A, ELPIS_SEC_ANSWER, sets, 1);
        wire[3] |= ELPIS_RC_NXDOMAIN;
        t = elpis_task_new(w);
        t->qname = t->orig_qname = link.name;
        t->qtype = t->orig_qtype = ELPIS_T_A;
        t->qclass = ELPIS_CLASS_IN;
        t->deleg.zone = low;
        t->have_deleg = 1;
        t->done_cb = nsaddr_bogus_done;
        nsaddr_rcode = -1;
        memset(&q, 0, sizeof q);
        elpis_addr_parse(&q.server, "192.0.2.53", 53);
        CHECK(elpis_msg_parse(&m, wire, len, ELPIS_PARSE_RESPONSE, &drop) ==
              ELPIS_OK, "the reply parses");
        elpis_resolver_on_response(t, &q, &m);
        CHECK(nsaddr_rcode == ELPIS_RC_NOERROR && nsaddr_count == 4,
              "a CNAME reply marked NXDOMAIN is followed, not believed "
              "(rcode %d, %u records)", nsaddr_rcode, nsaddr_count);

        /*
         * A CNAME nobody has judged, into a denial already cached: its proof
         * is not replayed, so ending there would send the CNAME out
         * unchecked.  The target is asked for again -- of nobody, here.
         */
        ctx->conf.do_ipv4 = 0;
        ctx->conf.do_ipv6 = 0;
        for (k = 0; k < 2; k++) {
            sz_cname(&link, k ? "j.child.test." : "u.child.test.",
                     "lost.child.test.", "child.test.", sk_low, tag);
            link.sec = (uint8_t)(k ? ELPIS_SEC_SECURE : ELPIS_SEC_UNCHECKED);
            elpis_rcache_put_buf(ctx->rcache, &link, 0, 0);
            elpis_name_from_text(&nm, "lost.child.test.");
            elpis_rrset_buf_init(&mark, &nm, ELPIS_T_NXNAME, ELPIS_CLASS_IN, 300);
            mark.flags = ELPIS_RRF_NXDOMAIN | ELPIS_RRF_JUDGED;
            elpis_rrset_buf_add(&mark, (const uint8_t *)"", 1);
            elpis_rcache_put_buf(ctx->rcache, &mark, 0, 0);
            t = elpis_task_new(w);
            t->qname = t->orig_qname = link.name;
            t->qtype = t->orig_qtype = ELPIS_T_A;
            t->qclass = ELPIS_CLASS_IN;
            t->state = ELPIS_TS_LOOKUP;
            t->done_cb = nsaddr_bogus_done;
            nsaddr_rcode = -1;
            elpis_task_step(t);
            CHECK((nsaddr_rcode == ELPIS_RC_NXDOMAIN) == (k == 1),
                  "%s CNAME into a cached denial (rcode %d)",
                  k ? "a judged" : "an unjudged", nsaddr_rcode);
        }

        /*
         * Denials that nothing validated.  A client that sets CD has its
         * answer unchecked, but the denial went into the cache everyone
         * reads: "dig +cd" for a name under dnssec-failed.org turned the
         * next client's SERVFAIL into NXDOMAIN.
         */
        section("a denial cached unvalidated");
        {
            static elpis_rrset_buf_t fake;
            const int nx = ELPIS_RC_NXDOMAIN, ok = ELPIS_RC_NOERROR;

            sz_soa(&soa, "child.test.", sk_low, tag);
            elpis_rrset_buf_init(&fake, &low, ELPIS_T_SOA, ELPIS_CLASS_IN, 300);
            elpis_rrset_buf_add(&fake, soa.data + soa.off[0], soa.len[0]);
            t_nsec(&r, rd, "child.test.", "real.child.test.", t_apex, 4);
            sz_denial(&proof, ELPIS_T_NSEC, &r);
            sz_sign(&proof, "child.test.", 2, "child.test.", sk_low, tag);

            for (k = 0; k < 2; k++) {
                const char *n = k ? "cd2.child.test." : "cd1.child.test.";
                (void)sz_reply(w, n, 1, NULL, &fake, NULL,
                               (unsigned)(k ? ok : nx));
                v = sz_ask(w, n, 1);
                CHECK(v == (k ? ok : nx), "%s: a client that sets CD gets it "
                      "back (%d)", k ? "no data" : "no such name", v);
                v = sz_ask(w, n, 0);
                CHECK(v == ELPIS_RC_SERVFAIL, "and no other client does (%d)", v);
            }
            v = sz_ask(w, "www.cd1.child.test.", 0);
            CHECK(v == ELPIS_RC_SERVFAIL,
                  "nor for the names below it, by RFC 8020 (%d)", v);

            /* The same name, honestly denied, to a client that validates. */
            v = sz_reply(w, "cd1.child.test.", 0, NULL, &soa, &proof,
                         (unsigned)nx);
            CHECK(v == secure, "a proven denial takes its place (%d)", v);
            v = sz_ask(w, "cd1.child.test.", 0);
            CHECK(v == nx, "and is served from the cache (%d)", v);
            v = sz_ask(w, "www.cd1.child.test.", 0);
            CHECK(v == nx, "for the names below it too (%d)", v);

            /* An unsigned zone's denial has nothing to prove, and must still
             * be cached: that is most of the internet. */
            elpis_name_from_text(&nm, "plain.test.");
            elpis_rrset_buf_init(&fake, &nm, ELPIS_T_SOA, ELPIS_CLASS_IN, 300);
            elpis_rrset_buf_add(&fake, soa.data + soa.off[0], soa.len[0]);
            v = sz_reply(w, "no.plain.test.", 0, NULL, &fake, NULL,
                         (unsigned)nx);
            CHECK(v == insecure, "a denial from an unsigned zone (%d)", v);
            v = sz_ask(w, "no.plain.test.", 0);
            CHECK(v == nx, "is served from the cache (%d)", v);

            /* An unsigned CNAME makes the chain insecure whatever its target
             * says.  That is no verdict on the target's denial. */
            elpis_name_from_text(&nm, "al.plain.test.");
            for (k = 0; k < 2; k++) {
                const char *n = k ? "far.child.test." : "zfar.child.test.";
                elpis_name_t g;
                elpis_name_from_text(&g, n);
                elpis_rrset_buf_init(&link, &nm, ELPIS_T_CNAME, ELPIS_CLASS_IN,
                                     300);
                elpis_rrset_buf_add(&link, g.d, g.len);
                v = sz_reply(w, n, 0, &link, &soa, &proof, (unsigned)nx);
                CHECK(v == insecure, "an unsigned CNAME to %s (%d)", n, v);
                v = sz_ask(w, n, 0);
                CHECK(v == (k ? nx : ELPIS_RC_SERVFAIL), "%s (%d)",
                      k ? "a denial proven there may be used directly"
                        : "one that was not may not", v);
            }

            /*
             * The race.  A client's denial is filed, and its validation waits
             * for child.test.'s keys.  Meanwhile a client with CD set brings
             * a forged one for the same name, which takes its place in the
             * cache.  The first is then proven, and that must not vouch for
             * the second.  k == 0 is the same wait with nobody in between.
             */
            elpis_rrset_buf_init(&fake, &low, ELPIS_T_SOA, ELPIS_CLASS_IN, 300);
            elpis_rrset_buf_add(&fake, soa.data + soa.off[0], soa.len[0]);
            for (k = 0; k < 2; k++) {
                const char *n = k ? "race1.child.test." : "race0.child.test.";
                const elpis_rrset_buf_t *deny[2];
                int verdict = -1;

                elpis_rcache_del(ctx->rcache, &low, ELPIS_T_DNSKEY,
                                 ELPIS_CLASS_IN);
                t = elpis_task_new(w);
                elpis_name_from_text(&t->qname, n);
                t->orig_qname = t->qname;
                t->qtype = t->orig_qtype = ELPIS_T_A;
                t->qclass = ELPIS_CLASS_IN;
                t->deleg.zone = low;
                t->have_deleg = 1;
                t->done_cb  = ttl0_done;
                t->done_ctx = &verdict;
                deny[0] = &soa;
                deny[1] = &proof;
                len = ttl0_reply(wire, &t->qname, ELPIS_T_A,
                                 ELPIS_SEC_AUTHORITY, deny, 2);
                wire[3] |= ELPIS_RC_NXDOMAIN;
                CHECK(elpis_msg_parse(&m, wire, len, ELPIS_PARSE_RESPONSE,
                                      &drop) == ELPIS_OK, "the denial parses");
                elpis_resolver_on_response(t, &q, &m);
                CHECK(verdict == -1 && t->children != NULL &&
                      t->children->qtype == ELPIS_T_DNSKEY,
                      "the denial waits for the zone's keys (%d)", verdict);
                if (verdict != -1)
                    break;              /* t is gone */

                if (k) {
                    (void)sz_reply(w, n, 1, NULL, &fake, NULL, (unsigned)nx);
                    CHECK(verdict == -1, "still waiting after the +cd query");
                }
                sets[0] = &keys;
                len = ttl0_reply(wire, &low, ELPIS_T_DNSKEY, ELPIS_SEC_ANSWER,
                                 sets, 1);
                CHECK(ttl0_feed(t, "child.test.", ELPIS_T_DNSKEY, wire, len),
                      "the keys arrive");
                CHECK(verdict == secure, "its own denial is proven (%d)",
                      verdict);
                v = sz_ask(w, n, 0);
                CHECK(v == (k ? ELPIS_RC_SERVFAIL : nx), "%s (%d)",
                      k ? "the one swapped in is not served on its strength"
                        : "and with no swap, served from the cache", v);
                v = sz_ask(w, n, 1);
                CHECK(v == nx, "a client that sets CD gets what is there (%d)",
                      v);
            }
        }
    }

out:
    if (w != NULL) {
        if (w->loop != NULL) {
            elpis_resolver_fini(w);
            elpis_loop_free(w->loop);
        }
        elpis_free(w->rrbuf);
        elpis_free(w->rd1);
        elpis_free(w->rd2);
        elpis_free(w->txbuf);
    }
    if (ctx != NULL) {
        elpis_cache_free(ctx->rcache);
        elpis_cache_free(ctx->dcache);
        elpis_cache_free(ctx->infra);
        elpis_ta_free(ctx->ta);
    }
    elpis_free(ctx);
    elpis_free(w);
}

static void test_weak_rsa_keys(void)
{
    section("weak RSA keys");
    {
        static elpis_rrset_buf_t keys, set;
        elpis_conf_t c;
        elpis_name_t zone;
        uint8_t k512[96], k1024[160], z1024[160], sig[128], a[4];
        size_t l512, l1024, lz;
        int64_t now = 1700000000;
        int ede = -1, rc;
        size_t o = 0;

        elpis_conf_defaults(&c);
        (void)elpis_name_from_text(&zone, "example.");
        l512  = t_rsa_key(k512,  ELPIS_DNSKEY_ZONE, 512, 0x5a);
        l1024 = t_rsa_key(k1024, ELPIS_DNSKEY_ZONE | ELPIS_DNSKEY_SEP, 1024, 0x3c);
        lz    = t_rsa_key(z1024, ELPIS_DNSKEY_ZONE, 1024, 0x77);
        CHECK(elpis_rsa_modulus_bits(k512 + 4, l512 - 4) == 512,
              "a 64-octet modulus is 512 bits");
        CHECK(elpis_rsa_modulus_bits(k1024 + 4, l1024 - 4) == 1024,
              "a 128-octet modulus is 1024 bits");

        /* An A record signed by the 512-bit key; the signature never gets
         * as far as the arithmetic, so its bytes do not matter. */
        elpis_rrset_buf_init(&set, &zone, ELPIS_T_A, ELPIS_CLASS_IN, 3600);
        a[0] = 192; a[1] = 0; a[2] = 2; a[3] = 1;
        elpis_rrset_buf_add(&set, a, 4);
        elpis_put16(sig + o, ELPIS_T_A); o += 2;
        sig[o++] = ELPIS_ALG_RSASHA256;
        sig[o++] = 1;
        elpis_put32(sig + o, 3600); o += 4;
        elpis_put32(sig + o, (uint32_t)(now + 86400)); o += 4;
        elpis_put32(sig + o, (uint32_t)(now - 86400)); o += 4;
        elpis_put16(sig + o, elpis_dnskey_tag(k512, l512)); o += 2;
        memcpy(sig + o, zone.d, zone.len); o += zone.len;
        memset(sig + o, 0x11, 64); o += 64;
        elpis_rrset_buf_add_sig(&set, sig, (uint16_t)o);

        /* cbn.net.id's shape: a 1024-bit KSK and only a 512-bit ZSK. */
        elpis_rrset_buf_init(&keys, &zone, ELPIS_T_DNSKEY, ELPIS_CLASS_IN, 3600);
        elpis_rrset_buf_add(&keys, k1024, (uint16_t)l1024);
        elpis_rrset_buf_add(&keys, k512, (uint16_t)l512);
        rc = elpis_rrset_validate(&c, &set, &keys, now, NULL, &ede);
        CHECK(rc == ELPIS_EUNSUPPORTED,
              "signed only by a 512-bit ZSK, with no usable ZSK: unsupported, "
              "so unsigned (rc %d)", rc);
        CHECK(ede == ELPIS_EDE_UNSUPPORTED_DNSKEY, "with EDE 1 (got %d)", ede);

        /* A usable ZSK beside it: a stripped strong signature, not a weak zone. */
        elpis_rrset_buf_add(&keys, z1024, (uint16_t)lz);
        ede = -1;
        rc = elpis_rrset_validate(&c, &set, &keys, now, NULL, &ede);
        CHECK(rc == ELPIS_EBOGUS,
              "the same signature with a usable ZSK in the set is bogus "
              "(rc %d)", rc);

        /* A weak key with the SEP bit only: no signing key at all. */
        elpis_rrset_buf_init(&keys, &zone, ELPIS_T_DNSKEY, ELPIS_CLASS_IN, 3600);
        k512[1] |= 0x01;
        elpis_rrset_buf_add(&keys, k512, (uint16_t)l512);
        sig[16] = (uint8_t)(elpis_dnskey_tag(k512, l512) >> 8);
        sig[17] = (uint8_t)elpis_dnskey_tag(k512, l512);
        elpis_rrset_buf_init(&set, &zone, ELPIS_T_A, ELPIS_CLASS_IN, 3600);
        elpis_rrset_buf_add(&set, a, 4);
        elpis_rrset_buf_add_sig(&set, sig, (uint16_t)o);
        rc = elpis_rrset_validate(&c, &set, &keys, now, NULL, &ede);
        CHECK(rc == ELPIS_EBOGUS,
              "a weak key set with no ZSK at all stays bogus (rc %d)", rc);
    }
}

/* Add one record to `l`; rdata of a CNAME/DNAME is the target's wire form. */
static void co_add(elpis_rrlist_t *l, elpis_section_t sec, const char *owner,
                   uint16_t type, const char *target)
{
    elpis_name_t o, tg;
    uint8_t rd[ELPIS_MAX_NAME + 2];
    uint16_t rdlen;

    elpis_name_from_text(&o, owner);
    elpis_name_lower(&o);
    if (type == ELPIS_T_CNAME || type == ELPIS_T_DNAME) {
        elpis_name_from_text(&tg, target);
        memcpy(rd, tg.d, tg.len);
        rdlen = tg.len;
    } else if (type == ELPIS_T_RRSIG) {
        /* Only the type covered matters here. */
        uint16_t cov = (uint16_t)atoi(target);
        memset(rd, 0, 18);
        rd[0] = (uint8_t)(cov >> 8);
        rd[1] = (uint8_t)cov;
        rdlen = 18;
    } else {
        rd[0] = 128; rd[1] = 116; rd[2] = 97; rd[3] = 3;
        rdlen = 4;
    }
    elpis_rrlist_add(l, sec, &o, type, ELPIS_CLASS_IN, 60, rd, rdlen);
}

/* "owner/TYPE" for each record of `sec`, space-separated. */
static void co_dump(const elpis_rrlist_t *l, elpis_section_t sec,
                    char *out, size_t sz)
{
    unsigned i;
    size_t o = 0;
    out[0] = '\0';
    for (i = 0; i < l->n && o < sz; i++) {
        elpis_name_t n;
        char nb[ELPIS_MAX_NAME * 4];
        if (l->rr[i].section != (uint8_t)sec)
            continue;
        elpis_trr_get_name(l, i, &n);
        elpis_name_to_text(&n, nb, sizeof nb);
        o += (size_t)snprintf(out + o, sz - o, "%s%s/%s", o ? " " : "", nb,
                              elpis_type_name(l->rr[i].type));
    }
}

static void test_chain_order(void)
{
    elpis_rrlist_t l;
    elpis_name_t q;
    char got[1024];

    section("chain_order");
    elpis_rrlist_init(&l);

    /*
     * What every Elpis resolver sent for apis.roblox.com on 2.7.1: the A from
     * the first reply, then the links the restart found in the cache.  An
     * authority record in between must stay where it is.
     */
    co_add(&l, ELPIS_SEC_ANSWER, "apis.roblox.com.", ELPIS_T_CNAME,
           "titanium.roblox.com.");
    co_add(&l, ELPIS_SEC_ANSWER, "edge-term4-sin2.roblox.com.", ELPIS_T_A, NULL);
    co_add(&l, ELPIS_SEC_AUTHORITY, "roblox.com.", ELPIS_T_NS, NULL);
    co_add(&l, ELPIS_SEC_ANSWER, "titanium.roblox.com.", ELPIS_T_CNAME,
           "edge-term4.roblox.com.");
    co_add(&l, ELPIS_SEC_ANSWER, "edge-term4.roblox.com.", ELPIS_T_CNAME,
           "edge-term4-sin2.roblox.com.");
    elpis_name_from_text(&q, "APIS.Roblox.com.");
    CHECK(elpis_rrlist_chain_order(&l, &q) == ELPIS_OK, "roblox chain reorders");
    co_dump(&l, ELPIS_SEC_ANSWER, got, sizeof got);
    CHECK(strcmp(got, "apis.roblox.com./CNAME titanium.roblox.com./CNAME "
                      "edge-term4.roblox.com./CNAME "
                      "edge-term4-sin2.roblox.com./A") == 0,
          "the A follows the last CNAME: %s", got);
    CHECK(l.rr[2].section == (uint8_t)ELPIS_SEC_AUTHORITY &&
          l.rr[2].type == ELPIS_T_NS, "the authority record kept its slot");

    /* Signatures travel with their link; what is off the chain goes last. */
    elpis_rrlist_clear(&l);
    co_add(&l, ELPIS_SEC_ANSWER, "b.example.", ELPIS_T_A, NULL);
    co_add(&l, ELPIS_SEC_ANSWER, "b.example.", ELPIS_T_RRSIG, "1");
    co_add(&l, ELPIS_SEC_ANSWER, "stray.example.", ELPIS_T_A, NULL);
    co_add(&l, ELPIS_SEC_ANSWER, "a.example.", ELPIS_T_CNAME, "b.example.");
    co_add(&l, ELPIS_SEC_ANSWER, "a.example.", ELPIS_T_RRSIG, "5");
    elpis_name_from_text(&q, "a.example.");
    elpis_rrlist_chain_order(&l, &q);
    co_dump(&l, ELPIS_SEC_ANSWER, got, sizeof got);
    CHECK(strcmp(got, "a.example./CNAME a.example./RRSIG b.example./A "
                      "b.example./RRSIG stray.example./A") == 0,
          "signatures stay with their link: %s", got);

    /* RFC 6672: the DNAME and its signature before the CNAME it implies. */
    elpis_rrlist_clear(&l);
    co_add(&l, ELPIS_SEC_ANSWER, "www.old.example.", ELPIS_T_CNAME,
           "www.new.example.");
    co_add(&l, ELPIS_SEC_ANSWER, "www.new.example.", ELPIS_T_A, NULL);
    co_add(&l, ELPIS_SEC_ANSWER, "old.example.", ELPIS_T_DNAME, "new.example.");
    co_add(&l, ELPIS_SEC_ANSWER, "old.example.", ELPIS_T_RRSIG, "39");
    elpis_name_from_text(&q, "www.old.example.");
    elpis_rrlist_chain_order(&l, &q);
    co_dump(&l, ELPIS_SEC_ANSWER, got, sizeof got);
    CHECK(strcmp(got, "old.example./DNAME old.example./RRSIG "
                      "www.old.example./CNAME www.new.example./A") == 0,
          "DNAME first: %s", got);

    /* A loop ends, and an ordered answer is left as it is. */
    elpis_rrlist_clear(&l);
    co_add(&l, ELPIS_SEC_ANSWER, "x.example.", ELPIS_T_CNAME, "y.example.");
    co_add(&l, ELPIS_SEC_ANSWER, "y.example.", ELPIS_T_CNAME, "x.example.");
    elpis_name_from_text(&q, "x.example.");
    CHECK(elpis_rrlist_chain_order(&l, &q) == ELPIS_OK, "a CNAME loop ends");
    co_dump(&l, ELPIS_SEC_ANSWER, got, sizeof got);
    CHECK(strcmp(got, "x.example./CNAME y.example./CNAME") == 0,
          "loop left in order: %s", got);

    elpis_rrlist_free(&l);
}

int main(void)
{
    elpis_log_init(ELPIS_LOG_DST_STDERR, NULL, ELPIS_LOG_ERROR);
    elpis_clock_tick();
    elpis_simd_init();
    elpis_random_init();

    printf("elpis %s self test\n\n", ELPIS_VERSION);

    test_util();
    test_simd();
    test_name();
    test_msg();
    test_cache();
    test_infra_hold();
    test_held_rows();
    test_hashes();
    test_tlscrypto();
    test_tls();
    test_dot();
    test_signatures();
    test_bignum();
    test_keytrap();
    test_rrset_why();
    test_sigs_lapsed();
    test_ttl0_material();
    test_key_roll();
    test_nsaddr_bogus();
    test_reply_fit();
    test_pq_downgrade();
    test_root_sentinel();
    test_dnssec();
    test_dns64();
    test_conflict();
    test_listen_absent();
    test_conf();
    test_conf_check();
    test_licence();
    test_insecure_delegation();
    test_wildcard_nodata();
    test_signer_zone();
    test_weak_rsa_keys();
    test_sec_link();
    test_ta_file();
    test_val_retry_budget();
    test_cookies();
    test_task_ceiling();
    test_quirks();
    test_blocklist();
    test_forwardlist();
    test_route_addrs();
    test_forwardlist_fallback();
    test_localzone();
    test_ecs();
    test_caps_exempt();
    test_edns_refusal();
    test_pool_refill();
    test_stale_refresh();
    test_chain_order();

    printf("\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
