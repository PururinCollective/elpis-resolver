# 🧠 Recall

What earlier sessions learned, so the next one doesn't relearn it. Add to it
when you learn something that isn't obvious from the code or `CHANGELOG.md`.

## 📅 Timeline

| release | date | in one line |
|---|---|---|
| 1.0.0 | 2026-09-21 | first release |
| 1.1.x | 2026-09-22 → 24 | fast fixes from real use: unsigned children of signed parents (`forums.linuxmint.com`), TCP replies never read, OPT on the wrong owner, 376 ms for unmeasured servers, serve-stale vs validation |
| 2.0.0 | 2026-09-24 | first release meant to be left running; major because `forward-zone: .` needs private zones routed too |
| 2.0.1 | 2026-09-24 | build string names the release (`v2.0.1` / `main@<hash>`); `-dirty` is gone |
| 2.0.2 | 2026-09-25 | a glueless-name flood could grow a worker to gigabytes: task ceiling |
| 2.1.0 | 2026-09-28 | stress test: KeyTrap exposure, a way to deny names in signed zones, stored XSS on the status page, the first quirks |
| 2.2.0 | 2026-09-30 | EDNS Client Subnet, server hold-down, shipped-config merge, `bogus answer` reasons |
| 2.2.1 | 2026-10-02 | DNSKEY/DS with TTL 0 validate; a proof too big for UDP is truncated |
| 2.3.0 | 2026-10-03 | post-quantum downgrade protection, RFC 8509 root key sentinels |
| 2.4.0 "Intrinsic Future" | 2026-10-05 | opportunistic DoT to authoritative servers (RFC 9539) with an in-tree TLS 1.3 client; `caps-exempt:`; release names begin |
| 2.4.1 "Lettersong" | 2026-10-05 | starting at boot (LXC, VM) before the addresses are up: listeners bind anyway, `outgoing-interface` sockets wait and retry |
| 2.4.2 "Lettersong" | 2026-10-05 | the shipped unit drops `Conflicts=systemd-resolved`, which silently cancelled Elpis at boot; Elpis names resolved's stub when it holds the port |
| 2.4.3 "Resilient Journey" | 2026-10-06 | `contrib/elpis-install.sh`: account, unit, enable, and `RESOLVED=replace` to take systemd-resolved's place on 127.0.0.53; scripts run in place from the clone (`/opt` recommended); 127.0.0.53 messages fixed |
| 2.4.4 "Celestial Equations" | 2026-10-07 | A FORMERR with no question, to an EDNS query, is read as an EDNS refusal and the same server asked again plain: every Exchange Online mail host (`*.mail.protection.outlook.com`) had been a SERVFAIL |
| 2.4.5 "Celestial Cascade" | 2026-10-08 | A cached record past its TTL and past every signature on it is a cache miss, for answers and for the validator's DNSKEY/DS/denials: `accounts.pandasecurity.com` (Route 53, signed on the fly for ~65 min, TTL 300) had been a SERVFAIL once stale |
| 2.5.0 "Erdentempel" | 2026-10-10 | A built-in blocklist (`src/blocklist.c`, 11 names from the ElpisDNS honeypot) answers REFUSED + EDE 15 before the cache; `blocklist: no` turns it off. `elpis -t` exits 1 on a bad value. Ran on the maintainer's resolver for ~5 h as `main@d97dea6f9183` before the bump |
| 2.6.0 "Borrowed Wings" | 2026-10-12 | A built-in forward list (`src/forwardlist.c`: `charter.com`, `usda.gov`) asks Cloudflare and Google, IPv4 and IPv6, never with ECS, and falls back to the zone's own servers when they all fail; `forwardlist: no` turns it off. A route's addresses past 4 IPv4 / 2 IPv6 were dropped and all took the last port; fixed. Tested on scratch instances only, not on the maintainer's resolver, before the bump |
| 2.6.1 "Faded Signposts" | 2026-10-23 | A nameserver's address that fails validation is used to reach that server and for nothing else, never served or cached: `fitgirl-repacks.site` (NS `ns1`/`ns2.terradns.org`, whose zone's signatures had expired) had been SERVFAIL EDE 22. Tested on scratch instances only, with gcc only (no clang on the box) |
| 2.6.2 "Turned Hourglass" | 2026-10-30 | An answer built from the RRset cache with a link past its TTL sends one throttled background refresh of the question; before, it went out at TTL 0 and was never refreshed (`admin.microsoft.com`: two links at TTL 0 for 10 min on the user's 192.168.89.101). Rebuilt with the fix and run on the user's 192.168.89.102 before the bump, where `admin.microsoft.com` answered. gcc 13.3 and clang 18.1 |
| 2.6.3 "Paper Locks" | 2026-11-23 | Wildcard NODATA and empty non-terminals are proven, for NSEC and NSEC3 (`tracker.tiny-vps.com` A had been SERVFAIL EDE 12). A zone whose every ZSK is RSA outside 1024–4096 bits is insecure, as on 1.1.1.1, not bogus (`ns1.cbn.net.id`: two 512-bit ZSKs). Tested on a scratch instance against 1.1.1.1, not on the user's resolvers, before the bump. gcc 13.3 and clang 18.1 |
| 2.7.0 "Open Harbour" | 2026-11-29 | `stop-port-owner:` (default yes) stops whatever holds a listen port on a host without systemd: SIGTERM, then SIGKILL; never init, self or parent; refuses a respawned holder. Stopping resolved stops its monitor and varlink sockets first (systemd 258+ re-activated it through them). `make static-check`, and `elpis-update.sh` builds dynamically without glibc-static (issue #31, Alma/Rocky). Tested in a user+net+mount namespace with `/run/systemd` hidden; the socket stop was not run on a systemd 258 host. gcc 13.3 and clang 18.1 |
| 2.7.1 "Key Ring" | 2026-11-30 | A signature by a key tag the cached DNSKEY set lacks fetches the zone's set again before calling it bogus, for answers, DS, DNSKEY-vs-DS and unsigned-cut proofs; a stale DNSKEY/DS is refreshed in the background as it is read (outlook.com ZSK roll to 23993: `m.hotmail.com`, safelinks names SERVFAIL on 89.23.82.53). Codename generated at the maintainer's request. Tested with `test_key_roll` and a cold scratch instance against 1.1.1.1; a real roll was not reproduced live, and the user's resolvers were not rebuilt before the bump. gcc 13.3 and clang 18.1 |
| 2.7.2 "Stepping Stones" | 2026-12-11 | The answer section is put in CNAME-chain order before it is cached or sent (`elpis_rrlist_chain_order()`): a CNAME reply's target records went out ahead of the middle links, and Android found no address in `*.roblox.com` (Roblox "Connection Error" on every instance). Codename generated at the maintainer's request. Tested with `test_chain_order` and a scratch instance with `ecs: yes` (0/46 Roblox names out of order); the user's resolvers were not rebuilt before the bump and the fix was not tried on a phone. gcc 13.3 and clang 18.1 |
| 2.7.3 "Border Papers" | 2026-12-25 | A signature counts only for names in its signer's zone; wildcard answers and denials, at the end of a CNAME too, need proof for the name asked; a denial cached by a `+cd` query is validated before other clients get it. Found while checking whether CVE-2026-11721 affects Elpis (it doesn't, the missing check did). Forwarding to 2.7.2 or older fails for signed wildcard names. Codename picked by the maintainer from three suggestions. Tested on scratch instances against the previous build and 1.1.1.1; the user's resolvers were not rebuilt before the bump. gcc 13.3 and clang 18.1 |

## 🧭 Decisions, and why

### DoT to authoritative servers (2.4.0)

| decision | why |
|---|---|
| Opportunistic only, no certificate check | An NS record names no identity to check a certificate against (RFC 9539). The server's Finished is verified. |
| `authoritative-dot: yes` refused | Kept for a possible strict mode that would rather fail than send in the clear. |
| Untested server: plain **plus** a DoT copy | The first query is never slower; the copy is the test. |
| Available for `ttl` (24 h) **after the last DoT answer** | A server in use stays on DoT; renewed at most once a minute. |
| Failed → plain, retried every `retry` (1 h); given up after `max-try` (24) failed retries | Maintainer's choice. Never-worked servers get the same treatment. `0` = never give up. |
| DoT-capable servers chosen first, **whatever their RTT** | Maintainer's call: about 81% of answers come from cache at ~0.5 ms, so a slower server costs little. Guards: not if failing (`ELPIS_RTT_BAN`) or held. |
| No race, probe or plain copy beside a DoT query | The name must not leak in the clear to anyone else. |
| A cold connection waits for its handshake | Every query to a DoT server stays encrypted. |
| Safety net: no DoT reply in the usual time → same question plain; plain answers → DoT failed | Never lose an answer to DoT; DoT trouble never counts against the server's hold-down. |
| DoT state lives in the infra entry, kept past the usual hour (`dot_keep`); everything else in the entry resets after an hour (`freshen()`) | Failed retries must be counted across hours; RTTs must not go stale. |
| TLS 1.3 only, X25519 only, no SNI, ALPN `dot`, padding to 128 | What DoT servers actually run; SNI would send the name in the clear. A server without X25519 alerts 40 ("no X25519"), not HRR. |
| Suite order by hardware: AES-GCM first with AES-NI, ChaCha20 first otherwise | Fastest on each CPU. |
| No DoQ | A QUIC stack is several times the rest of the crypto, and few servers offer it. |

### Starting at boot and freeing the port (2.4.1, 2.4.2, 2.7.0)

| decision | why |
|---|---|
| The shipped unit has no `Conflicts=systemd-resolved` (2.4.2) | Found while chasing a VM where Elpis never started at boot, nothing logged; that VM's unit had never been enabled (see the gotcha below), so the race was not what it hit. The race is real all the same, modelled with user units on systemd 255: if resolved's start matters (a `Requires=` chain), or anything starts resolved while Elpis's start job waits for `network-online.target`, systemd drops or cancels Elpis's job silently, so `Restart=` never applies. Now Elpis always starts and fails loudly, and the operator masks resolved or sets `DNSStubListener=no`. The `ExecStopPost=` hand-back went with it. |
| Stopping resolved stops `systemd-resolved-monitor.socket` and `-varlink.socket` first (2.7.0) | systemd 258+ socket-activates them; with only the service stopped, the first varlink client started resolved again and it took port 53 back. Exit status 5 (not loaded) on older systemd is ignored. `elpis-install.sh` masks before it stops, for the same race. |
| `stop-port-owner: yes` (default) kills the port's holder, **only without systemd** (2.7.0) | Maintainer's call, 2026-11-28 (reverses "only resolved is ever stopped"). No service manager to ask on OpenRC/runit/s6/SysV hosts. SIGTERM, SIGKILL after 5 s; never pid 1, self or parent; looks again 1.5 s after the port clears and refuses if a supervisor respawned it. On systemd a unit's process is left to systemd. Linux only (`/proc`); elsewhere nothing is found, so nothing is stopped. |
| Port 53 on 127.0.0.53 / 127.0.0.54 named as resolved's stub without proof | Not root, Elpis can't read resolved's `/proc/<pid>/fd`, and "something is already listening" helped no one. Only the message uses this guess; nothing is stopped on it. |
| `IP_FREEBIND` on listeners, **not** on outbound sockets | Tested: on Linux an IPv6 socket with it, bound to an address the host doesn't have, sends from it (IPv4 gets `ENETUNREACH`). A listener only replies to queries that reached its address. |
| Outbound slots kept and retried (1, 2, 4, 8 s, then every 10 s); an absent IPv4 source no longer exits | The same "start, warn, catch up" as listeners. Before, IPv6 slots vanished silently until a restart. |
| "Not here yet" is a throwaway `bind()` to port 0, not `getifaddrs()` | The shipped unit's `RestrictAddressFamilies=AF_INET AF_INET6` refuses the netlink socket `getifaddrs()` needs, so it always fails under systemd. |

### Servers that refuse EDNS (2.4.4)

| decision | why |
|---|---|
| A FORMERR or NOTIMP with **no question section**, no OPT, to a query that carried one, is matched on ID, port and address alone | The servers for `mail.protection.outlook.com` (`ns1`/`ns2-proddns.glbdns.o365filtering.com`) send exactly that to any EDNS query. Matched on the question, it was dropped as a spoof, and every Exchange Online mail host timed out into a SERVFAIL. |
| Not believed from a server whose infra entry already says `ELPIS_EDNS_YES` | With no question there is no 0x20 to check, so a spoofer who guessed the ID and port could switch EDNS, and DNSSEC with it, off for a server that speaks both. What is left is the window before a server's first EDNS answer, or after an hour unused, when `freshen()` starts its entry over. |
| The same server is asked again, plain; not the next one | RFC 6891 section 7. A zone's servers usually run the same software, so the next one only returned the same FORMERR. |
| A reply with no question teaches nothing about 0x20 | It says nothing about how the name was sent. |
| DoT unchanged | No DoT server without EDNS has been seen. |

### Stale records past their signatures (2.4.5)

| decision | why |
|---|---|
| Stale **and** every signature outside its window → a miss, asked again | It can never validate. Built into an answer it was refused as bogus; read as DNSKEY or DS it failed every validation under the zone, with nothing to replace it for the whole serve-stale day. |
| Only stale records; a fresh one with an expired signature is still used | That is a zone that really is broken: it must stay bogus (EDE 7), not turn into a fetch loop and "no DNSKEY after 2 attempts". |
| Stale records inside their signatures still served | RFC 8767 is the point of serve-stale; those still validate. |
| Denials checked through the signatures kept with their proof | A NODATA/NXDOMAIN marker keeps its NSEC/NSEC3 and RRSIGs as items after the SOA, not in `sigcount`. A stale proof that lapsed can't show an unsigned cut. |
| The message cache left alone | Its stale replies go out with EDE 3 and a short TTL while a refresh runs, which already worked. |

### The built-in blocklist (2.5.0)

| decision | why |
|---|---|
| Compiled in from `bogus.txt` in the ElpisDNS repo, never fetched | Maintainer's call ("an array source file"); the list is gathered from their honeypot. Nothing at runtime depends on GitHub being reachable. The refresh `sed` one-liner is in the file's header comment. |
| REFUSED + EDE 15 (Blocked), not NXDOMAIN or a silent drop | REFUSED doesn't lie about the namespace; a drop makes stubs retry, which is more packets, not fewer. RFC 8914's 15 is "blocked by the resolver operator's policy". |
| Checked right after the RD/snoop check, before `localzone` | A listed name is refused whatever the type: ANY would otherwise get the RFC 8482 HINFO. Queries for a listed name aren't printed by `log-queries`, which comes later. |
| A hash table looked up once per label suffix, skipping suffixes with more or fewer labels than any entry | A linear walk would make every query pay for the length of a list that's meant to grow. About 16-22 ns per query on the maintainer's box, hit or miss (2026-10-09). |
| Only the client's question, not CNAME targets or NS names | The point is cheap refusal of floods; following chains would mean a task. |
| `blocklist: no` switches it off; no per-name unblock yet | An escape hatch for a false positive without a rebuild. `vtb.com` is VTB Bank's (NS `ns1-3.vtb.ru`), with a 3,367-byte signed DNSKEY answer (via 1.1.1.1, 2026-10-09), so likely there as an amplification name; its real users get REFUSED too. |

### The built-in forward list (2.6.0)

| decision | why |
|---|---|
| Asked of the public resolvers always, not only after the zone's own servers fail | Maintainer's request, modelled on the AdGuard Home upstreams they used as a stopgap (`[/charter.com/]1.1.1.1`). Asking first would pay the timeouts (8-10 s measured) on every cache miss, and keep feeding a rate limiter that is the cause. |
| Cloudflare and Google, two addresses each in IPv4 and IPv6 | On 2026-10-11: 1.1.1.1 SERVFAIL EDE 22 for `usda.gov` while 8.8.8.8 answered, and Cloudflare's IPv6 addresses SERVFAIL for `charter.com` while 1.1.1.1 and Google's answered. A forwarder's SERVFAIL already moves to the next address (`next_server`), so failover needed no new code. IPv6 added at the maintainer's request after the first PR push. |
| No ECS at all to them, not even ecs-ip-type: none's /0 | Maintainer's request ("ECH" in the request; no ECH exists in the tree, ECS was meant). The /0 would hide nothing worth hiding: Google would add this resolver's own subnet, which the zone's servers see anyway when asked directly. |
| A configured forward-zone/stub-zone covering the name always wins, however shallow | `forward-zone: .` to a chosen upstream must not quietly send some names to Cloudflare. |
| `elpis_route_depth()` leaves the list out | It drives the RFC 8020 cache rules and the DNSSEC exemption for an operator's private zones (a signed NXDOMAIN above a routed zone makes it insecure). Listed zones are public and signed-tree; exempting them would let a real "doesn't exist" turn forwarded data insecure instead of bogus. |
| Every list resolver failed → the zone's own servers, from the root | Added after the first PR push. On 2026-10-11 usda.gov was SERVFAIL from Cloudflare (both families) and Google's IPv6 while its own servers answered the maintainer's box. One pass over the list's addresses, not `max-retries` rounds: eight addresses at two providers are the retries. `list_off` survives CNAME restarts and is copied to child lookups, so it happens once and never loops; a CNAME from one listed zone into another skips the list for the second, accepted as rare. The forwarders' EDE is reset, or an NXDOMAIN from the zone would carry "Network Error". Never for a configured route. |
| Neither family usable → the zone's own servers, not SERVFAIL | Only reachable with `do-ipv4: no` and `do-ipv6: no`. A configured route isn't second-guessed this way. |
| The hash table moved to `nameset.c` | The blocklist's table, shared rather than copied. Same seed, same lookups. |

### Nameserver addresses that fail validation (2.6.1)

| decision | why |
|---|---|
| An NSADDR child (`addr_only`) that ends bogus or unverifiable keeps its records and NOERROR for `nsaddr_done()`; no client, no message cache, and its RRsets are still taken out of the RRset cache | 2026-10-22, user report: `fitgirl-repacks.site` (unsigned; NS `ns1`/`ns2.terradns.org`, whose zone's RRSIGs expired about 86 days earlier) was SERVFAIL EDE 22. 1.1.1.1 and 8.8.8.8 both answered it while both SERVFAIL `ns1.terradns.org A`, so they use such addresses for transport only. Signed targets are still validated on their own chain; for unsigned ones a forger of the address could forge the answer. |
| Still validated, not skipped like `ns_lookup_background()` (`warming`) | The verdict is kept for the log and the RRset cache; a skip would cache the records unchecked. |
| The user's two ideas, declined: comparing with 1.1.1.1/8.8.8.8, and accepting expired signatures | Both public resolvers SERVFAIL the failing names themselves, so there was nothing to compare; agreement isn't authentication, and it would send every bogus name to them. Expiry is replay protection; `signature-clock-skew:` is for clocks. `dnssec-permissive: yes` also "fixed" it, but serves `ns1.terradns.org` as NOERROR to clients, for every zone. |
| Not a negative trust anchor (`domain-insecure:` as in Unbound) | Not needed for this case; still a possible operator tool for a zone broken at its own answers. |

### Stale links in answers built from the RRset cache (2.6.2)

| decision | why |
|---|---|
| `cache_try()` sets `served_stale` when it adds an RRset at TTL 0. `task_finish()` then sends one refresh of the client's question (`prefetch` + `stale_refresh`), and the client still gets the stale answer | 2026-10-30, the user's 192.168.89.101 on 2.6.1: the `admin-portal.office.com` and `m365adminportal.anc.tm.svc.cloud.microsoft` CNAMEs were at TTL 0 in all 852 answers over 10 min. Such an answer's smallest TTL is 0, so it gets no message-cache entry, and so no prefetch ever comes. Reproduced on 2.6.1 with the clock-shift shim at +7400 s, with and without a client subnet; with the fix, every link is fresh on the second ask. Stale first and refresh in the background matches the message cache's stale path, rather than making the client wait. |
| The throttle is per worker, `w->stale[256]`, keyed by the message-cache key's hash plus the client subnet. One refresh in flight, the next no sooner than 1 s after the last, backing off 2^fails up to 64 s. A busy slot older than `query-total-timeout` is ignored | Without a throttle, every query for a stale name while upstream is down starts another 20 s refresh. It's per worker and not shared: a worker's tasks are its own, and a collision only costs an extra refresh. |
| Only for a client's question (`has_client`) | Kept to the case that was seen. A nameserver address that an NSADDR child takes stale from `cache_try()` is still never refreshed by this; no harm from that has been seen. Stale DNSKEY/DS goes through `val_cached()`, not `cache_try()`. |
| An NXDOMAIN from such a refresh counts as a failure | There's no message-cache entry to count `refresh-nxdomain-confirmations` in, so the stale answer stays, as before, with backoff. Deleting `orig_qname`'s records, as `note_refresh_outcome()` does, wouldn't reach a stale link deeper in the chain. Open. |
| No EDE 3 and no `serve-stale-reply-ttl` on these answers | Left as it was: they still go out at TTL 0 with no EDE, unlike a stale message-cache hit (TTL 30, EDE 3). Now it lasts for one answer, not a day. |

### Wildcard NODATA and weak RSA keys (2.6.3)

| decision | why |
|---|---|
| `elpis_nsec_proves_nodata()` accepts a wildcard NODATA (an NSEC covering the name, and one at `*.<closest encloser>` without the type or CNAME) and an empty non-terminal (a covering NSEC whose next name is below the name); `elpis_nsec3_proves_nodata()` accepts the RFC 5155 8.7 wildcard NODATA, as opt-out when the next closer's span is opt-out | 2026-11-23, the user's 192.168.89.103: `tracker.tiny-vps.com` A/AAAA SERVFAIL EDE 12, logged "2 NSEC/NSEC3 records, which do not prove ... has no such data". `*.tiny-vps.com` holds only TXT. 1.1.1.1, 8.8.8.8 and 9.9.9.9 all answered NOERROR + AD. The NSEC code had a comment saying this proof was valid, and returned 0. The closest encloser is the one `closest_encloser_labels()` already gives the NXDOMAIN proof. |
| A signature by an RSA key outside 1024–4096 bits is `ENOTFOUND` + EDE 1 from `elpis_rrsig_verify()`, like an unsupported algorithm, before any arithmetic. `elpis_rrset_validate()` returns the new `ELPIS_EUNSUPPORTED` when nothing verified, nothing failed, a weak key was hit, and `signing_keys_unusable()`: every non-SEP, non-revoked zone key in the set is unusable. `verify_for_current()` makes that `SS_INSECURE` | Same day: `ns1.cbn.net.id` SERVFAIL, both ZSKs (46742, 59885) 512-bit, KSKs 1024-bit. Three behaviours were on offer: SERVFAIL (as before), insecure (1.1.1.1: no AD, EDE 1 "unsupported key size") or secure (8.8.8.8, 9.9.9.9: AD). The user chose 1.1.1.1's. The key-set test is what keeps it from being a downgrade: a zone with a strong ZSK beside a weak one, its strong signature stripped, stays bogus. SEP keys are left out because they sign the DNSKEY set and are already proven by then. |
| Not done: EDE 1 on the insecure answer, and a DS signed only by weak parent keys | `server.c` attaches EDE only when the rcode isn't NOERROR. The DS check in the chain walk (`elpis_rrset_validate()` on the DS) still calls `ELPIS_EUNSUPPORTED` bogus; making it a cut needs a zone to test it on, and none was found. |

### Key rolls past a stale key set (2.7.1)

| decision | why |
|---|---|
| `val_cached()` still uses a stale DNSKEY/DS, and sends `elpis_refresh_material()` beside it: a background refresh, same slots and back-off as `stale_refresh()`, keyed as the DO question | 2026-11-30, the user's 89.23.82.53: `m.hotmail.com`, `www.outlook.com`, `cspv2.core.microsoft` SERVFAIL, logged "RRSIG 23993 by outlook.com.: no key with that tag; keys outlook.com.: 43591 4872". All four Azure DNS servers were serving 43591, 4872 and 23993, and 1.1.1.1 answered. Nothing ever refreshed a stale key set, so it lasted the serve-stale day whatever its TTL (3600). Waiting for a fresh fetch before using it was not chosen, because that brings back the upstream-outage collapse the stale read exists to avoid. |
| On a signature by a key tag the set lacks: `rekey()` deletes the zone's DNSKEY from the RRset cache and walks again from the anchor. Hooked in `verify_for_current()` (via `want_rekey`), the DS check in the descent, the DNSKEY-vs-DS check (`ds_key_absent()`, a KSK roll) and `denial_proves()` (via `proof_rekey`) | The safelinks names failed differently ("CNAME has no signature, and no unsigned delegation was proven"), but the cause was the same: the NSEC in outlook.com. proving `protection.outlook.com` unsigned was signed by 23993. The background refresh alone would leave the first answers after a roll SERVFAIL. |
| Once per zone per validation (`VAL_REKEYS` 4), never for a set cached under `VAL_REKEY_AGE` 30 s or one that came with TTL 0 | A forged answer naming an invented key costs at most one lookup per zone. A freshly fetched set would only come back the same. The age uses `orig_ttl - ttl`, which `put_material()` restarts when it re-files a set it has just verified. That can only make a set look younger, never older. |
| Not tested live against a real roll | `test_key_roll` covers the answer, the denial, the age guard and the refresh. The live run on 5399 was cold, so it had fresh keys anyway, and only shows no regression (the regression list matched 1.1.1.1). |

### CNAME chains out of order (2.7.2)

| decision | why |
|---|---|
| `elpis_rrlist_chain_order()` in `task_finish()`, before `cache_store_answer()`: a stable reorder of the ANSWER section from `orig_qname` along the CNAMEs, DNAME (and its RRSIG) before the names it covers, the rest after; other sections keep their slots | 2026-12-11, a user's Android phone: Roblox "Connection Error" behind a router using four Elpis DoH servers; it worked with Android's Private DNS set (which provider was not said). All ten instances, plain, DoH and DoT, reordered the chain. Every `*.roblox.com` API name came back CNAME, A, CNAME, CNAME: `RESP_CNAME` keeps the target's records from the reply, and the restart adds the middle links from the cache after them (`add_rrset()` skips the A it already has). Roblox's `nspx*` servers and 1.1.1.1, 8.8.8.8 and 9.9.9.9 all send the chain in order. Android's bionic `getanswer()` (from NetBSD's) skips a record whose owner isn't the name it has reached. That is from the source; the fixed build was not tried on a phone. |
| Ordered at the end, not by changing what `RESP_CNAME` keeps | That keep is there for provenance and for subnet-tailored copies, which never go into the shared cache (see the `add_rrset()` comment). Dropping it would cost a query per link under ECS. Order is only how the answer is presented, so it is fixed in one place for every path: wire, cache, or a mix. |
| After validation | The validator gathers records by owner and type, whatever their order. Child tasks (DNSKEY, DS) also pass through it, which is harmless: their records share one owner, and the reorder is stable. |
| Live check | A scratch instance with `ecs: yes` gave 0/46 Roblox names out of order, cold and cached, over UDP and TCP (every instance in production: 23/46). Signed chains (`www.ietf.org`, `www.isc.org`) still validate with AD. A DNAME was checked only in `test_chain_order`: the live test zone tried was bogus on 1.1.1.1 too. |

### Whose signature, and wildcard proofs (2.7.3)

| decision | why |
|---|---|
| `elpis_rrsig_fits()`: owner at or below the signer, Labels not below the signer's, never an expanded NSEC/NSEC3. Asked in `elpis_rrset_validate()` (which also wants signer = the key set's zone) and in `set_signer()` | Found while checking the user's question about CVE-2026-11721. That attack needs RFC 8198, which Elpis lacks, but a sibling name signed by any signed zone came out SECURE. In `set_signer()` too, or a junk RRSIG naming an unsigned zone makes a signed name insecure instead of bogus. |
| `mark_unreached_for_current()`: signer not reached and no cut proven is bogus | It was insecure, so naming the record's own owner as signer got round the check above. The same test unsigned sets already had. |
| Wildcard proof looked for in the reply (`copy_wildcard_proof()`), not kept in the RRset cache. `wildcard_usable()` makes an unjudged expansion a cache miss, and any expansion for a DO client | Keeping it would change the cache's layout. Asked of cached copies without this, it would be a false SERVFAIL like the outlook.com ones. |
| `elpis_trr_t.cached_sec`: a cached expansion keeps its verdict when its chain is validated again | A judged wildcard CNAME in front of an unjudged target sends the whole chain back to the validator, without the proof. |
| Opt-out, or more than 100 iterations: insecure, not bogus | RFC 5155 section 9.2, RFC 9276. |
| A new Elpis forwarding to 2.7.2 or older: SERVFAIL for signed wildcard names | Seen live. The old one drops the proof; any validator behind it has the same trouble. Not worked around: a missing proof is what an attack looks like. |
| Live check | 72 names, 792 questions, old and new builds side by side: no rcode or answer changed. AD on Outlook names differs from one query to the next on both builds and on 1.1.1.1: it follows the CNAME, `atm2.outlook.mira...` signed, `shed.outlook.acdc...` not. |
| `check_denial()` asks about `t->qname`, the chain's target, with only the NSEC/NSEC3 signed by the zone whose SOA came with the denial | A CNAME in the answer section counted as an answer. The first signer is the CNAME's zone, not the target's, and an earlier link may have brought NSEC records of its own. |
| A target denied with no SOA (`denied_bare()`) gets a walk of its own: insecure if a cut is proven, else bogus | An unsigned zone may do that, and `synth_nodata()` does. Calling it bogus outright would be a false SERVFAIL. |
| NXDOMAIN on a CNAME reply is ignored and the CNAME followed | The rcode is unsigned. Costs one query for a dangling CNAME, and the denial then has an SOA to be cached by. |
| `denial_usable()`: a cached denial doesn't end a chain with an unjudged link in it. `t->sec` goes back to unchecked at each CNAME or DNAME off the wire | The denial's proof isn't replayed, so the chain was sent out unvalidated. |
| `hands_off()` in nsec.c, and the same in `find_closest_encloser()` | RFC 6840 section 4.1, RFC 5155 section 8.3. |
| Live check of the denial work | 112 names, 1,344 questions, mostly types an alias's target lacks, against the build before it: no rcode or answer changed. 33 differed in AD only: an unsigned CDN target, or a cached denial, which has no AD. |
| `ELPIS_RRF_JUDGED` on a cached denial; without it `denial_usable()` makes it a miss for anyone who didn't set CD | `cache_negative()` files a denial before any verdict, and `cache_try()` answered from it: after `dig +cd` for a name under `dnssec-failed.org`, the next client got NXDOMAIN, not SERVFAIL. |
| A flag, not a verdict in `sec` | INSECURE on a DS denial already means a proven unsigned cut (`note_unsigned_zone()`, `below_unsigned_cut()`). Writing it there for any insecure answer would switch validation off below. |
| Judged on the denial itself (`denial_stands()`), not the answer | An unsigned CNAME makes the whole answer insecure without its target's denial being looked at. |
| `denial_mark()` compares a digest first | A CD client can replace the cached denial while the validator waits on a key. `test_signer_zone` covers that race on one worker thread, not with two at once. |
| DS/DNSKEY children, warming and `dnssec-permissive` are exempt | The first are proven by the walk itself; none of the others would ever be judged, so they'd ask again every time. |
| Live check | The same 112 names and 1,344 questions: no rcode or answer changed, but `usda.gov` HTTPS timed out at dig's 12 s. Asked again with 25 s on three fresh instances of each build, both give SERVFAIL after 10-11 s: its servers don't answer. |

### Older ones

| decision | why |
|---|---|
| CLOCK, not LRU, in the caches | A hit is a relaxed byte store under a shared lock; LRU would put a writer on the hottest path. |
| No RFC 5011 | A writable anchor state file is a path for walking the resolver onto an attacker's key. |
| No RFC 8198 aggressive NSEC | The hash tables can't give the ordered index it needs; half an implementation is worse. |
| No `getaddrinfo()` / NSS | Static glibc builds stay safe; privilege drop can't silently fail. |
| Default port 5335 | 5353 is mDNS, and avahi holds it; the clash would be silent. |
| `edition:` self-declared; signed licences for real claims | See `docs/licensing.md`; licences never change resolution. |
| Identity probe never carries an IP | An unauthenticated UDP probe must not map anyone's network. |
| Releases are named | Maintainer's wish, from 2.4.0. Ask for each name. |

## 🚧 Gotchas

- **`pkill -f <pattern>` kills your own shell** when the pattern appears in the
  command line. Stop processes by PID.
- **The user may run real Elpis instances.** Check `ps` before stopping
  anything; test on high ports with a scratch config.
- **Check vectors with Python's `cryptography` before freezing them.** RFC
  7748's second vector was once misremembered.
- **Most authoritative servers drop SYNs to port 853.** About 90% of DoT tests
  end in the 3 s timeout. Known to speak DoT (October 2026): `b.root-servers.net`
  (170.247.170.2), Facebook's authoritative servers, Wikimedia's (198.35.27.27),
  and some `.gr` servers.
- **TLD warming at startup** triggers DoT tests against many TLD servers in the
  first seconds (about 100). Normal.
- **Loopback `connect()` refuses synchronously**; remote refusals arrive later
  as an event. `dot.c` handles both.
- **A Python TLS test server adds 40 ms per query** (Nagle) unless it sets
  `TCP_NODELAY`. That's the test server, not Elpis.
- **Infra entries expire after an hour of disuse**, except while their DoT
  state needs keeping.
- **An NS record holds 4 IPv4 addresses, 2 IPv6 and one port.** A route's
  addresses (up to 8, any ports) are spread over pseudo-nameservers named
  `<zone>`, `2.<zone>`, ... by `route_to_deleg()`. Before that, the extra
  ones were silently dropped and every address got the last port listed.
- **`elpis -d` stays in the foreground.** Run it as a background task. With
  `log-file:` set, the startup dump goes to the file and later lines go to
  stderr, so don't wait on the file for "listening with".
- **The status API wants a session**: `POST /api/login` then `GET /api/status`.
- **`webui_assets.h` is generated.** Edit `web/index.html` and run `make`.
- **A disabled unit looks exactly like a cancelled one**: inactive,
  `Result=success`, `NRestarts=0`, not a line in the journal. Ask for
  `systemctl is-enabled` before theorising about transactions. 2.4.2 was
  first written up as fixing a race on the maintainer's VM; the unit there
  had simply never been enabled.
- **`Conflicts=` can cancel a unit with no trace.** A queued start job is
  replaced by the stop that a conflicting unit's start brings: the unit is
  inactive, not failed, and nothing is logged. Test transactions like this
  with throwaway user units in `$XDG_RUNTIME_DIR/systemd/user`
  (`systemctl --user`), no root needed.
- **No sudo, but `unshare -rn sh script.sh` works**: root inside a private
  network namespace, so `ip addr add`, veth pairs and port 53 all work. That
  is how the boot race was reproduced: start Elpis, then add the address. Use
  a **veth pair** for IPv6: a dummy link is NOARP and skips duplicate address
  detection, so its addresses are never `tentative`.
- **Ageing the cache needs a clock shift.** Stale-data bugs only show once a
  record is past its TTL *and* its signature, and the test binary can't move
  the cache clock. A scratch `LD_PRELOAD` that adds a file's seconds to
  `CLOCK_REALTIME` and `CLOCK_MONOTONIC` works (`clock_gettime` and `time`;
  re-read the file every 200 ms). Real upstreams sign live: pick the shift so
  the cached signature has expired but a fresh one has not (Route 53: cache,
  wait 3 min, shift +63 min). After the shift, ask a name that is only in
  the RRset cache, such as a chain's middle link or the AAAA when only the A
  was asked. A name in the message cache takes that cache's stale path
  instead.

## 📌 Open items

| item | note |
|---|---|
| ARMv8 AES/PMULL path | not written: no aarch64 toolchain or qemu to test it. ARM uses the portable AES (ChaCha20 is offered first there anyway). |
| X25519 speed | 154 µs/op with 10×25.5-bit limbs; 51-bit limbs with a 128-bit type could be ~4× faster. Only matters if handshakes get frequent. |
| DoT session resumption | not done; each handshake is full. |
| P-256 key share | only if the "no X25519" counter shows real servers need it. |
| README contact for commercial support | a TODO comment, waiting on the maintainer. |
| `accounts.pandasecurity.com` on the maintainer's box | 2026-10-08: SERVFAIL EDE 6 on every query for minutes, healed after a fresh DNSKEY/CNAME fetch. Reproduced locally only as EDE 7 (stale CNAME past its signature), which heals after one failure; the fix covers stale answers and stale DNSKEY/DS/denials past their signatures. The box's own log line was not seen, so its exact EDE 6 path is unconfirmed. |
| `admin.microsoft.com` false EDE 6 on the user's 192.168.89.102/.103 | 2026-10-30, 2.6.1: SERVFAIL EDE 6 for every name from `admin-portal.office.com` down to the `afdcafe` CNAME. Every signature and every `+cd` copy verified offline, and every box held the right keys; it healed by itself in about 5 min. Not reproduced locally in 10 min of polling, nor with a clock shift. The stale-link fix above isn't known to be the cause. The `dnssec: bogus answer for ...` log line from those boxes is the next step. Same shape as the 2026-09-29 false bogus. .102 answered after it was rebuilt with the fix, but a rebuild restarts Elpis with empty caches, so that doesn't show the cause is gone. |
| `test_dot` fails on a long-up machine | "unavailable: plain for good, its entry kept for it" uses a fixed `now = 1000000` but checks against the real monotonic `elpis_cached_now_s()`, so it fails once uptime is past about 13.6 days. Seen 2026-10-30 at 29.6 days; fails the same way on 2.6.1. A test bug, not a regression. |
