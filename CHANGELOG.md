# Changelog

Notable changes, newest first. Versions follow [semantic versioning](https://semver.org):
the major number changes when a config file that worked stops working.

From 2.4.0 on, each release also has a name, shown beside the version by
`elpis -V`, at startup, in the About window and in the identity probe as
`codename=`.

Every binary also carries the exact commit it was built from. The About window
on the status page shows it, and so does the identity probe:

```bash
nslookup -q=txt elpis.sakurako.oomuro 127.0.0.1
```

## 2.7.3 "Border Papers" — 2026-12-25

Papers are only good for the country that issued them. Elpis took a DNSSEC
signature from any signed zone as good for any name, so whoever could alter
its replies could forge names in zones that weren't theirs. Now a zone's
signature stops at its own border, and "no such name" and wildcard answers
have to carry their proof. Updating is recommended for everyone who
validates, which is the default.

No config that worked stops working, with one exception: an Elpis that
forwards to an older Elpis. See the note below.

### Security

**A signature is now only believed for names inside its signer's zone.**
Elpis checked an RRSIG with the keys of whatever zone it named, and never
asked whether that zone holds the record. Someone able to alter or forge
replies on the way to Elpis could sign any name with the key of any signed
zone they owned, and Elpis called it secure, with AD. Now the signer must be
the name or a parent of it, and the Labels field may not reach above the
signer. A signer for which neither keys nor an unsigned delegation can be
proven is bogus; it used to count as insecure.

The missing Labels check is the one behind CVE-2026-11721 (BIND) and
CVE-2026-52688 (PowerDNS Recursor). That attack also needs answers built
from cached NSEC records (RFC 8198), which Elpis doesn't do.

**A wildcard's answer now needs proof that the name itself doesn't exist**
(RFC 4035 section 5.3.4). A genuine `*.example.com` record could be replayed
over a `www.example.com` that exists. A client that sets DO now gets that
proof too, in the authority section.

**"No such name" at the end of a CNAME now has to be proven for the CNAME's
target.** Any CNAME in the answer used to end the check, so behind a signed
one a target could be denied by an unrelated NSEC record, or by the
unsigned NXDOMAIN code alone, and the client got it with AD. NXDOMAIN on the
reply that carries a CNAME is no longer believed either: Elpis follows the
CNAME and asks the target's own zone.

**A parent zone's NSEC or NSEC3 at a delegation no longer denies names below
it** (RFC 6840 section 4.1). It is genuine and seems to cover them, so it
could be replayed to deny any name in a signed child zone.

**A denial nobody validated is no longer served from the cache.** A client
that turns checking off (`dig +cd`) gets its answer unchecked, but a "no such
name" or "no such data" it brought in was then given to every other client.
For a name under `dnssec-failed.org` that turned SERVFAIL into NXDOMAIN. The
same happened to a target behind an unsigned CNAME. Such a denial is now
asked for again, and validated, before anyone who didn't set CD gets it.

> [!IMPORTANT]
> If one Elpis forwards to another (`forward-zone:`), update the one being
> asked first. Older versions leave the proof out, so a newer Elpis behind
> one answers SERVFAIL, EDE 12, for signed wildcard names.

## 2.7.2 "Stepping Stones" — 2026-12-11

Stepping stones only get you across when each one is where the last one
leads. Elpis sent some CNAME chains with the address in the middle,
ahead of the links that point to it. Android gave up on them, and the
Roblox app couldn't connect. Now every chain goes out in order.

No config that worked stops working.

### Fixed

**A CNAME chain could go out with its address in the middle, and Android
found no address in it.** When a server answered a CNAME with the rest of
the chain in the same reply, Elpis kept all of it, then added the remaining
links from the cache after it. The final record ended up between the first
and second CNAME:

```
apis.roblox.com.             CNAME  titanium.roblox.com.
edge-term4-sin2.roblox.com.  A      128.116.97.3
titanium.roblox.com.         CNAME  edge-term4.roblox.com.
edge-term4.roblox.com.       CNAME  edge-term4-sin2.roblox.com.
```

Every `*.roblox.com` API name has that three-link chain, and every Elpis
resolver sent it like this, over UDP and TCP and through AdGuard Home's DoH
and DoT. Roblox's own servers and 1.1.1.1 send it in order. Android reads the
chain from the top, skips an address whose name it hasn't reached yet, and so
had none: the Roblox app showed "Connection Error". Now the answer section is
put in chain order before it is cached or sent. Each link comes with its
signatures, a DNAME comes before the CNAME it implies, and anything off the
chain goes last. Validation is unchanged: it runs before the reorder.

## 2.7.1 "Key Ring" — 2026-11-30

A key ring is only useful while it holds the keys that fit. When a zone
changed its locks, Elpis kept trying the keys it had, for up to a day, and
answered SERVFAIL for names that 1.1.1.1 answered. Now it fetches the new
keys when a signature asks for one it doesn't have, and keeps its key sets
fresh in the background.

No config that worked stops working.

### Fixed

**A zone that rolled its keys was SERVFAIL here until the old keys left the
cache.** The validator used a DNSKEY or DS set past its TTL for as long as
serve-stale kept it, a day by default, and never asked for a fresh one. When
outlook.com. began signing with a new ZSK (23993), the copy here still held
only 43591 and 4872. So `m.hotmail.com`, `www.outlook.com`,
`cspv2.core.microsoft` and every `*.safelinks.protection.outlook.com` name
were logged as `bogus answer ... no key with that tag` and SERVFAIL, while
1.1.1.1 answered them. Now a stale key set is refreshed in the background as
it is used. A signature by a key the cached set lacks gets that zone's DNSKEY
set fetched again, once per zone and only if the copy is at least 30 s old,
before anything is called bogus. The same applies to a DS that names a key
the set lacks (a KSK roll), and to an NSEC or NSEC3 proof of an unsigned
delegation. What is fetched is proven against the DS as before. No check is
relaxed: a key the zone never published is still bogus.

## 2.7.0 "Open Harbour" — 2026-11-29

A harbour is no use if something else is moored at the only berth. Elpis
asked for port 53 and found it taken: on newer systemd, by a systemd-resolved
that its own sockets kept waking back up; on hosts without systemd, by
whatever daemon was there first, which Elpis could only name before giving
up. Both now clear the way. And `elpis-update.sh` builds again on Alma and
Rocky Linux.

No config that worked stops working. A host without systemd where Elpis used
to refuse to start, because another process held its port, now has that
process stopped instead; `stop-port-owner: no` keeps the refusal.

### Added

**`stop-port-owner:` frees the port on a host without systemd.** On OpenRC,
runit, s6 or SysV init (Alpine, Void, Devuan, Gentoo), running as root, Elpis
now stops whatever holds a port a `listen` line asks for: SIGTERM, then
SIGKILL 5 s later. Before, it named the process and exited. It never stops
init, itself or its parent, and when a supervisor starts the process straight
back up it says so and exits rather than share the port. On by default;
`stop-port-owner: no` restores the old refusal. On a systemd host nothing
changes: only systemd-resolved is ever stopped there.

### Fixed

**systemd-resolved came back through its varlink sockets.** systemd 258 and
later socket-activate `systemd-resolved-monitor.socket` and
`systemd-resolved-varlink.socket`. Elpis stopped only the service, so the
first program to ask resolved anything started it again and it took port 53
back. Elpis now stops both sockets first. `contrib/elpis-install.sh
RESOLVED=replace` now masks resolved before stopping it, for the same reason.

**`elpis-update.sh` failed on Alma and Rocky Linux** with `cannot find -lm`
([#31](https://github.com/PururinCollective/elpis-resolver/issues/31)). It
builds with `make static`, which needs the static C library, and Red Hat's
family keeps that in `glibc-static`, not installed by default. A new `make
static-check` asks first. `make static` now stops at once and says what to
install, and `elpis-update.sh` builds a dynamically linked binary instead.

## 2.6.3 "Paper Locks" — 2026-11-23

A lock made of paper is no lock, and no reason to bar the door either. Two
names that 1.1.1.1 answers were SERVFAIL here. `tracker.tiny-vps.com` sits
under a wildcard that has no A record, and Elpis did not accept that proof.
`cbn.net.id` signs with 512-bit RSA keys, which Elpis will not use, and it
treated them as forged; it now answers that zone as unsigned, without AD, as
1.1.1.1 does.

No config that worked stops working.

### Fixed

**A wildcard that lacks the type asked for is a NODATA, not bogus.**
`tiny-vps.com` has a wildcard, `*.tiny-vps.com`, that holds only TXT. So
`tracker.tiny-vps.com` A is answered "no such data", with two signed NSEC
records: one shows the name itself does not exist, the other sits at the
wildcard and shows it has no A. RFC 4035 section 3.1.3.4 calls this a wildcard
NODATA. Elpis looked only for an NSEC at the name itself, so it called the
answer bogus (EDE 12, NSEC Missing) and answered SERVFAIL, where 1.1.1.1,
8.8.8.8 and 9.9.9.9 all answer it with AD. Elpis now accepts this proof, for
NSEC and for NSEC3 (RFC 5155 section 8.7). It also accepts the NSEC proof of
an empty non-terminal: a name with nothing at it but names below it.

**A zone signed only with keys too small to use is answered as unsigned.**
`cbn.net.id` signs its records with two 512-bit RSA keys. Elpis uses RSA keys
of 1024 to 4096 bits, and it called every answer from that zone bogus, so
`ns1.cbn.net.id` was SERVFAIL. 1.1.1.1 answers it without AD, with EDE 1
(Unsupported DNSKEY Algorithm); 8.8.8.8 and 9.9.9.9 accept the keys and set
AD. Elpis now does what 1.1.1.1 does, which is what RFC 4035 asks for a zone
signed only with algorithms a validator does not support: the answer is
served, without AD. That happens only when no signing key in the zone's key
set is usable. With a usable key beside the weak one, a lone weak signature
is still bogus, because stripping the strong signature would leave exactly
that. EDE 1 is not attached, since Elpis sends EDE only with errors, and a
signed zone delegated from such a zone is still SERVFAIL.

## 2.6.2 "Turned Hourglass" — 2026-10-30

The sand had run out, and nobody turned the glass. A record in an answer
that had gone past its TTL now gets asked for again, instead of going out at
TTL 0 for a day. `admin.microsoft.com` had two of its links stuck that way on
one resolver.

No config that worked stops working.

### Fixed

**An answer with a stale record in it gets refreshed.** A question with no
prebuilt answer of its own is answered from the RRset cache. That happens for
the AAAA when only the A was asked before, or for a name partway down a CNAME
chain. A record in such an answer that had gone past its TTL went out at TTL 0,
and it was never asked for again. An answer with a 0 in it never goes into the
message cache, and only a hit there starts a refresh. So the record stayed
stale for as long as `serve-stale` kept it (a day), or until its signatures
ran out. On 2026-10-30, two of the five links behind `admin.microsoft.com`,
`admin-portal.office.com` and `m365adminportal.anc.tm.svc.cloud.microsoft`,
were at TTL 0 in every answer one resolver gave for ten minutes. The client
still gets the stale answer straight away, as RFC 8767 allows. Now a refresh
of the same question goes out alongside it, and the next client gets the fresh
answer from the message cache. These refreshes run one at a time per question,
and back off to a minute while they keep failing, like the message cache's
own.

## 2.6.1 "Faded Signposts" — 2026-10-23

The sign still points the way. When a zone's nameservers have their own
addresses in a zone whose signatures have run out, Elpis now uses those
addresses to reach the servers and for nothing else. Anyone who asks for the
addresses themselves still gets SERVFAIL. `fitgirl-repacks.site` had been a
SERVFAIL here while 1.1.1.1 and 8.8.8.8 answered it.

No config that worked stops working.

### Fixed

**A zone whose nameservers' own addresses fail validation is still asked.**
`ns1` and `ns2.terradns.org` are in a zone whose signatures ran out at the
end of July 2026. Elpis refused those addresses as bogus, like any answer,
and that left the zones they serve with no server to ask: `fitgirl-repacks.site`,
an unsigned zone with nothing wrong in it, was SERVFAIL (EDE 22), while 1.1.1.1
and 8.8.8.8 both answered it. An address looked up for a nameserver is now
used to reach that server, even when it fails validation, and for nothing
else. It is never handed to a client or kept in a cache, so asking for
`ns1.terradns.org` itself is still SERVFAIL (EDE 7), as it is at 1.1.1.1 and
8.8.8.8. Nothing is given up: an answer from a signed zone is checked against
that zone's own chain, whichever server sent it, and anyone able to forge an
address could forge an unsigned zone's answer directly. The log line ends
`used only as a nameserver's address` instead of `replying SERVFAIL`.

## 2.6.0 "Borrowed Wings" — 2026-10-12

The long way round. A few zones' servers won't answer Elpis, while Cloudflare
and Google have the names. Elpis now carries a short list of them and asks
those resolvers instead, over IPv4 and IPv6, never with a client's subnet, and
still validates what comes back. If they fail as well, the zone's own servers
are asked after all. And a `forward-zone:` or `stub-zone:` now uses every
address it lists, each on its own port.

No config that worked stops working.

### Added

**Zones whose servers won't answer Elpis are asked through public resolvers.**
`charter.com`'s servers time out from Elpis in Malaysia, and `usda.gov`'s
rate-limit a busy resolver to nothing, while Cloudflare and Google have both
names. Asked directly, every name under them was a SERVFAIL (EDE 22) after 8
to 10 seconds. A built-in list (`src/forwardlist.c`, 2 zones) now sends a
listed name, and anything below it, to 1.1.1.1, 1.0.0.1, 8.8.8.8 and 8.8.4.4,
or their IPv6 addresses, with RD set, as a `forward-zone:` would: the fastest
first, the next when one times out or answers SERVFAIL. If none of them
answers, the zone's own servers are asked after all, as if the name weren't
listed. Answers are still validated; `usda.gov` comes back with AD. These
queries never carry EDNS Client Subnet, whatever `ecs:` says. A configured
`forward-zone:` or `stub-zone:` that covers the name comes first, so
`forward-zone: .` keeps everything with its upstream. The status page counts
them as **via the forward list** and **forward list fallbacks**, and the
`SIGUSR1` statistics as `forwardlisted=` and `forwardfallback=`. On by
default; `forwardlist: no` switches it off.

### Fixed

**Every address of a `forward-zone:` or `stub-zone:` is used, each on its
own port.** A route takes up to 8 addresses, but they were all kept on one
nameserver record, which holds 4 IPv4 addresses, 2 IPv6 and one port. A
fifth IPv4 or third IPv6 address was dropped without a word, and every
address was asked on the port of the one listed last:
`stub-zone: corp 127.0.0.1@5300 127.0.0.2` asked both on 53.

## 2.5.0 "Erdentempel" — 2026-10-10

Refused at the door. A resolver open to an ISP's customers is also asked for
names whose only purpose is to make it work: random labels under a flooded
domain, and big signed answers aimed at a spoofed address. Elpis now carries
a list of them, gathered by the ElpisDNS honeypot, and answers them REFUSED
before the cache is looked at. And `elpis -t` now fails a config with a bad
value in it, rather than calling it OK.

No config that worked stops working.

### Added

**A built-in blocklist refuses names that are asked only to make a resolver
work.** A resolver that answers an ISP's customers on plain port 53 is asked
for random labels under a domain, each one a cache miss and a resolution of
its own, and for names with big signed answers from spoofed addresses, so the
answer lands on someone else. The names the ElpisDNS honeypot gathers are now
compiled in (`src/blocklist.c`, 11 names). A query for one of them, or for any
name below it, over UDP or TCP and of any type, is answered REFUSED with EDE
15 (Blocked) before the cache is looked at. The lookup is a hash per label of
the question, about 20 ns whether it matches or not, so it costs no more as
the list grows. Nothing is resolved, sent upstream or cached for it. The
status page's counters and the `SIGUSR1` statistics count them as
**blocked**. On by default; `blocklist: no` switches it off. Only the name
the client asks is checked, not a CNAME target.

### Fixed

**`elpis -t` fails a config with a bad value in it.** It logged the bad line
and the error count, then printed `configuration OK` and exited 0, so a check
before a restart passed a config that would run on defaults. With
`access-control: 10.0.0.0/8 bogus`, that was a resolver refusing the clients
the line was meant to let in. The check now ends with `configuration check
failed: 1 error(s) in elpis.conf` and exits 1. A clean config still prints
`configuration OK` and exits 0. A normal start is unchanged: it logs the line,
keeps the default for that setting, and runs. `contrib/elpis-update.sh`
therefore no longer restarts onto such a config, and both it and
`contrib/elpis-install.sh` show the error lines when the check fails. An
unknown setting is still only a warning, and doesn't fail the check.

## 2.4.5 "Celestial Cascade" — 2026-10-08

Stale, but not past its signatures. Zones that sign each answer as they
serve it, Route 53 among them, could have a name go SERVFAIL about an hour
after it was first looked up, because Elpis kept using a cached copy whose
signature had expired. Such a copy now counts as missing, and Elpis fetches
a fresh one.

No config that worked stops working.

### Fixed

**Names on zones that sign on the fly stop going SERVFAIL after an hour.**
`accounts.pandasecurity.com` was a SERVFAIL (EDE 6 or 7, DNSSEC Bogus or
Signature Expired) while 1.1.1.1 answered it. It is a CNAME with a TTL of
300 in a zone hosted on Route 53, which signs each answer as it serves it,
with a signature that expires about an hour later. Serve-stale keeps a
record for a day past its TTL, and when a client asked for a type the
message cache had no answer for, Elpis built the answer from those stale
records, signature and all. The validator then found the signature expired
and refused the whole answer, though the zone was serving a good one. A
cached record that is past both its TTL and the end of every signature on
it can never validate, so Elpis now treats it as missing and asks again. The
same goes for the DNSKEY, DS and denial records the validator reads from
the cache: a stale one whose signatures have run out used to fail every
validation under its zone until serve-stale let it go, and is now fetched
again. Records still inside their signatures are served stale as before, and
a fresh record whose signature has expired is still refused.

## 2.4.4 "Celestial Equations" — 2026-10-07

Mail to Microsoft 365. Every Exchange Online mail host, the names under
`mail.protection.outlook.com`, was a SERVFAIL, because their servers refuse
EDNS in a way Elpis took for a spoof. Elpis now asks such a server again
without EDNS, as Cloudflare's and Google's resolvers do, and gets the same
answers they do.

No config that worked stops working.

### Fixed

**Exchange Online mail hosts resolve again.** Every Microsoft 365 domain
receives mail at a name under `mail.protection.outlook.com`, such as
`contoso-com.mail.protection.outlook.com`, and every one of them was a
SERVFAIL (EDE 22, No Reachable Authority), as was the zone's own name. A mail
server using Elpis could not deliver to any of those domains. The zone's
servers do not speak EDNS: they answer any query that carries it with
FORMERR, and leave the question section out of that reply. Elpis checks each
reply against the question it asked, so this one matched nothing, was dropped
as a possible spoof, and the query timed out. A FORMERR with no question, to
a query that carried EDNS, is now read as the server refusing EDNS, and the
same server is asked again without it, as RFC 6891 asks. It used to go on to
the next server instead, even when the question matched, and get the same
FORMERR there. Such a reply can only be matched on ID, port and address, so
it is not believed from a server that has already answered EDNS: a spoofer
cannot use it to turn EDNS, and with it DNSSEC, off for a server that speaks
both. The log says once in a while which servers refuse EDNS.

## 2.4.3 "Resilient Journey" — 2026-10-06

Looking after the host, not just the binary. `contrib/elpis-install.sh` sets
up and keeps current what `elpis-update.sh` never reached: the `elpis`
account, the systemd unit, and enabling it, so Elpis starts at boot. With
`RESOLVED=replace` it also puts Elpis in systemd-resolved's place on
`127.0.0.53`. Both scripts run in place from the git clone, `/opt/elpis-resolver`
recommended, and copy nothing out of it but the unit. Tried on a Proxmox LXC
container: after the script and a reboot, Elpis came up by itself.

No `elpis.conf` that worked stops working. `elpis-update.sh` now runs from
the clone itself; a copy left in `/usr/local/sbin` by the old instructions
goes on working as the old version, but nothing needs it.

### Added

**`contrib/elpis-install.sh`, for everything around the binary.** For a git
clone built in place, `elpis-update.sh` pulls, builds and restarts,
but a pull never reached the installed systemd unit, so a host kept the unit
it was first set up with: 2.4.2's fix to the unit did nothing there until
someone copied it by hand. `elpis-install.sh` creates the `elpis` account,
installs or updates the unit (keeping the old one as `elpis.service.bak`),
and enables the service, which `make install` never did. With
`RESOLVED=replace` it also takes systemd-resolved's place: it masks resolved
and replaces `/etc/resolv.conf`, a link into `/run/systemd/resolve` that
points at nothing once resolved is gone, with a file naming Elpis on
`127.0.0.53`. It looks before each step, refuses before changing anything
when the config and resolved cannot work together, and `DRY_RUN=1` shows
what it would do. Both scripts run in place and look after the clone they sit
in, copy nothing out of it but the unit, and refuse to run on anything but a
git clone; with a precompiled binary, replace the binary and keep your own
unit. `/opt/elpis-resolver` is the recommended place, and they say so
elsewhere; the unit is written for the clone's own path.
`elpis-update.sh` now says when the unit in `contrib/` has changed, and is
run from `/opt` too, not copied to `/usr/local/sbin` as its old header said.

### Fixed

**Elpis can take over 127.0.0.53 cleanly.** `listen: 127.0.0.53@53`, or the
wildcard on port 53, answers on systemd-resolved's stub address in its place,
so a resolv.conf naming it keeps working. Two messages assumed only resolved
ever listens there. Stopping resolved as root warned that 127.0.0.53 "is no
longer listening" even when Elpis was about to answer on it; now it says
nothing then, and warns instead when `/etc/resolv.conf` is a link into
`/run/systemd/resolve`, which points at nothing after a reboot without
resolved. And 2.4.2 named an unknown holder of 127.0.0.53 or 127.0.0.54
"systemd-resolved's stub" even with resolved masked, when the holder is more
likely an Elpis that has not let go yet; it now says so only while a
systemd-resolved process is running.

## 2.4.2 "Lettersong" — 2026-10-05

The shipped systemd unit could lose a silent race with systemd-resolved at
boot and leave Elpis not running, with nothing in its log. It no longer
touches resolved, and Elpis says plainly when resolved is in the way. Same
name as 2.4.1: it finishes what that release set out to fix.

No `elpis.conf` that worked stops working. If you install the new systemd
unit on a host where systemd-resolved still holds port 53, Elpis will refuse
to start until you free it: see below.

### Fixed

**Elpis comes up after a reboot under the shipped systemd unit.** The unit
stopped systemd-resolved with `Conflicts=systemd-resolved.service`, and at
boot that could lose without a word. Elpis's start waits for
`network-online.target`; when anything asked for resolved in the meantime,
systemd cancelled Elpis's start, left it inactive, and logged nothing, so
`Restart=` never fired. This was found, and reproduced with test units, while
chasing a VM where Elpis was not running after a reboot, with
`Result=success`, `NRestarts=0` and nothing in the journal. That VM turned out
to have a unit that was never enabled, which looks exactly the same, so the
race is real but was not what that VM hit. The unit no longer mentions
resolved, and the hand-back of port 53 in
`ExecStopPost=` went with it. Elpis always starts now. If resolved still holds
the port, Elpis names it and the fix, exits, and `Restart=` tries again. Not
running as root, it could not see who held the port and said only
"something is already listening"; on 127.0.0.53 and 127.0.0.54 it now says
it is systemd-resolved's stub. Free the port once with `systemctl disable
--now systemd-resolved` and `systemctl mask systemd-resolved` (disabled
alone, any unit that wants it still starts it), or turn off only the stub
with `DNSStubListener=no`. An installed copy of the old unit still races:
install it again from `contrib/`.

## 2.4.1 "Lettersong" — 2026-10-05

Starting at boot in an LXC container or a VM, before the network has
finished coming up. A listen address that was not there yet stopped Elpis
until someone restarted it, and an `outgoing-interface:` address that was
not there yet was given up on, which could leave it asking nothing over IPv6
until a restart. Both are now waited for, with a warning at startup naming
any address that is not up yet.

No config that worked stops working.

### Fixed

**A listen address that is not up yet no longer stops Elpis at boot.** In an
LXC container or a VM, Elpis can start before its LAN or IPv6 address is
there: DHCP finishes later, and a new IPv6 address stays tentative for a
second or two while duplicate address detection runs. A `listen:` line on
that address failed with "Cannot assign requested address", Elpis exited,
and it needed a restart once the machine was up. A `webgui-listen:` address
failed the same way, which left the resolver running and the status page
missing. Listeners now bind with `IP_FREEBIND`, as unbound's `ip-freebind`
does, and answer as soon as the address comes up. A warning at startup names
any address that is not there yet, so a typo still shows. Outbound sockets
are not changed: an IPv6 socket with that option would send from an address
the host does not have.

**An `outgoing-interface:` address that is not up yet is waited for.** The
same boot race on the outbound side. Elpis gave up on the address at
startup: an IPv6 one quietly, so it asked nothing over IPv6 until a restart,
and an IPv4 one by exiting. In a container whose IPv6 address was still
tentative, IPv4 worked and IPv6 was simply gone. Now the sockets for it are
tried again after 1 s, 2, 4 and 8, then every 10 s, with a warning at
startup and a line in the log when the address comes up. Tested with a veth
pair in a network namespace, with duplicate address detection running: the
IPv4 sockets opened 2 s after start and the IPv6 ones 2 s later, and an
upstream saw queries from both addresses.

## 2.4.0 "Intrinsic Future" — 2026-10-05

DNS over TLS to authoritative servers. With `authoritative-dot:
opportunistic`, what Elpis asks the root, the TLDs and the authorities goes
encrypted to every server that takes DoT on port 853, and plain, as before,
to the rest. Tested live on dnscheck.tools, which shows ADoX. The TLS 1.3
client for it is written in this tree, so Elpis is still one static binary
with no dependencies. Also `caps-exempt:`, for servers that answer
case-randomised names but do not recognise them.

No config that worked stops working. `authoritative-dot` is off by default.

### Added

**`authoritative-dot: opportunistic` encrypts what Elpis asks authoritative
servers, where they allow it.** RFC 9539's unilateral opportunistic DNS over
TLS: each root, TLD and authoritative server is asked plain as before, with a
copy of the query over TLS on its port 853. A server that answers there gets
its queries over DoT only, on a kept-open connection, for
`authoritative-dot-ttl` (24 h) after its last answer, and is preferred over
servers that do not take it. One whose DoT fails is asked plain and tested
again every `authoritative-dot-retry` (1 h), and given up after
`authoritative-dot-max-try` (24) failed retries. A DoT query that goes
unanswered is asked again plain at once, so a server whose DoT breaks costs a
lookup no more than its usual timeout. Queries over DoT are padded to
128-byte blocks. The certificate is not checked, as RFC 9539 has it, so this
stops someone watching the path, not someone sitting on it. Off by default.
The status page has a **DoT servers** window. From a host in Malaysia,
`b.root-servers.net` and Facebook's authoritative servers answered over DoT;
most others drop port 853.

The TLS 1.3 client for it is written in this tree, as the rest of the
cryptography is, so Elpis is still one static binary with no dependencies:
X25519, HKDF, ChaCha20-Poly1305 and AES-128-GCM (on AES-NI where the CPU has
it), checked against RFC 7748, 8439, 5869 and 8448 and against OpenSSL.

**`caps-exempt:` sends names under a zone without case randomisation.** The
DNS leak test at publicdns.info resolves a one-off name under
`dnsprobe.online` and asks that zone's server which resolver came for it. The
server answers a case-randomised name correctly but records it only when it
arrives in lowercase, so through Elpis, with `use-0x20` on as it is by
default, the test found no resolver at all and scored the leak check 50. It
does the same to Google Public DNS. A server like this cannot be spotted from
its answers, unlike one that drops randomised names, so the zone has to be
named. `caps-exempt` takes a zone, is repeatable, and covers every name at or
below it, as in Unbound. The shipped config lists `dnsprobe.online`, and the
config merge brings that line into existing installs.

## 2.3.0 — 2026-10-03

Two DNSSEC features, both checked by dnstest.dev. Post-quantum downgrade
protection: when a zone's DS names ML-DSA, a valid P-256 path no longer
stands in for a broken ML-DSA one. And RFC 8509 root key sentinels, so the
rollover to KSK-2024 on 11 October can be checked from outside: Elpis trusts
it, and now says so.

No config that worked stops working. `harden-pq-downgrade` and
`root-key-sentinel` are both on by default.

### Added

**Post-quantum downgrade protection (`harden-pq-downgrade: yes`).** A zone
signed with both a classical algorithm and ML-DSA was only as strong as the
classical one, because any one valid path was enough (RFC 6840). Whoever can
forge P-256 could sign its DNSKEY set or an answer and be believed.
`downgrade.mldsa44.dnstest.dev`, its ML-DSA path broken and its P-256 path
good, came back with AD. Now, when a zone's DS names a post-quantum algorithm
Elpis implements, a post-quantum key must authenticate the DNSKEY set, and
only post-quantum keys sign for the zone after that. That zone is SERVFAIL
with EDE 6, as on 1.1.1.1, and the log names the policy as the reason. Zones
already sign every RRset with each of their algorithms, so a correctly signed
one is not affected. `no` goes back to any valid path.

**RFC 8509 root key sentinels (`root-key-sentinel: yes`).** A name whose first
label is `root-key-sentinel-is-ta-NNNNN` or `-not-ta-NNNNN` is answered by
whether the root key with that tag is trusted here: the signed answer, or
SERVFAIL. Both root keys are compiled in, so KSK-2024 (38696) is reported as
trusted ahead of the rollover on 11 October 2026. Before this, every sentinel
name resolved, and dnstest.dev's rollover check could only say
"inconclusive". A sentinel SERVFAIL is not held in the failure cache, so it
does not come back as a cached error.

## 2.2.1 — 2026-10-02

Two DNSSEC fixes found on Cloudflare's ML-DSA-44 test zone. A zone that
publishes its DNSKEY or DS with TTL 0 validates; every name under
`mldsa44.dnstest.dev` was SERVFAIL with EDE 9 before. And a denial whose proof
does not fit the client's UDP size is truncated, so the client asks again
over TCP, instead of going out with AD and no proof.

No config changes.

### Fixed

**A zone whose DNSKEY or DS has TTL 0 validates.** The RRset cache keeps
nothing with TTL 0, and the validator read keys and DS only from that cache.
So the keys were fetched, dropped, looked for, fetched again, and the answer
went out SERVFAIL with EDE 9 (DNSKEY Missing). Cloudflare's ML-DSA-44 test
zone, `mldsa44.dnstest.dev`, serves its DNSKEY that way. A lookup the
validator starts now holds back its TTL-0 answer, and only the validations
waiting on that lookup get it, until each has its verdict. It still goes into
no cache, so no client is answered from it and serve-stale never sees it.
`valid.mldsa44.dnstest.dev` now has AD, and `invalid` and `expired` fail with
EDE 6 and EDE 7, the same as on 1.1.1.1. A denial of DS with TTL 0 is held
the same way.

**A proof too big for UDP is truncated, not dropped.** To a client that sets
DO, the authority section of a "no such name" or "no such data" reply is the
proof: the SOA, the NSEC or NSEC3 records and their signatures. When it did not
fit the client's UDP size, a freshly resolved reply went out without it, with
AD set and no TC, so the client had nothing to check and no reason to ask
again over TCP. `nosuchname.mldsa44.dnstest.dev`, whose proof is 7.7 KB of
ML-DSA-44 signatures, came back that way every time. The same reply from the
message cache was already truncated. Now both are: TC and nothing else, and
the client gets the whole proof over TCP. A client without DO gets the reply
without that section, as before.

## 2.2.0 — 2026-09-30

EDNS Client Subnet, so a content network answers for where the client is
rather than where Elpis is. Servers that stop answering are held down instead
of being asked again for every new name. `make` now carries new shipped
defaults into an existing config. The `bogus answer` warning now says which
RRset failed and why. Chasing false bogus verdicts on a resolver in production
also turned up a forged "no such data" that was believed after it had been
refused once, and a CNAME target that went into the answer twice. Both are
fixed.

No config that worked stops working. `ecs:` is off by default.
`server-hold-down: 30` is on, and `0` turns it off.

### Security

**A forged "no such data" is refused every time, not only the first time.**
A denial from a signed zone is cached under the question before it is checked.
When the check failed, the cleanup took out the SOA and NSEC records by their
own names, but not that entry. So the client got SERVFAIL once, and as soon as
the failure cache let the question through again, five seconds the first time,
the denial was served from the cache: NOERROR, with no proof and no AD. It is
now taken out with the rest. A `badsig` name from dnscheck.tools, asked for a
type it does not have, showed it; so did `bkc.hasil.gov.my AAAA` on a resolver
where the check had failed for another reason.

### Added

**EDNS Client Subnet (`ecs: yes`, RFC 7871).** Off by default. A content
network picks a server near whoever asks, and without this the one asking is
Elpis. So AdGuard in Malaysia with an Elpis in Singapore among its upstreams
got Singapore's servers for every question that went there. With ECS on, a /24
or /56 of the client's address goes with the query. `www.taobao.com`, for one,
now answers a Malaysian subnet and a Singaporean one with different addresses.
`ecs-ip-type` picks the address:
- `client`: the client's own subnet, from its ECS option or its source address.
  A private address gets this resolver's.
- `this`: this resolver's public subnet.
- `none`: a /0.

An answer tailored to one subnet is cached for that subnet alone and never
enters the shared RRset cache. The root and TLDs are never sent a subnet, and
a server that ignores it is sent none for an hour. `ecs-zone:` narrows it to
chosen zones. The client's option is echoed back with the answer's scope. When
a query carries more than one ECS option, the last one is used. AdGuard Home
appends the client's subnet to the `0.0.0.0/0` Firefox's DNS over HTTPS sends.
The first build refused such queries with FORMERR, and Firefox in TRR-only mode
then could not resolve any name it had not cached. See
[EDNS Client Subnet](docs/configuration.md#-edns-client-subnet).

**`make` merges new shipped defaults into `bin/elpis.conf`.** The config used
to be seeded once and never touched again, so a setting added in a new release
never reached a config that already existed, and nobody was told. When a pull
now changes `elpis.conf`, `make` does a three-way merge, the way git merges a
branch: new settings and comments arrive, your edits stay, and the
previous copy is kept as `bin/elpis.conf.bak`. Where the new defaults and your
edits changed the same lines, `bin/elpis.conf` is left alone. The merge with the
conflicts marked goes to `bin/elpis.conf.new`, and `make` warns every time until
you save `bin/elpis.conf` again. The defaults each copy was last merged with are
kept in `bin/elpis.conf.shipped`. A tree built before this finds them in git
history. See
[when the shipped defaults change](docs/configuration.md#when-the-shipped-defaults-change).

**`local.mk` keeps your build settings.** Put `OPT`, `CC`, `PREFIX`,
`LICENCE_ISSUER`, or anything else from the build-variable table in `local.mk`
at the top of the tree, one `NAME = value` per line. See `local.mk.example`.
Git ignores the file, so a pull leaves it alone. It also reaches `sudo make
install` and `contrib/elpis-update.sh`, which do not get your shell's
environment. That matters most for `LICENCE_ISSUER`: a build without the key
rejects every licence, and nothing says so. `make` lists the settings it took
from the file. A value on the command line still wins. `UNAME_M` can now be
set there too; it was always recomputed.

**Servers that stop answering are held down (`server-hold-down: 30`).** A
server silent for 10 s and three queries in a row, while other servers kept
answering, is not asked again for 30 s. After that, one query goes through to
see if it is back. When every server a zone has is held, the query gets
SERVFAIL (EDE 22) at once instead of after `query-total-timeout`. Before this,
each new name under `spectrum.com`, whose Charter servers answer nothing from
some networks, cost sixteen queries and up to 20 s. Holds are per question
type, so a server that drops only HTTPS is still asked for A. The status page
counts these answers as **cut short by a hold**, and SIGUSR1 as `held=`. A new
**Held servers** window lists each server held, the zone, the types it is held
for, a countdown to its next try, and the client and name whose query set the
hold off. Set `0` to turn holds off. See
[a zone whose servers never answer](docs/troubleshooting.md#-a-zone-whose-servers-never-answer).

### Fixed

**A CNAME's target is no longer answered twice.** When a server answered a
CNAME and its target's records in the same reply, both were kept. The lookup
that follows the CNAME then found the target in the cache and added it again.
`home-office365-com.b-0004.b-msedge.net` came back with its A record twice. The
same record twice is only untidy. Two different copies of one RRset are worse:
an answer that rotates, a reply tailored to one subnet (and so never cached
over the older copy), or another worker caching a different reply in between.
The validator reads all of it as one RRset that neither signature covers, and
answers SERVFAIL. The copy from the wire is kept, with its own signatures.

### Changed

**The `bogus answer` warning says which RRset failed and why.** It used to
name the question and the algorithm of the first signature anywhere in the
answer. For a CNAME chain that was rarely the link at fault, and it never said
what was wrong. It now names the RRset and, for each signature, the key tag,
algorithm and signer, and what stopped it: no key with that tag, a revoked or
non-zone key, a date outside the validity window (and by how much), or a failed
check. It also lists the tags the key set holds, how much of the per-answer
signature budget was spent, and the extended DNS error:

```
dnssec: bogus answer for x-expiredsig.test.dnscheck.tools. A: x-expiredsig.test.dnscheck.tools. A,
1 record; RRSIG 10210/ECDSAP256SHA256 by test.dnscheck.tools.: expired 86400 s ago;
keys test.dnscheck.tools.: 10210; 0 of 64 signature checks spent (EDE 7 Signature Expired); replying SERVFAIL
```

An unsigned RRset in a signed zone, a denial that proves nothing, a DS or
DNSKEY that fails higher up the chain, and a lookup the validator gave up on
are each named the same way.

**`contrib/elpis-update.sh` leaves `OPT` to `local.mk` unless `MARCH` is
given.** It always passed its own `OPT`, which would override the file. Without
`MARCH` and without `local.mk`, a build now gets the Makefile's default flags,
which add `-fomit-frame-pointer` to what the script used to pass.

**`contrib/elpis-update.sh` refuses a config with conflict markers in it,** and
ends by saying so when new defaults are waiting on a manual merge. Elpis would
start with such a config and skip the marker lines as bad settings.

## 2.1.0 — 2026-09-28

Found by a stress test. 1,413 lookups across popular global, Malaysian,
Indonesian, Singaporean and Chinese sites, e-commerce, streaming and gaming
were checked against 1.1.1.1. The dnscheck.tools DNSSEC matrix was run, along
with 100,000 queries a second from cache, fuzzing, and ASan, UBSan and
valgrind under all of it. It turned up a KeyTrap exposure, a way to deny names
in signed zones, stored XSS on the status page, a handful of zones whose
servers drop the HTTPS queries browsers make for every site, and room to make
cache hits and signature checks several times cheaper.

No config that worked stops working. The new `quirk:` directive is optional.

```
                                  before     after
cold lookups, p50                 194 ms     89 ms
ECDSA P-256 verification          2.7 ms     0.53 ms
cache hits, one worker            46,000/s   81,000/s
matches 1.1.1.1 (of 1,413)        1,393      1,397, plus 8 where 1.1.1.1 fails
dnscheck.tools DNSSEC matrix      —          313 of 313 (1.1.1.1: 285)
```

### Security

**KeyTrap (CVE-2023-50387): signature checks are now limited.** Every
signature on an RRset was tried against every key whose tag matched, and a zone
can make every tag collide. A DNSKEY set of 48 keys sharing one tag, against an
RRset with 48 signatures, cost 2,304 public-key operations for a single answer:
seconds of CPU for one query, from anyone able to make Elpis resolve a name in a
zone they run. Validation now tries at most 8 signatures per RRset, 4 keys per
signature when tags collide, and 4 keys matched by a DS or trust anchor, with at
most 64 public-key operations per answer. A legitimate answer needs one to
three. Running out is answered SERVFAIL; it is never treated as "unsigned".

**RSA keys with an exponent over 64 bits are refused.** The cost of an RSA
verification grows with the exponent, and RFC 3110 allows 4096 bits: one such
check took 167 ms, against half a millisecond for the usual 65537. Every
deployed key uses 3 or 65537, and OpenSSL, and so BIND and Unbound, already
refuse larger exponents for moduli above 3072 bits.

**An empty answer from a signed zone is no longer taken on trust.** A reply with
no record at all, not even an SOA, was counted as insecure. So a forged "no such
data" for any name in a signed zone was believed and served without AD, which is
the stripped denial RFC 4035 exists to catch. It is now bogus, and answered
SERVFAIL with EDE 12 (NSEC Missing).

**Stored XSS on the status page.** The page's HTML escaping left single quotes
alone, and its attributes are single-quoted. A query name containing `'`, which
any allowed client can send, and which a web page can make a browser send, was
shown in the top-names list inside a `title` attribute, and could add an event
handler there. Single quotes are now escaped as well.

**Failed status-page logins are throttled.** A failed login was logged but never
slowed down, so a script could keep guessing, one PBKDF2 run per guess, holding
the page's only thread. After five failures in a row an address waits one
second, doubling with each further failure up to fifteen minutes, and gets
`429 Too Many Requests` with no password hash computed. A successful login
clears it.

**Two large stack frames are gone, and workers get at least 1 MiB of stack.**
A 64 KiB buffer on the reply path, and a 21 KiB one zeroed for each DS match,
now use per-worker scratch space. musl gives a thread 128 KiB by default, and
the deepest path, a reply followed by an ML-DSA verification, needed more than
half of that before these were counted.

### Added

**Quirks: known-broken zones are answered instead of abandoned.** Some zones'
servers drop HTTPS queries at a firewall, or answer through a load balancer
that ignores the types it does not handle. Resolving them by the book ended in
SERVFAIL, seconds later. The new `src/quirks.c` has a built-in list:
`cimb.com.my`, `tnb.com.my` and `bpi.com.ph` drop HTTPS and SVCB, `m1.com.sg`
answers them with an empty reply, and `www.kemenkeu.go.id` refers them back to
itself. Their HTTPS lookups now answer "no data" in milliseconds. A new
`quirk:` directive adds zones or switches built-in ones off. Answers made up
this way are validated like any other, so none of this can make a signed
zone's answer insecure. See [docs/quirks.md](docs/quirks.md).

### Fixed

**NXDOMAIN answers were never served from the cache.** The message cache only
took NOERROR, and the RRset cache's check for a cached NXDOMAIN looked at every
name above the one asked but not the name itself. So every repeat of a name that
does not exist went back to its zone, about 30 ms each time. Such repeats are
now answered in microseconds. A refresh that returns NXDOMAIN for a name that
had an answer still has to be confirmed `refresh-nxdomain-confirmations` times
before it replaces that answer.

**A signed zone's "no data" lost its proof when its SOA had TTL 0.** A zero
negative TTL skipped the SOA and the NSEC3 records as well as the cache entry,
so every such answer from `esdm.go.id` went out without AD, and would have
failed with the change above. The proof is now kept; only the cache entry is
skipped.

**DNSKEY and DS queries never got AD.** A client asking for them directly got
an answer nobody had validated: the exemption meant for the validator's own
chain-walk lookups applied to everybody. The copies those lookups fetched were
also served from the message cache with no verdict on them. `dig . DNSKEY
+dnssec` now comes back with AD.

**A load balancer's non-answer ended in SERVFAIL.** When a zone's servers answer
a type they do not serve with an empty non-authoritative reply, or a referral
back to the zone itself, Elpis went round every server three times and failed.
If nobody gives a real answer, "no data" is now the answer, as it is on
1.1.1.1. `www.m1.com.sg` HTTPS now answers in 30 ms instead of failing after
3 rounds.

**Retry rounds only ask servers that stayed silent.** The extra rounds through
a zone's servers are there for packet loss. They also re-asked servers that had
just answered REFUSED or SERVFAIL, which will say so again: `www.kemendesa.go.id`,
whose servers refuse the question, took 15.5 s to fail and now takes 4.4 s,
and `www.qoo10.sg` 0.35 s instead of 1.3 s. A server that timed out on its
last query is now given `query-timeout` rather than up to four times that. It
is still heard if it answers late.

**A glueless delegation waited for both of a nameserver's lookups.** It now
carries on as soon as one address is known, instead of waiting for the slower
of the A and AAAA lookups.

**The status page works behind a reverse proxy that mounts it under a path.**
Proxied as `https://host/elpis/`, the page loaded but then asked for
`/api/status` at the root of the host, which the proxy did not pass to Elpis,
so logging in never got past the login box. The page now makes every request
relative to where it was loaded from. The session cookie is no longer set with
`Path=/`, either: it is scoped to the path the page sits under, so it is not
sent to every other application on that host.

**A `forward-zone` or `stub-zone` with a name that is not a domain name is
reported.** The name was converted on every lookup, and one that did not
convert was skipped without a word, so the route silently never applied. It
is now converted once, when the line is read, and a bad one is logged as a
configuration error with its file and line, like any other bad setting.

**`make test` could link stale objects.** The dependency files of the signing
Ed25519 and test-issuer licence objects were never included, so a header change
left both built against the old struct layout, and every Ed25519 test failed
for no reason in the code.

### Changed

**ECDSA and RSA verification are 3–5× faster.** The bignum code ran every
operation across all 144 limbs it can hold, for eight-limb P-256 numbers too.
It now only touches the limbs in use, and Montgomery multiplication uses 64-bit
limbs where the compiler has a 128-bit product (GCC and Clang on 64-bit
targets), with the portable code as the fallback. ECDSA P-256 went from 2.7 ms
to 0.53 ms, RSA-2048 from 0.13 ms to 0.04 ms, and RSA-4096 from 0.55 ms to
0.16 ms. In the cold-cache site test (1,413 lookups), p50 went from 194 ms to
89 ms.

**Cache hits are about 75% cheaper to serve.** Every query, cached or not, was
checked against the special-use names (`localhost`, `.onion`, the private
reverse zones and so on) by converting all 45 of them from text first. That was
85% of the CPU a cache hit cost. They are now converted once, and a name is
checked against them only when its top-level label could match. One worker
went from about 46,000 to 81,000 cached answers a second. The whole resolver
answered 100,000 queries a second from cache for 10 s with no loss, p50
80–130 µs, and peaked at 207,000–221,000 on four cores shared with the load
generator. `forward-zone` and `stub-zone` names are no longer converted on
every lookup either.


**Stopping elpis under the shipped systemd unit starts systemd-resolved
again.** Starting elpis already stopped resolved through `Conflicts=`, and
stopping it left the host with no resolver at all. Now `ExecStopPost=` starts
resolved again when elpis stops and is not coming back. A restart, a crash
that `Restart=` recovers from, and a system shutdown leave resolved alone, and
so does a resolved you have disabled. Reinstall the unit to pick this up.

**The source files are sorted into folders.** `src/` had grown to forty files
side by side. They now live in `src/dns/`, `src/cache/`, `src/dnssec/`,
`src/resolver/`, `src/server/`, `src/net/`, `src/simd/` and `src/webui/`,
with startup, configuration, logging, counters and the licence left at the top.
Every file kept its name and its code, and the headers stay in
`include/elpis/`. A local branch rebases across the move, because git follows
the renames. A patch applied with plain `patch` needs the new paths.
`make clean` now removes every object under `src/`, including ones a build on
another branch left behind.

**Hashing a name is faster.** The last few bytes of a name, after its whole
16-byte blocks, were copied into a buffer one at a time and read back as
words, and the read had to wait for the byte stores: about 7 ns, half of
hashing a typical name. On little-endian machines they are now read with
overlapping word loads that never touch a byte outside the name. Other
machines keep the byte loop, and the hash is the same either way.

## 2.0.2 — 2026-09-25

### Fixed

**A glueless-name flood could grow a worker to gigabytes.** `max-pending`
capped the client queries admitted, but a resolution is more than one task: it
spawns children for a glueless zone's nameserver addresses and for the DNSSEC
chain walk, and background refreshes make tasks of their own. None of those
were counted, so a flood of uncacheable names on glueless, signed zones — a
livestream app cycling through thousands of unique CDN hostnames — fanned the
child trees out to hundreds of thousands of tasks at once, roughly 100× the
limit, and grew the process to several gigabytes. Task creation now stops at a
ceiling of four times `max-pending`, counting children and refreshes, so the
table can never grow past the memory the config budgets for; past it a task is
refused, which every caller already answers with SERVFAIL or a degraded
lookup.

**Memory a spike used was never handed back.** glibc keeps freed allocations on
its arenas' free lists rather than returning them to the OS, so once a burst
drained, the resident size stayed at the peak — 3.9 GiB seen holding 200 MiB of
live caches — indefinitely. A worker now trims the heap back once a minute when
the load has passed, so the resident size follows the working set down again.

## 2.0.1 — 2026-09-24

### Changed

**The build string names the release.** A build from a release tag reports
just the tag, `v2.0.1`. Any other build reports its branch and commit,
`main@bcc97d252fac`. It appears in the About window, the status JSON and the
identity TXT record. The `-dirty` suffix is gone. It marked every build made
with an uncommitted change, and a release showing it looked broken.

### Added

**`dns64-strip-a`: an IPv6-only network without turning IPv4 off.** With
`dns64: yes`, A questions are answered with no A records (NOERROR: the name
still exists), so a client sees only AAAA. That is the real AAAA where a name
has one and a synthesised address in the DNS64 prefix where it does not, so
everything it looks up is reached over IPv6 or through NAT64. `ipv4only.arpa`
keeps working, so CLAT still finds the prefix. A client that sets DO and CD is
validating for itself and gets the real data, as with DNS64. Every client of
the resolver loses IPv4 in DNS, so it is meant for an instance or listener of
its own:

```
dns64: yes
dns64-prefix: 2402:4e20:b00b:7fff:64:ff9b::/96
dns64-strip-a: yes
```

### Fixed

**DNS64 listed a CNAME chain twice.** Synthesising for a name reached through
CNAMEs copied the chain from its A lookup into an answer that already held it,
so `www.baidu.com` AAAA listed every CNAME twice.

## 2.0.0 — 2026-09-24

The first release meant to be left running. After the review that made 1.1.15,
this one went looking for what the review had not reached: forwarding set-ups,
the shutdown path, and a benchmark across the services people actually use.

It is 2.0 for one reason. Behind `forward-zone: .`, a private zone that the
upstream serves now has to be routed here as well (see **Changed**), so a
config that resolved it before will not until that line is added. Apart from
that, no config that worked stops working.

The benchmark covered 28 groups of popular services, 1,221 lookups: Epic,
Ubisoft Connect, EA, Steam, Google, YouTube, Telegram Web, WhatsApp, Pixiv,
Apple, Microsoft and Windows Update, Discord, Lowyat.net, GitHub, ASUS, MSI,
Acer, Gigabyte and other PC vendors, Taobao, Shopee, Malaysian banks and
government sites, and more. Every host of a site was asked A, AAAA and HTTPS
at once, as a browser asks, and each answer was checked against 1.1.1.1:

```
                         p50       p90       p99
Elpis, warm cache        0.6 ms    1.1 ms    1.5 ms
Elpis, cold cache        82 ms     269 ms    709 ms   (real recursion from empty)
1.1.1.1 from here        4.2 ms    15.5 ms   170 ms
```

Elpis agreed with 1.1.1.1 on 1,218 of 1,221 answers. In two of the three, a
CDN answered differently for a different location. In the third,
`www.pbebank.com` AAAA, Elpis answered and 1.1.1.1 returned SERVFAIL. The
lookups that failed are the ones the zone itself breaks: `www.cimb.com.my`'s
nameservers drop HTTPS-type queries unanswered, so 1.1.1.1 cannot answer them
either.

### Added

**Resolution failures are remembered (RFC 9520).** A question whose resolution
ends in SERVFAIL is answered SERVFAIL straight away for a while, with EDE 13
"Cached Error". The first hold is 5 seconds; it doubles while the same
question keeps failing, up to a minute, and any answer clears it. Before
this, every retry repeated the whole failed resolution. For `www.cimb.com.my`
HTTPS that took 5.3 seconds the first time and 9.5 the second, and browsers
ask that type for every site and retry failures. Every worker thread shares
the one record, so a retry arriving on a different worker is answered at
once too. Refusals under `max-pending` are not recorded.

### Fixed

**Behind `forward-zone: .`, an answer stripped of its signatures was
served.** Every record is stamped with the zone that served it, and the
validator declines to judge an unsigned record with no stamp. The stamp was
the zone's label count, which made the root 0, the same as no stamp. Under
`forward-zone: .` the root is the zone every question is asked under, so
nothing forwarded was ever judged. A forwarder, or anything on the path to it,
could remove the signatures from a signed answer and have it served as an
ordinary unsigned one, without AD, instead of refused. `harden-dnssec-stripped`
did nothing in that mode. Answers that arrived signed were validated as usual.

Through a forwarder that removes the signatures from A and AAAA answers:

```
                                      before           now
www.isc.org A                         NOERROR, no AD   SERVFAIL, EDE 10
dnssec-failed.org A                   NOERROR, no AD   SERVFAIL, EDE 9
github.com A                          NOERROR, no AD   NOERROR, no AD
```

And through one that does not validate, a name whose signatures are missing at
the source:

```
<id>-nosig.test-alg13.dnscheck.tools  NOERROR, no AD   SERVFAIL, EDE 10
```

An unsigned answer is now followed down the signed tree, through the same
forwarder, until its zone is proven unsigned. The proof is kept, so the next
name under the same unsigned zone costs no further signature checks: 20 new
names under github.com took 5 verifications, where without it they took 41.
When resolving directly, the root zone's own data is now judged the same way;
nothing that validated before changes.

**DNS64 skipped DNSSEC-aware clients and synthesised for the one it must
not.** RFC 6147 has a client that sets both DO and CD validate for itself and
do its own synthesis, so it must be given the data untouched. DO alone is
what any DNSSEC-aware forwarder sends, AdGuard Home with DNSSEC enabled among
them, and it should be synthesised for like anyone else. Elpis had the two
the other way round. Behind such a forwarder an IPv6-only client got no
address at all for an IPv4-only name, and CLAT on Android, Windows and
Apple devices could not find the NAT64 prefix from `ipv4only.arpa`:

```
github.com AAAA, DO set       before: NOERROR, no answer   now: 64:ff9b::14cd:f3a6
ipv4only.arpa AAAA, DO set    before: NOERROR, no answer   now: 64:ff9b::c000:aa ...
github.com AAAA, DO and CD    before: synthesised          now: left as it is
```

Names with real AAAA records, NXDOMAIN answers and answers that fail
validation are treated as before: kept, not synthesised over, and SERVFAIL.

**AD was set on NXDOMAIN answers that NSEC3 opt-out cannot prove.** Some
signed zones prove that a name does not exist with an NSEC3 "opt-out" span.
That shows the name is not among the records the zone signed, but an unsigned
delegation the zone chose not to sign could still be there. RFC 5155 section
9.2 forbids AD on such an answer, and Unbound and 1.1.1.1 leave it off. Elpis
set it, for every nonexistent name under `.com` and `gov.my`, among others. It
no longer does. Denials from zones that do not use opt-out, such as `isc.org`
and `nic.cz`, keep AD.

**`www.hasil.gov.my` failed with SERVFAIL.** The site of LHDN, Malaysia's tax
authority, is a CNAME to a name in an unsigned zone delegated below
`eservices.hasil.gov.my`, and that name is itself a CNAME, to Microsoft's
application proxy. Checking the chain of trust down to the answer, Elpis asked
for `eservices.hasil.gov.my`'s DS and got the CNAME back. It never found a DS
answer, and gave up with `no DS for eservices.hasil.gov.my after 2 attempts`.
A name that owns a CNAME cannot be the start of a delegated zone, so the check
now carries on past it. `www.hasil.gov.my` and `mytax.hasil.gov.my` resolve,
insecure as they should be, and `hasil.gov.my` itself keeps AD.

**Zones on a DNS provider's nameservers were always asked through the same
one.** Whether that nameserver was near or far made no difference. When a
zone's nameservers live in another domain, as on Google Cloud DNS, Route 53
or Azure DNS, Elpis looked up the address of one of them, used it, and cached
the zone that way. The others were never looked up while that one answered.
`telegram.org` was always asked through `ns-cloud-b1`, 80 ms away, never
through `b2` or `b4`, which are 7 ms away. Each new Telegram name also cost
a second round trip, a query-minimisation probe for `web.telegram.org` that
the cache could already answer. The other nameservers are now looked up in
the background and measured like any other server, and the probe is skipped
when the cache already has the answer. New Telegram names went from 164 ms to
7–9 ms. Telegram Web opens a dozen of them (`kws1`–`kws5`, `zws1`–`zws5`,
`venus`, `pluto` and more) as it loads.

**The private-zone rule from 1.1.15 now applies only to the zone configured.**
1.1.15 answered a stub-zone or forward-zone as insecure when the signed tree
proved it did not exist, and it applied that to any name under any configured
route. A route high in the tree, such as `stub-zone: .` for a local copy of the
root or a route for a whole TLD, covers every name below it. Under such a
route, a proof that `nosuchname.com.` does not exist made forged data for
`x.nosuchname.com.` insecure instead of bogus. The rule now needs the
configured zone to be at or below the name proven not to exist: `corp.` routed
and `corp.` denied. The exception for RFC 8020 (nothing below a nonexistent
name) is bounded the same way. Stub and forward zones for private names
resolve as in 1.1.15.

**Lookups still running at shutdown are freed.** Stopping the process freed
the queries it had outstanding but not the lookups waiting on them. Each of
those was left behind, and so were client TCP connections still waiting for an
answer. 1.1.15 reported nothing only because its test workload had finished
everything before it stopped. Stopped mid-flight, after 350 queries and 50 TCP
clients of which 40 were still waiting, it left 1.6 MB in 249 allocations. Now
every lookup still running is freed without answering anyone, then every
client connection is closed. Stopped the same way, valgrind reports 0 bytes in
use at exit: 5,447 allocations, 5,447 frees.

### Changed

**A private zone behind `forward-zone: .` has to be routed here too.** This
follows from the fix above. If the upstream serves `corp.` from a stub-zone of
its own, this instance no longer takes its word for it. The signed tree says
`corp.` does not exist, so the zone is refused (SERVFAIL, or NXDOMAIN once that
denial is cached) until it is routed here as well. It is then answered as
insecure, as in 1.1.15:

```
forward-zone: . 10.0.0.53
forward-zone: corp 10.0.0.53
```

## 1.1.15 — 2026-09-24

A release review: the faults a resolver meets after weeks of running that a
benchmark never shows. TCP, which answered only from the cache, and stub zones
under DNSSEC work again. Memory has a ceiling, the status page no longer waits
on a slow client, and valgrind reports nothing at exit. No config that worked
stops working. `tld-refresh` and `root-refresh`, always in the shipped config,
now take effect, and `tcp-idle-timeout` means what it says.

### Added

**The CPU a binary was built for, beside the compiler.** The startup line, the
About window and the CPU pane of the Task Manager now say what the build was
aimed at as well as what built it:

```
elpis 1.1.14 starting: ..., epoll, gcc 13.3.0, x86_64 znver3 (native), ...
```

The instruction set — `x86_64`, `arm64`, `riscv64` and so on — comes from the
compiler's own predefined macros, so it is what the binary is. The CPU is
`-march` and `-mtune` as the compiler resolved them, which is how
`-march=native` becomes `znver3 (native)`. A build that set neither says
`generic`; one that tunes for something else says `haswell tuned for znver3`.

**`max-pending`, a ceiling on the resolutions a worker has open.** Nothing
limited them before. Each takes about 11 KB, 26 KB more while it is being
validated, and lives as long as `query-total-timeout`: 30,000 queries to a zone
whose servers answered slowly took the process from 5 MB to 326 MB, and a flood
of names that miss the cache carried on until the kernel stepped in. Past the
ceiling, a query that misses the cache is answered SERVFAIL at once, which a
forwarder in front takes as its cue to try another upstream. It is counted as
`overload=` in the statistics and logged with a rate-limited warning. Cache hits
and local answers are never refused. The same flood now peaks at 50 MB.

```
max-pending: auto        # one per MiB this process may use, 512 to 4096
```

Background refreshes, which had a fixed limit of 4096, now stop at half of it.

**`make fuzz`.** A libFuzzer harness for everything a DNS message passes
through before it is trusted: the parser, every record type's rdata, and the
NSEC and NSEC3 denial proofs. It needs clang and builds with ASan and UBSan
into `bin/`, apart from the normal build. The first run went through 13.4
million inputs without a finding.

### Fixed

**TCP answered only what was already cached.** `tcp-idle-timeout` is written
in seconds and was used as milliseconds, so the shipped `10s` closed every
client TCP connection ten milliseconds after its query arrived. Anything
answered from the cache took microseconds and got through; anything that had
to be resolved lost its connection first, and the client waited out its own
timeout. 1.1.14 answered none of 12 fresh names over TCP, and all of them now.
Everything that falls back to TCP was affected: a forwarder retrying a
truncated reply, clients set to use TCP, large answers.

**Stub zones and forward zones for private names failed with DNSSEC on**, which
is the default. The first query for a name under a stub-zone or forward-zone
for, say, `corp.` or `home.arpa.` was SERVFAIL, logged as
`dnssec: no DS for corp. after 2 attempts`. From the second query on it was
NXDOMAIN.

The validator's lookup of the DS for `corp.` came back NXDOMAIN, which is cached
under a different key from a DS answer, so the validator never found it and
kept asking. A configured zone that the signed tree proves does not exist is
now answered as insecure, without AD. The proof must verify against the
parent's keys. Anywhere else, data for a name the signed tree says does not
exist is still refused. The NXDOMAIN from the second query on came from the
RFC 8020 rule that nothing exists below a nonexistent name. The rule is sound
for the public tree, but inside a zone the operator routed elsewhere it
answered for names that zone actually serves. It no longer applies there.

**`trust-anchor-file` loaded nothing from an ordinary anchor file.** The parser
read `NAME [CLASS] TYPE`, and every usual source of an anchor file puts a TTL
in that line: root.key as unbound-anchor writes it, a saved dig, a zone file.
The TTL was read as the type, every line was skipped, and the startup line said
`0 loaded` without a warning. The built-in root keys hid this. Past eight
fields a line was also cut short, and dig splits a key into chunks, so a root
KSK in dig's format would have loaded truncated, as an anchor that matches
nothing.

The TTL and class are now accepted in either order, and up to 32 fields are
read. A line with more is refused rather than cut. An anchor line that cannot
be read is reported with its line number, and a key with the REVOKE bit set is
refused (RFC 5011).

```
WARN  trust-anchor-file '/etc/elpis/root.key' line 7: unreadable DS record, skipped
```

**The root and TLD delegations were never refreshed.** A TLD's delegation is
pinned the first time the root refers to it, and pinned entries do not expire.
Every lookup under the TLD starts from that entry, so nothing asked the root
about it again: a TLD's nameservers and their addresses stayed as first learned
for as long as the process ran. A TLD that renumbered would be followed to its
old addresses until a restart. `tld-refresh` and `root-refresh` were meant to
prevent this but were read and never used. When a pinned delegation is older
than its interval, or its TTL if that is shorter, the next query under it now
sends one refresh in the background and carries on with what is pinned.

**A TCP client that hung up mid-query made its worker spin.** The closed socket
stayed registered until the answer was ready, and a closed socket is always
readable. Four such clients held 2.8 cores; the same four now cost nothing. The
idle timer also no longer closes a connection that is waiting on an answer.
A client that pipelines queries and never reads the answers is no longer read
from once 64 KB of answers are waiting. Before, its buffer grew to 4 MB, or
2 GB for a worker with 512 such connections. Its queries are served again once
it catches up.

**The status page could be held by one slow client.** It serves one
connection at a time with a five-second timeout on each read, so a client
sending a byte every few seconds held it indefinitely. That locked everyone
else out and stopped the traffic history, which is sampled on the same thread.
A whole request now has three seconds. A login whose body arrived in a TCP
segment of its own, as a browser may send it, failed with the right password;
the body is now read to its `Content-Length`.

**Failed logins on the status page are logged safely.** The warning was
unthrottled and printed the user name as sent, URL-decoded, so `%0A` started a
new line of its own in the log. It is rate limited now, and every log line has
its control characters replaced. A POST with no `user` field logged whatever
the stack held, since that buffer was only filled when the field was present.
It is logged as `(none)` now.

**Nothing left behind at exit.** The validator's per-thread memory, a 512 KiB
signing buffer and a pool of validation states, was never freed, so every
shutdown reported about 2 MB as leaked and buried anything really lost. Under
ASan and valgrind across the full workload, the leak report is empty.


**A stripped answer asked for twice could be served the second time.** An
answer whose signatures had been removed was refused when first asked for — and
served, as an ordinary unsigned answer, to a second question arriving while the
first was still being validated:

```
<id>-nosig.test-alg13.dnscheck.tools A, twice, 200 ms apart
  first:  SERVFAIL  323 ms
  second: NOERROR   166 ms   the unsigned address
```

Records are cached as they arrive, before the chain of trust is walked. The
copy off the wire knows which zone served it, which is how an unsigned record
in a signed zone is recognised as forged; the cached copy did not, and a record
the validator cannot place counts as insecure. Bad and expired signatures were
not affected — those are checked whatever the zone. The cache now keeps the
zone with the record.

It surfaced as dnscheck.tools failing "Missing" behind a MikroTik forwarding to
AdGuard Home over plain DNS: the MikroTik asks again after a failure or a
dropped reply, AdGuard sends every question to every Elpis upstream, and the
repeat lands inside the window. Any two clients asking for the same name within
a quarter of a second would have done the same.

**No OPT record in replies to queries that had none.** RFC 6891 says a client
that sends no OPT record does not speak EDNS and must not be sent one. Answers
from the cache already obeyed; every answer that had to be resolved carried
one anyway.

**Changing `OPT` over an existing build now rebuilds it.** make watched files,
not flags, so a build switched to `-march=znver3` without `make clean` kept
every object compiled the old way, and the 1.1.14 version bump produced a
binary that still called itself 1.1.13. The flags are kept in a stamp that
everything compiled with them depends on: changing them recompiles all 51
objects, and repeating a build with the same flags compiles none.

## 1.1.14 — 2026-09-24

Mostly speed: new names under unsigned zones, and cold lookups anywhere. Along
the way, a handful of lookups that failed, and two DNSSEC answers that claimed
more than they had proven.

### Fixed

**AD was set on answers that passed through an unsigned CNAME.** A CNAME chain
answered from cache took the security status of its last link, so an unsigned
zone's CNAME into a signed name came out authenticated:

```
distro-gateway-prod.ol.epicgames.com.         CNAME  ...cdn.cloudflare.net.  unsigned
distro-gateway-prod.ol.epicgames.com.cdn.cloudflare.net.  A  104.18.12.27     secure
```

That is every Epic Games Launcher name behind Cloudflare, and anything shaped
like it. It also happened when the CNAME had just come off the wire and had not
been validated at all: a secure record cached at its target vouched for it, and
validation was skipped because that record needed none.

An answer is now as secure as its weakest link. One with a link nobody has
checked is validated whole before it is sent. Chains signed end to end —
`www.icann.org`, `www.apnic.net`, `www.sidn.nl` — keep AD, and chains from a
signed zone into an unsigned one still get none.

**Records fetched after a cached secure CNAME were cached as validated.** They
were stamped with the task's status as they arrived, and following a cached
CNAME had set that to the CNAME's. A later hit served them with AD, and the
chain walk takes a DS or DNSKEY marked secure without checking it again.
Everything off the wire is cached unchecked now; only the validator records
verdicts.

**`www.gov.uk` failed now and then with SERVFAIL, `EDE 20`.** A QNAME
minimisation probe drew BADCOOKIE, and the retry asked the full question
instead of the probe. nic.uk answers `www.gov.uk` with a CNAME into
`service.gov.uk` and that zone's NS set alongside. Read as the answer to the
probe, that looked like a referral, and `www.gov.uk` was sent to
`service.gov.uk`'s servers, which refused it one after another. Retries now
resend the question actually in flight, and a referral is only taken for a
zone that contains the name being resolved.

**A zone was given up on after one pass through its servers.** Once each
address had been asked, the lookup failed: about a second in, with most of
`query-total-timeout` unspent. `max-retries` was read from the config and never
used. It is now the number of further rounds through the zone's servers, and
each attempt after the first round is held to `query-timeout`, so a zone whose
servers are all down still fails in seconds.

A reply slower than its timer is no longer thrown away, either. The query keeps
listening for one more timeout, so the server is measured and the next lookup
waits for it properly. Against a test server answering 500 ms late, the first
lookup takes 876 ms and the next 500, where it used to fail.

**Servers that drop case-randomised names are asked in lowercase.** For a while
on release day `intel.com`'s four servers answered `www.intel.com` and ignored
`wWw.InTeL.cOm` completely, and with 0x20 on — the default — every cold lookup
of the name failed. A server that has timed out without ever answering a
randomised name is now asked once as-is. If that is answered, it is remembered,
and the log says so:

```
INFO  192.0.2.53:53 answers only names sent in lowercase; case randomisation is off for it
```

Any later answer to a randomised name clears it again, so a server that is only
slow keeps its 0x20. Nothing is randomised over TCP any more, where the
handshake already keeps an off-path attacker out.

**BADCOOKIE was only ever retried on a task's first query.** Anywhere after a
minimisation probe or a referral, it was taken as the server failing and the
next one was tried. Each query now gets its own single retry.

Once a server rejects a cookie it issued itself, it is sent the client half
only. g-root and the `.uk` servers do this often — one address, many machines,
each with its own secret — and the retry could land on a third. Over the DNSSEC
test set, 7 to 20 BADCOOKIEs a run became 2 to 4, one per such server.

### Changed

**An unsigned zone is proven unsigned once, not once per name under it.** A new
name in an unsigned zone was validated by walking from the root, down to the
parent's signed proof that the zone has no DS. The verdict was recorded, but
only looked up for the zone apex, so the next name walked again. `com` and
`net` sign with P-256, at 2.6 ms a signature here, and the proof is two of
them. Every new name under an unsigned `.com` domain held its worker for five
milliseconds, with the other queries on that worker queued behind it.

dnscheck.tools times exactly this, with random names under `null-addr.com`,
`.net` and `.org` (A and AAAA together, warm):

| | 1.1.13 | 1.1.14 |
|---|---|---|
| `null-addr.com`, `.net` | 12.4 ms | 1.8 ms |
| `null-addr.org` | 2.3 ms | 1.7 ms |

1.1.1.1 measures 3.3–4.0 ms from the same host. The reply now leaves 37 µs after
the answer arrives, down from 5.7 ms. The root key set's check against the
trust anchor is recorded the same way, once per copy rather than once per
validation.

**A slow server no longer hides a fast one.** A server never used was ranked on
a 376 ms guess, so once one server of a zone had been measured, however slow,
the rest were never tried. From the test host every `com` and `net` referral
went to a gtld server 160–200 ms away, while `b.gtld-servers.net` answers over
IPv6 in 11.

When the best known server is slower than 10 ms, the same question now also
goes to one never-measured address in the delegation, and the first usable
answer wins; the other is measured anyway. While nothing under 40 ms is known,
up to eight more addresses are asked as well, purely to be measured, so a
delegation the size of `com`'s is mapped within a few queries. Exploring stops
once every address has been measured, until its infra entry expires an hour
after last use. Forwarders, stub zones and TLD warming never explore. The
statistics line counts the extra queries as `raced=`.

**The DS a signed referral carries is kept.** It is what a DS query returns,
and the validator asked for it anyway, one zone at a time, after the answer
was in hand. `www.baidu.com` crosses three unsigned `com` zones and waited on
three sequential DS round trips for proofs it had been given on the way down.
The data is cached unchecked and verified on the walk like anything fetched. A
kept denial that proves nothing is dropped and the parent asked directly, as
before.

Together, from a fresh start, 157 sites resolved the way a browser does —
`www.` names, A + AAAA + HTTPS, six at a time — three runs each:

| | median | p90 | mean |
|---|---|---|---|
| 1.1.13 | 502–527 ms | 1220–1385 ms | 655–676 ms |
| 1.1.14 | 80–96 ms | 350–370 ms | 156–164 ms |

No SERVFAILs in either. And every host the sites reported as not opening load,
all at once, from a fresh start — the time until the last one answers:

| | 1.1.13 | 1.1.14 |
|---|---|---|
| forums.linuxmint.com | 1.2 s | 0.6–0.7 s |
| Epic Games Launcher, 37 hosts | 2.5–2.6 s | 0.6–0.8 s |
| Taobao, 30 hosts | 2.6–2.9 s | 0.9–1.0 s |
| Shopee MY, SG, ID | 0.8–1.7 s | 0.2–0.5 s |

All 285 of those answers match 1.1.1.1's, on both versions.

**Failing takes longer.** With `max-retries` in effect, a zone whose servers are
all unreachable answers SERVFAIL after a few seconds rather than about one. The
shipped `elpis.conf` has always said `max-retries: 3`, so existing configs get
this too; set it to `0` for a single pass, as before.

## 1.1.13 — 2026-09-24

### Changed

**A server that has never answered is waited for 376 ms, not 1128.** With no
round trip measured yet, the timer's formula turned the 376 ms starting guess
into more than a second. Every cold lookup meets servers like that, and on a
path that loses one packet in twenty, each loss cost the client over a second
before the next server was tried — two such gaps in a single cold lookup of
an Epic Games name. The timer now waits the guess itself, as Unbound does, and
twice that over TCP for the handshake. A server genuinely further away loses
its first answer and is waited for properly from then on. Which server gets
picked is unchanged.

**Servers are offered 1400 bytes; clients still get at most 1232.** The two
limits used to share one default. They are separate now, because they cover
different paths:

- `edns-buffer-size` is what authoritative servers are offered, over this
  host's own uplink. 1400 is the most RFC 9715 recommends and fits a
  1500-byte link less PPPoE or a typical tunnel.
- `max-udp-reply-size` caps replies to clients, whose networks elpis cannot
  see. A reply too big for a client's path is not truncated, it is lost, and
  the client waits a second or more to ask again. It stays at 1232.

Expect little from the first. A reply is held to the smaller of the two sides'
limits, and many authorities cap their own at 1232 whatever they are offered.
Of 42 zones surveyed, the root and 41 TLDs, 36 have key sets under 1232
anyway. The five that just miss — `org`, `info`, `io`, `me`, `asia`, at
1317–1321 bytes — all cap at 1232 on their side. The root's key set is 1414
bytes and does not fit either way.

**Existing configs keep their old value.** The shipped `elpis.conf` used to say
`edns-buffer-size: 1232` explicitly, and a config seeded from it still does.
Change it to `1400` or `auto` to pick this up.

### Added

**`edns-buffer-size: auto`.** Sizes IPv4 and IPv6 separately at startup, from
the MTU of the route this host would take to the roots: the MTU less 28 bytes
of header for IPv4 or 48 for IPv6, never above 1400. It sends nothing, since
a UDP `connect()` only runs the route lookup, and falls back to 1232 for a
family whose route MTU cannot be read.

```
edns-buffer-size auto: IPv4 1400 (MTU 1500 on enp0s3), IPv6 1400 (MTU 1500 on enp0s3)
```

Use it when the resolver itself sits behind PPPoE or a tunnel: a 1442-byte
route gives IPv6 1394, a 1420-byte WireGuard route 1372. It can only see this
host's own route. A narrower link on a router further along is invisible from
here, so set a number yourself if you know of one.

## 1.1.12 — 2026-09-23

### Fixed

**An answer that came back over TCP in one piece was never read.** Every reply
truncated over UDP is repeated over TCP, and the reader took the length prefix,
then went round for another read before checking whether the message it
announced had already arrived. An authority normally sends the prefix and the
message together, so it usually had: the second read found nothing, the
complete answer sat in the buffer, and the query waited for bytes that were
never coming until its timer gave up on the server. Only replies split across
segments got through.

That made TCP look flaky rather than broken, and it has been this way since the
first release. The replies most likely to need TCP are the ones just over the
1232-byte EDNS limit, and those fit in a single segment — `org. DNSKEY` among
them. Anything served from Amazon's Route 53, whose nameservers live under
`awsdns-NN.org`, needed that key set to be trusted, so a cold lookup walked
every `org` server in turn, a quarter of a second apiece:

```
oRg. DNSKEY  199.249.120.1  TC -> TCP: 1324 bytes read, never parsed, 250 ms
oRG. DNSKEY  199.249.112.1  TC -> TCP: 1324 bytes read, never parsed, 250 ms
org. DNSKEY  199.19.56.1    TC -> ...
```

This is the likeliest reason the Epic Games Launcher would not start: its
dozens of service names all sit behind Route 53, and every one of them waited
on the same key set.

| cold, 23 Epic names × A/AAAA at once | median | slowest | over 2 s |
|---|---|---|---|
| 1.1.11 | 2727 ms | 4.0 s | 28 of 46 |
| 1.1.12 | 646 ms | 2.7 s | 3 of 46 |

With `edns-buffer-size: 512`, which pushes almost every signed answer onto
TCP, 1.1.11 answered `cloudflare.com`, `isc.org`, `ietf.org`, `nlnetlabs.nl`
and `www.gov.uk` with SERVFAIL after 18–20 seconds each. 1.1.12 answers all
five, signed ones with AD set.

A TCP attempt now also gets one round trip more than a UDP one before it is
abandoned, for the handshake. Without it a server much more than 100 ms away
could not answer over TCP inside its own UDP allowance.

**Clients that did not ask for DNSSEC records no longer get them from the
cache.** RRSIGs are fetched whenever validation is on, and were stripped from
the reply for a client without the DO bit — after the reply had been stored.
The first such client got a clean answer and every one after it was served the
signatures out of the cache. The cache entry is now built the same way as the
reply that was sent. A client that asks for RRSIG, NSEC or NSEC3 by type still
gets them.

**Answers no longer carry the random case of our own queries.** An authority
answers with the question as it was sent, which with 0x20 on meant the records
at the end of a CNAME chain came back as

```
DIsTrO-gatEWAy-pROd.OL.EPicGAMEs.CoM.cdN.CLOudflaRE.nEt. 202 IN A 104.18.13.27
```

beneath a CNAME pointing at the lowercase name — a casing no zone ever had.
Owner names are now folded as they come off the wire, as the RRset cache
already did, so the same chain reads the same whether it was just fetched or
served from cache. A client's own casing of its question is still echoed.

## 1.1.11 — 2026-09-23

### Fixed

**A reply whose OPT record sits on the wrong owner name is no longer thrown
away.** `dnsleaktest.com` would not resolve at all: its nameservers put the
question's name in the OPT owner field instead of the root, and the whole
reply was dropped for it.

```
WARN  drop reason=edns from=23.239.16.110:53 detail=upstream response
```

RFC 6891 section 6.1.2 does say the owner must be root, but that field carries
nothing — the payload size is in CLASS, the version and flags in TTL, the
options in the rdata. A server that fills it in wrongly has produced something
ugly, not something ambiguous, and refusing it made the zone unresolvable
through this resolver and no other.

Replies like this are now accepted and noted once in the log. Queries are
unchanged: there the resolver is the server, and a client sending a malformed
OPT still gets nothing back.

## 1.1.10 — 2026-09-23

### Added

- **Signature verifications, counted and reported.** The lifetime total and a
  rate on `SIGUSR1`, a per-second graph in the Queries window, and the total in
  Overview.

  ```
  dnssec verifies=34 (3.1/s over 11s of uptime)
  ```

  Public-key verification is the expensive thing a validating resolver does,
  so a rate here is the closest the resolver comes to reporting what the
  machine underneath it can take. Counted in `verify_with_key()`, which every
  algorithm passes through, and folded into the worker's statistics on that
  worker's own thread.

  Unlike the rest of the status-page counters this one is kept whether the page
  is on or not, because the point of it is to be readable from the log.

## 1.1.9 — 2026-09-23

### Added

- **Layout window.** The desktop as one line, to carry an arrangement to
  another browser. The layout lives in `localStorage`, which is per browser
  and per origin, so the same resolver reached through a tunnel and reached
  directly are two separate desktops with nothing between them. This is the
  way across. The text is produced and read in the browser and never sent
  anywhere.
- **The compiler that built the binary**, on the startup line, in About, and
  in the Task Manager's CPU pane. Two builds of one commit are not the same
  binary.

### Fixed

- `GET /?v=1` returned 404. A query string on the page URL is the client's
  business, and refusing it turns an ordinary cache-buster into a dead page.
- `make static` did not seed `bin/elpis.conf`, so a tuned build on a fresh
  clone produced a binary with no config beside it.
- The generated status-page header is now built by `make` from
  `web/index.html` rather than by hand. Regenerating it within the same second
  as the previous build left the old page compiled in, which is a very quiet
  way to spend an afternoon testing the wrong thing.

## 1.1.8 — 2026-09-23

### Fixed

**"Answered from cache" was the average over every query, not over cache
hits.** Each query was added to the cache figure and recursions were then
added to the upstream figure as well, so the number labelled as the cache's
was the mean of both. At a 70% hit rate it read around 138 ms for answers that
take microseconds — the recursions in it were doing all the work.

Each query now lands in exactly one of the two.

**Cache hits are measured in microseconds.** They were recorded as a flat
zero, on the grounds that the whole of a hit fits inside one tick of the
resolver's millisecond clock — true, but it makes the panel say nothing. The
clock is read for real on that path now, and only while the status page is on,
so a hit costs nothing extra when nobody is looking.

A cache hit reads about **9 µs** of resolver time. A `dig` against loopback
reporting 1 ms is measuring the round trip, not the lookup.

### Changed

- Latency figures carry their unit: microseconds below a millisecond,
  milliseconds above. `9 µs` rather than `0.01 ms`.

## 1.1.7 — 2026-09-22

### Fixed

**Unsigned children of signed parents were refused.** `forums.linuxmint.com`
and anything shaped like it returned SERVFAIL with `EDE 10 (RRSIGs Missing)`
while every other resolver answered.

`linuxmint.com` is signed; `forums.linuxmint.com` is delegated to an unsigned
child; both live on `ns1.loopiagroup.com`. Ask that server for the child's
address and it answers authoritatively for the child — `AA` set, no referral —
so nothing on the wire says a zone cut was crossed. The validator placed the
answer in the signed parent, found no signatures, and called it forged.

Telling the two apart needs the NSEC bitmap at the delegation: a zone cut is
**NS present, SOA absent**, and only then does a missing DS mean the child is
unsigned. `DS google.com`, `DS forums.linuxmint.com` and a name in a signed
zone with its signatures stripped all answer `NODATA` identically — two must be
served, one must be refused, and without the bitmap no rule gets all three
right.

The proof was being thrown away. Negative answers were cached as the SOA alone,
so by the time the descent saw "no DS here" the records proving it were gone.
They are now kept with the marker and checked against the keys of the zone
above — the same check a positive DS on that path already gets. Nothing is
believed that has not been verified.

## 1.1.6 — 2026-09-22

### Fixed

**Validation collapsed the moment serve-stale started working.** About a
quarter of an hour after start — however long a DS TTL happens to be — every
signed zone began failing with `no DS for <zone> after 2 attempts`, on a
resolver that had been validating correctly since boot.

The answer path serves expired data while a refresh is in flight, which is the
whole point of RFC 8767. The validator did not: it asked the cache for
validation material with serve-stale switched off, so the instant a DS or
DNSKEY expired it could no longer see the record sitting right there, retried
twice, and gave up. The client got the stale answer marked `EDE 3 (Stale
Answer)` while the validator behind it was told the DS did not exist.

Whether a DS or DNSKEY is still good is decided by the inception and expiration
on the signature over it, not by how long it has sat in the cache — those dates
are checked either way. The validator now reads stale material under the same
serve-stale budget as everything else. The one moment the resolver is designed
to keep working was the one this made it stop.

## 1.1.5 — 2026-09-22

### Fixed

**1.1.4 shipped half of its own fix — do not run it.** The field that records
which task owns a deduplicated lookup was added, and so was the check that
reads it, but the three lines that ever *set* it were lost between testing and
committing. The field stayed null, the check was therefore always true, and
every validation waiting on a shared lookup was abandoned instead of resumed.
That is worse than the bug 1.1.4 set out to fix, and it is immediate rather
than after a quarter of an hour.

1.1.5 is 1.1.4 as it was meant to be: slots record their owner, are retired
when that owner goes or no waiter is left, and a child reporting into a
recycled slot no longer wakes the wrong lookup.

## 1.1.4 — 2026-09-22

### Fixed

**Superseded by 1.1.5 — this release is incomplete and should not be run.**

**Validation stopped working after some minutes of uptime.** DS lookups began
failing in bulk — `no DS for google.com. after 2 attempts`, hundreds a
minute — for names that resolve perfectly well, on a resolver that had been
answering correctly since start.

Lookups that several validations want at once are deduplicated through a small
table: the first asks, the rest wait on its answer. The child doing the asking
belongs to the task that started it, so when that task goes away — its deadline
fires, the client gives up — the child goes with it and the callback that frees
the table slot never runs. The slot stayed occupied for the life of the
process, and from then on every validation wanting that name joined a lookup
that had already died, waited for nothing, and gave up. Popular names went
first, because they are the ones most likely to be in flight when a task is
abandoned.

Slots are now retired when the task that owns the lookup goes away or when
nobody is left waiting, and a child reporting into a slot that has since been
handed to a different lookup no longer wakes that lookup's waiters.

## 1.1.3 — 2026-09-22

### Fixed

**A DS lookup that failed was treated as proof that no DS exists.** An empty
result carries a denial — NXDOMAIN or NODATA — when the absence is real. A
lookup that simply did not come back carries nothing, and the validator could
not tell the two apart: it walked straight past the zone cut, concluded the
zone was unsigned, and served whatever arrived, forged signatures included.

Harmless while lookups succeed. When DS lookups start failing in bulk — which
they do on a busy resolver — every signed zone turns insecure at the same
moment, and a validator that was working a minute ago quietly stops. The log
says what is happening if you know to look for it:

```
WARN  dnssec: no DS for google.com. after 2 attempts (+145 suppressed in the last 10s)
WARN  dnssec: no DS for test-alg13.dnscheck.tools. after 2 attempts
```

Unknown now fails closed: a DS that could not be fetched is indeterminate, and
the answer is SERVFAIL rather than served unvalidated.

## 1.1.2 — 2026-09-22

### Fixed

**Data that failed validation stayed in the cache and was served.** The first
client to ask for a forged name got SERVFAIL, correctly. Every client after it
was handed the forged records straight from the cache, unvalidated, until the
TTL ran out.

RRsets are cached as a message is parsed, which happens long before the chain
has been walked. When the verdict came back bogus the answer was dropped from
the reply but left in the cache with no verdict attached, and a cached RRset is
served without revalidating. One query refused and the rest allowed is the
worst of both: from the outside it looks like validation is working.

Bogus answers are now taken back out of the RRset cache before the SERVFAIL is
sent. This is what dnscheck.tools reports as the Missing row, and it has failed
since the first release — 1.0.0 served such records on every query including
the first, so the earlier work in 1.1.0 and 1.1.1 made the cold query correct
without closing the hole behind it.

## 1.1.1 — 2026-09-22

### Fixed

**Negative answers were never validated.** A signed zone saying "that name does
not exist" was taken on trust: no NXDOMAIN and no NODATA ever carried AD, and
the NSEC and NSEC3 proof code, though present and correct, was never reached.

The resolver copied only the SOA out of a negative answer and discarded the
NSEC, the NSEC3 and every authority-section signature. An unsigned SOA made the
verdict *insecure*, and that verdict was returned before the denial check ran.
The SOA also carried no record of which zone it came from, so a denial with its
proof stripped was filed as merely unsigned rather than as an attack.

That is the hole DNSSEC exists to close. Anyone able to put a response on the
wire could deny any name in any signed zone and be believed — a way to make a
signed name disappear without forging a signature.

Denial records now reach the validator with their signatures and with the same
zone provenance answer records get. Negative answers in signed zones validate
and carry AD, matching what other validating resolvers return, and a denial
whose proof has been removed is refused with `EDE 10 (RRSIGs Missing)` instead
of served.

## 1.1.0 — 2026-09-22

The first release with a status page, and the one where DNSSEC validation
stopped costing far more than it should.

### Added

**A read-only status page**, off by default, `webgui: yes` to turn on. Windows
open from desktop icons and can be dragged, resized and tiled; a window whose
content does not fit grows to show it, and the desktop you leave — which
windows, where, how big, which in front — is the one you come back to.

| | |
|---|---|
| Task Manager | CPU, memory, network and queries in one window, sparklines on the left and the selected one drawn large |
| Overview | cache hit rate, response times, every counter, and how this host looks from outside: public IPv4, IPv6, AS number and AS name |
| CPU | utilisation across all cores, processor model, worker count, SIMD kernels, resolver and host uptime |
| Memory | resident size against the memory the resolver may use, and each cache's entries, bytes and hit rate |
| Network | throughput and the addresses actually bound |
| Queries | queries, SERVFAIL, bogus, cache hits and upstream, per second |
| Top names / Top clients | most queried, failing, bogus, and upstreams that stopped answering |
| Root servers | the roots ranked by the round trip this resolver has measured |
| Log | recent warnings and errors, holding your scroll position |
| About | version, build commit, edition and licence, and which ML-DSA parameter sets are live |

Counts are exact rather than sampled. Nothing is counted at all while the page
is off.

**An identity probe.** One TXT name answering what this resolver is, to a
client the access-control list already admits:

```
"elpis=1.1.0" "edition=community" "build=7c9c48d…" "uptime=3601"
"workers=8" "simd=avx2" "dnssec=validating"
```

The default name sits in an undelegated TLD, so it cannot be reached through a
forwarder chain and no scan of the DNS finds it. No address is ever in the
answer; the OS, kernel and hostname are behind `identity-system:`.

**Signed deployment licences.** `edition:` alone is self-declared. A licence is
the same claim carried by an Ed25519 signature from whoever issues licences for
a build, checkable offline. Issued with `make licence-tool` and
`elpis-licence`. It is not enforcement: the check runs once at startup, never
touches how a query is answered, and an expired licence is reported and
otherwise ignored. See [docs/licensing.md](docs/licensing.md) for what a
signature can and cannot prove.

**Build provenance.** `make` stamps the commit into the binary, with a `-dirty`
marker when the tree had uncommitted changes.

**`elpis --hash-password`**, for deployments whose config file is read-only —
which under the shipped systemd unit it is.

**Root server ranking and startup probing**, so the first recursions go to the
closest root rather than a default guess.

**Port conflict detection**, including stopping `systemd-resolved` when it
holds a port elpis was told to listen on, and only then.

**Delegation caching at every level**, so a lookup under a known zone starts
from the deepest cut already known instead of walking back toward the root.

### Fixed

**DNSSEC validation burned most of a CPU.** Under load it spiked to 400–700%
five minutes after every start. Four separate causes: a Montgomery context
rebuilt for every RSA signature, chain verdicts not recorded so proven work was
redone on every validation, 21 KiB buffer copies to carry a hundred bytes, and
child tasks created without bound — 84,684 per client query at its worst. Now
13.6 tasks per query and 0.7–2.7% CPU.

**A retry budget that could never be spent.** A DNSKEY that could not be
fetched cost the whole 20-second query budget and seven upstream fetches
instead of two attempts and a verdict, because the counter was reset by an
unrelated cached lookup landing between two failures. It also reported `EDE 22
(No Reachable Authority)`, which was untrue — the authority answered every
time, it just had no DNSKEY. Now `EDE 9 (DNSKEY Missing)`, and the log names
the record that failed.

**Signed answers wrongly called bogus.** Unsigned RRsets were compared against
other RRsets in the same message, which made a signed CNAME into an unsigned
zone look like tampering and caused a SERVFAIL storm across roughly 25 domains.
Provenance is now recorded per record at the moment it is accepted.

**ML-DSA-44 answered to the wrong algorithm number** — 24 rather than the 18
that `draft-westerbaan-dnssec-mldsa` assigns and the deployed test zones sign
with.

**Memory limits inside a container.** The resolver sized its cache from the
host's RAM rather than the cgroup limit — 128 GiB seen where 4 GiB was allowed.
It now walks `/proc/self/cgroup` and reads what lxcfs reports.

**Prefetch never ran for short TTLs.** The threshold truncated to zero below
100 seconds. Refresh failures now back off rather than retrying once a second,
which is how a brief upstream rate limit became a permanent one.

**IPv6 regressions**, including a configured-but-broken IPv6 path being
detected at startup and turned off for the run rather than silently costing
every lookup a timeout.

**`make static OPT=…` silently discarded the flags**, so a tuned static build
was not tuned.

### Changed

- Builds land in `bin/`, which is gitignored, and `make` seeds `bin/elpis.conf`
  from the shipped defaults once and never touches it again. `make install`
  goes to `/opt/elpis-resolver`.
- CPU percentage on the status page is averaged across cores rather than summed.
- The README is now an overview; the detail moved to [docs/](docs/).

## 1.0.0 — 2026-09-21

First release. Recursive resolver in portable C99 with no external
dependencies: DNSSEC validation (RSA, ECDSA, Ed25519, ML-DSA), NSEC and NSEC3
denial, qname minimisation, DNS cookies, 0x20 encoding, DNS64, RFC 8767
serve-stale, prefetch, message/RRset/delegation/infrastructure caches, root
priming and TLD warming, AXFR of the root zone, local zones and response rate
limiting.
