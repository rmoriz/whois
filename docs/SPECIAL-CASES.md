# Special cases: nameservers, RDAP and WHOIS

This is the reference for the places where the client does not simply "connect
to the registry and print the answer": protocol selection, nameserver queries,
referral state machines, RDAP redirects and every fallback in between.

WHOIS behaviour is a port of Debian's `whois` 5.6.6 and follows the C code in
`reference/`; where the two disagree, the golden tests in `tests/fidelity.rs`
decide. RDAP is an additive mode with its own rules. Function names below refer
to `src/whois/`.

See also [README.md](../README.md#whois-vs-rdap) for the user-facing summary and
[rdap.md](rdap.md) for the bootstrap data format.

## 1. Protocol selection

`query::select_rdap()` runs once, after the query has been normalized to
punycode, and decides between RDAP and WHOIS.

### 1.1 Default mode (no `--rdap`, no `--whois`)

The first matching rule wins:

| # | Condition | Result |
| --- | --- | --- |
| 1 | `-h`/`--host`, `-p`/`--port`, `-I`, or any RIPE flag (`-B`, `-T`, `-i`, …) | WHOIS |
| 2 | A `whois.conf` line matches the query | WHOIS |
| 3 | The TLD is in `data/rdap_defaults` | RDAP |
| 4 | The TLD is in the embedded IANA bootstrap (`data/rdap_bootstrap.tsv`) | RDAP |
| 5 | Otherwise | WHOIS via `guess_server()` |

Notes:

- `whois.conf` is only consulted when no server was given explicitly (`-h` or
  `-I`) and the mode is not `--rdap`. A config match is a WHOIS decision; the
  file is not used to pick an RDAP base.
- RIPE flags also win over a config match. `whois -B example.com` queries
  `whois.ripe.net`, not the config or the RDAP table.
- The RDAP lookup matches either the bare TLD or a dotted suffix, using the
  normalized query: `ns1.example.com` and `com` both match `com`;
  `example.aws` does not match `ws`. The first row in the table wins.
- A row may carry several comma-separated base URLs (the bootstrap joins them
  that way). Only the first URL is ever used — there is no failover to the
  second. No shipped row currently has more than one.
- `data/rdap_defaults` ships exactly one override: `ws` →
  `https://rdap.website.ws/`, because the published `.ws` WHOIS server is
  intermittent. It is checked before the bootstrap, so it also wins over a
  bootstrap row for the same TLD.
- `.de` (DENIC) is not in the bootstrap; without `-h` or a local table entry it
  stays on WHOIS. The same is true for TLDs whose RDAP service is not in the
  IANA registry yet.
- IP and ASN queries never select RDAP in default mode: only the DNS bootstrap
  is embedded, so `1.2.3.4` and `AS24940` fall through to `guess_server()`.

### 1.2 `--rdap`

`--rdap` bypasses the WHOIS-forcing rules above, but the base URL is still
resolved in order:

1. `-h`/`--host`, if its first byte is at least `0x20` (space). The value is a
   base URL, not a host: the scheme is optional and `https://` is added when it
   is missing.
2. `data/rdap_defaults`
3. the IANA bootstrap

`-I` sets an internal control-byte marker instead of a hostname
(`0x0e`); that marker is filtered out here, so `--rdap -I` behaves like plain
`--rdap`. An empty `-h ""` is filtered out for the same reason.

If no base is found, the command prints

```
rdap: no RDAP server known for this query
hint: use -h BASE_URL or add the TLD to data/rdap_defaults
```

and exits 1. This is the only "no server" path in RDAP mode.

RDAP has no server-side search syntax: an empty query or one containing a space
is rejected before the request with
`rdap: the query must be a single domain name` (exit 1). An empty query is
normally caught earlier by the base-URL lookup; the check matters when `-h`
supplies the base.

### 1.3 What does not change the mode

`-H`, `-V`, `--verbose`, `--no-recursion`, `--json` and `--emoji` do not force
WHOIS. In RDAP mode `-H` and `-V` have no effect, `-p` is ignored, and the
WHOIS-only disclaimer filter is not installed. `--emoji` still changes query
normalization (see §8.4), so it affects the RDAP path as well.

### 1.4 No cross-protocol fallback

There is no automatic RDAP-to-WHOIS fallback when an RDAP request fails, and no
WHOIS-to-RDAP fallback when a WHOIS server answers badly. The choice is made
from the TLD before any connection is opened. An RDAP 404 is a result (see
§5), not a reason to try WHOIS.

## 2. Nameserver handling

WHOIS has no nameserver endpoint: the registry decides what the query means,
and the client only reacts to the text. RDAP has separate `/domain/` and
`/nameserver/` paths, so the client has to guess which one the user meant.

### 2.1 WHOIS: the Verisign `domain` interface

`.com` and `.net` (and `.cc`, whose server is also Verisign) are routed to
`ServerTarget::Verisign`. For those, `query::query_verisign()` applies the
upstream heuristic:

- Count the dots in the query.
- If there is **exactly one dot** and the query contains none of `=`, `~` or a
  space, send `domain <query>`.
- Otherwise send the query unchanged. A name with two or more dots is assumed
  to be a nameserver, so it is neither prefixed nor rewritten.

The response is scanned by the Verisign state machine (§3.5):

- A `   Server Name:` line before any `   Domain Name:` block marks a
  nameserver answer. The referral is set to the **empty string**.
- `handle_query_inner()` treats an empty referral as "query finished": it
  returns 0 without a second connection and without printing
  `Found a referral to …`.
- If the line was `   Domain Name:` instead, a following
  `   Registrar WHOIS Server:` becomes a normal referral to the registrar.
- Only the first record in the response is inspected (`if found.is_some()
  return`), so a multi-record answer does not cause a second query.

Consequences:

- `whois example.com` asks Verisign for a domain and may be handed to the
  registrar.
- `whois ns1.example.com` asks Verisign about a host; a `Server Name` answer is
  printed and the client stops with exit 0.
- With `--no-recursion`, `query_verisign()` still runs, but the referral is not
  followed: exit 0 if Verisign named a server (or a nameserver), exit 1 if
  nothing matched. The same statuses apply without the flag; the flag only
  prevents the second connection.

### 2.2 WHOIS: recursive registries

A few TLD rows in `data/tld_serv_list` are marked `RECURSIVE` (for example
`.bz` → `whois.identitydigital.services`). `build.rs` also turns
`whois.flexireg.net` and `whois.nixiregistry.in` into `Recursive` targets.

For these the query is sent **raw** — no `-V` client tag, no RIPE flags, no
charset options, no ARIN rewriting — and the recursive state machine (§3.6)
looks for a `Registrar WHOIS Server:` line in the second `Domain Name:` block.
This is how a registry answer is handed to the registrar without a protocol
extension. `--no-recursion` returns after the registry response (exit 0 when a
referral line was seen). The recursive path builds the query without
`queryformat()`, so response recoding is disabled even for hosts that appear in
the charset table.

### 2.3 WHOIS: all other registries

Referral parsing exists only for the handlers in §3. Every other registry's
answer is printed verbatim. In particular, a `Registrar WHOIS Server:` line
from a registry without a handler (for example PIR for `.org`) is just output,
and a nameserver query is whatever text the registry returns. There is no
client-side notion of a nameserver object in WHOIS.

### 2.4 RDAP: `/domain/` first, `/nameserver/` on 400 or 404

`rdap::fetch()` always starts with `{base}/domain/{name}`. If the registry
answers **400 or 404**, it retries the same name as
`{base}/nameserver/{name}` and uses that response only when it is 2xx.
Registries disagree about the right status for a multi-label path in the domain
endpoint: Verisign answers 404, PIR answers 400.

Details that matter:

- The retry happens for **any** rejected name, not only for names with several
  labels; the client cannot know the object class up front.
- Only 400 and 404 trigger the retry. A 403, 405, 429 or 5xx does not: the
  original error is reported.
- If the nameserver request fails at the network level, or returns a non-2xx
  status, the original `/domain/` response is kept and reported. Nothing is
  printed about the failed retry (except the URL change with `--verbose`).
- The `% RDAP source:` line names whichever URL produced the final response:
  `/domain/...` or `/nameserver/...`.
- `--json` prints the raw body of whichever endpoint succeeded; it never merges
  the two.
- There is no WHOIS fallback when both paths fail.

Examples: `ns1.moriz.com` (Verisign 404 → nameserver 200),
`ns2.moriz.org` (PIR 400 → nameserver 200). `.de` has no RDAP base, so
`ns1.example.de` stays on DENIC WHOIS.

### 2.5 Rendering: nameserver object vs. domain object

`rdap::render()` switches on `objectClassName`:

| Field | Domain object | Nameserver object |
| --- | --- | --- |
| name | `Domain Name:` / `Unicode Name:` | `Server Name:` / `Unicode Name:` |
| registry id | `Registry Domain ID:` | `Server Handle:` |
| nameservers | `Name Server:`, `Name Server Handle:`, `Name Server Status:`, `Name Server IP:` | — |
| addresses | via nameserver entries | `IP Address:` (v4 first, then v6) |
| status | `Domain Status:` | `Server Status:` |
| events | `Creation Date:`, `Updated Date:`, `Registry Expiry Date:`, `Transfer Date:`, `RDAP Last Update:`, `Event <action>:` | `RDAP Last Update:`, `Event <action>:` |
| entities | registrar/abuse/registrant/admin/tech/billing | same |

A nameserver object never prints `Domain Name:`. `IP Address:` lines are the
glue the registry holds for that host; an out-of-bailiwick nameserver has none.
`--json` bypasses this rendering entirely.

## 3. WHOIS referral state machines

### 3.1 Handler selection

`referral::handler_for_host()` picks a handler by **exact** host, after the
`host:port` split and lowercasing:

| Host | Handler |
| --- | --- |
| `whois.apnic.net` | APNIC |
| `whois.arin.net` | ARIN |
| `whois.iana.org` | IANA |

`Verisign`, `Recursive` and `IANA` can also be forced by the server target
itself. `rr.arin.net`, `whois.arin.net.` (trailing dot) or any other host gets
no handler: its answer is printed and not followed.

### 3.2 APNIC: "Transferred to the …"

APNIC answers a former APNIC range with a stub record. A block produces a
referral only after **two** signals and the blank line that ends it:

- a `descr:` value starting with `Transferred to the `, whose first word is the
  RIR name (`AFRINIC`, `ARIN`, `LACNIC`, `RIPE` → the corresponding
  `whois.*.net`); any other name produces no referral;
- `mnt-by: APNIC-STUB`.

The first signal moves the state machine to "still needs the other one", the
second (of either kind) to "waiting for the end of the object", and the blank
line emits. In practice APNIC sends one of each, but two matching markers of the
same kind also satisfy the machine. A block that ends with only one signal is
discarded, and a later object is considered. The RIR names are matched
case-sensitively (upstream behaviour).

### 3.3 ARIN: last `ReferralServer:` wins

ARIN lists less specific ranges before more specific ones, so the **last**
`ReferralServer:` line is used. Recognised forms:

```
ReferralServer: rwhois://rwhois.fuse.net:4321/
ReferralServer: whois://whois.ripe.net
ReferralServer: whois.ripe.net
```

The `rwhois://` and `whois://` prefixes are stripped, everything from the first
`/` on is dropped, and a port is kept (`rwhois.fuse.net:4321`). The result is
queried as an ordinary WHOIS connection, even for `rwhois://`; the client does
not speak the rwhois protocol.

Upstream quirk, kept for byte compatibility: the bare form skips **17** bytes
after the start of the line, so `ReferralServer: whois.ripe.net` produces
`hois.ripe.net`. ARIN's own output normally uses one of the URI forms.

A line that is exactly `ReferralServer:` yields an empty referral, which ends
the query with exit 0.

### 3.4 IANA: first `refer:` wins

`refer:` (after `whois.iana.org`) is taken from the **first** matching line;
later `refer:` lines are ignored. Leading spaces and tabs are trimmed, trailing
text is not. The referral is then formatted like any other server (including
the RIPE client tag if it points at a RIPE server) and followed.

`-I` is the explicit form of this path. It deliberately ignores
`--no-recursion`: asking IANA and following its answer is the point of the
option. (The C client behaves the same way.)

If IANA names itself, the self-referral rule in §3.7 suppresses it and the
command exits 1 after printing IANA's answer.

### 3.5 Verisign: first record only

Covered in §2.1. Two extra rules:

- State starts at 0. A `   Domain Name:` line moves to state 1; a second
  `   Domain Name:` does nothing, because only the first record is considered.
- `   Server Name:` in state 0 means a nameserver answer and produces the empty
  referral. `   Registrar WHOIS Server:` is only accepted in state 1, i.e.
  after a domain block.

### 3.6 Recursive registries: registrar block only

The handler skips the registry's own block:

- The first `Domain Name:` moves to state 1.
- A second `Domain Name:` moves to state 2 and stops the scan; the registry
  block is never used.
- `Registrar WHOIS Server:` is accepted only in state 1; the value is trimmed
  of leading spaces (not tabs), and the first such line wins.

That is why a registry/registrar response pair does not bounce back to the
registry. As with the other handlers, an empty value or a value equal to the
answering host is not followed.

### 3.7 Common rules, ports and exit codes

- **Space in the query:** after the first response, `run_host()` only recurses
  if the query contains no space. A query such as `person Foo` is a server-side
  search and is never redirected. The encoded paths (`Verisign`, `Recursive`,
  `IANA`) still follow their own first referral, because that hop comes from
  `query_verisign()`/`query_server()` and not from `run_host()`; any further
  hop is again space-gated.
- **Self-referral:** `ReferralScan::finish()` drops a referral that is
  byte-identical to the host that just answered. The comparison is exact and
  case-sensitive, so `whois.iana.org` referred as `Whois.IANA.org` is *not*
  suppressed (and will be queried again). A suppressed self-referral counts as
  "no referral": encoded paths exit 1, `Host` targets exit 0.
- **Chains:** a referral found by `run_host()` after a normal server answer is
  printed as `Found a referral to <server>.` and queried in turn. The first hop
  of the encoded `Verisign`, `Recursive` and `IANA` paths is followed silently.
  There is no visited set; a loop between two servers that do not refer to
  themselves would loop until the network or the 60-second alarm stops it.
- **Empty referral:** means "done". The client exits 0 and prints nothing else.
  This is how Verisign nameserver answers and empty ARIN fields terminate.
- **No referral on an encoded path:** `Verisign`, `Recursive` and `IANA` return
  1 when their handler found nothing to follow, after printing the response.
  An ordinary `Host` target still returns 0 in that case.
- **`--no-recursion`:** stops before contacting the referred server. For
  `Host` targets the first response is printed and the exit status is 0. For
  `Verisign` and `Recursive` the status is 0 if a referral was found and 1 if
  not (`referral_exit()`); `IANA`/`-I` still follows (§3.4).
- **Ports:** a referral may carry `host:port` (or `[v6]:port`); that port wins.
  For a `Host` target, `-p` applies to the first server. For the encoded
  `Verisign`/`Recursive`/`IANA` paths the initial probe ignores `-p`, and the
  port applies to the referral they return. It never applies to hosts reached
  by ordinary chained referrals — matching the C client, which passes `NULL` on
  recursion.

## 4. RDAP redirects and related links

### 4.1 HTTP redirects

Every RDAP request is a plain `GET` through `minreq` with:

- `Accept: application/rdap+json`
- `User-Agent: whois-rmoriz/<version> (+https://github.com/rmoriz/whois)`
- a 30-second timeout
- up to 5 redirects

HTTP 3xx handling is left to the HTTP client; the status seen by the renderer
is the final one. Exceeding the redirect limit is a network error (exit 2), not
an HTTP-status error.

The URL is built as `{base without trailing /}/{class}/{percent-encoded name}`.
Only RFC 3986 unreserved ASCII is left unescaped, so any non-ASCII bytes that
survived normalization are percent-encoded. A base with a path
(`https://rdap.verisign.com/com/v1/`) keeps that path.

### 4.2 `rel: related` contact merge

Some registries return the domain record without registrant/technical contacts
and link to the registrar's RDAP record. The client follows **one** such link:

Conditions (all must hold):

- `--no-recursion` is not set and `--json` is not set.
- `collect_contacts()` finds no entity with role `registrant` or `technical`
  (case-insensitive), including nested entities. The walk stops descending as
  soon as an entity itself is a contact; admin, billing, abuse and registrar
  roles do not count.
- A link has `rel` equal to `related` (case-insensitive), `type` starting with
  `application/rdap+json`, an absolute `http(s)` `href`, and that `href` is not
  exactly the source URL.

Behaviour:

- Only the first matching link is used.
- The related response must be 2xx, valid JSON, and contain
  `objectClassName`; otherwise the registry record is kept unchanged.
- From the related record, only entities with registrant/technical roles and
  the `redacted` array are merged into the registry record. Events, names,
  status and nameservers are never taken from the related record.
- If the related record has no such contacts either, nothing is merged and the
  registry record is printed as-is.
- A network failure, non-2xx status or parse failure during the follow is
  swallowed: the registry answer is still rendered and the exit status stays 0.
- `--verbose` prints `Following RDAP referral to <url>.` before the follow.
- When contacts were merged, the header gains
  `% RDAP contacts: <related URL>`.

### 4.3 What is not a redirect

- The `/nameserver/` retry (§2.4) is not a referral and is not affected by
  `--no-recursion`; the flag governs registry-to-registrar contact merging.
- RDAP `links` with `rel: self`, `alternate`, etc. are only rendered as
  `RDAP Link:` lines; they are never fetched.
- There is no redirect from an RDAP answer to WHOIS.

## 5. RDAP response handling

### 5.1 Status mapping

| Situation | Output | Exit |
| --- | --- | --- |
| 2xx with JSON, default mode | interpolated `Key: value` view | 0 |
| 2xx with JSON, `--json` | body verbatim (plus a final newline if missing) | 0 |
| 2xx without parseable JSON | body verbatim + `rdap: cannot interpolate response: …` on stderr | 1 |
| 404 | short error view | 0 |
| 400, 403, 405, 429, 5xx, … | short error view | 1 |
| network, DNS, TLS, timeout, redirect limit | `rdap: <error>` on stderr | 2 |

A 404 is a successful query because the WHOIS half prints the registry's
"No match" and exits 0. `--json` prints the raw error body but keeps the same
exit status.

### 5.2 The short error view

For non-2xx responses without `--json`, the client prints only:

```
% RDAP source: <url>
% HTTP <status> <title>
% <description line>
```

`title` and `description` come from the registry's error object. The notice
boilerplate and any other fields are omitted. Without a description the hint
`% Run with --json to see the raw response.` is printed instead; the status
line keeps the title when the body has one. An HTML error page is never dumped
into the terminal.

### 5.3 Text hygiene and metadata placement

- Control characters in registry data (ESC sequences, embedded newlines) are
  replaced or turned into indented continuation lines; a remote record cannot
  inject an unprefixed line or a terminal escape.
- `% Registry redaction: …` (plus reason and `prePath`) appears in the header,
  before the object fields, because it describes the record rather than
  trailing it.
- `notices` and `remarks` are rendered as `%` comments, with their `links`.
- `--json` performs none of this: the body is printed byte-for-byte.

## 6. WHOIS server guessing

`guess::guess_server()` runs only when the mode is WHOIS and no server,
config entry or RIPE-flag shortcut applies. Order matters:

1. **Any colon** → ASN with a trailing colon (`AS1:`), else the string is
   parsed as an IPv6 address (first two hextets, `%x:%x`). A zero first hextet
   gives `UnknownObject`; otherwise the IPv6 table decides, using only the
   first 32 bits. No match → `UnknownAllocation`.
2. **`@`** → `UnknownObject` (an email address is not a WHOIS object).
3. **No dot** and the whole string equals a TLD in the table or the new-gTLD
   list (`de`, `xyz`) → `Iana` (query `whois.iana.org`).
4. **No dot and no hyphen** → `AS<n>` goes to the ASN table; a leading `!`
   goes to `whois.networksolutions.com`; anything else is `UnknownObject`.
5. **IPv4 literal** (the C `sscanf("%lu.%lu.%lu.%lu%c")` emulation, which also
   accepts a trailing `/`) → the IPv4 table, most specific prefix first. An
   address outside the tables is `UnknownObject` (not `UnknownAllocation`).
6. **TLD suffix** in `data/tld_serv_list` (first match, dot boundary) → that
   server/target. This is what sends `ns1.example.com` to Verisign and
   `example.de` to DENIC.
7. **New gTLD** (`data/new_gtlds_list`) → `whois.nic.<tld>`.
8. **No dot but a hyphen** → NIC-handle prefixes (`net-`, `as-`, …), then
   suffixes from `data/nic_handles_list`, then `Default`, i.e. `WHOIS_SERVER`
   or `whois.arin.net`.
9. **Anything else** → `UnknownObject`.

Four targets do not answer a query themselves; they rewrite it and run
`guess_server()` again:

| Target | Rewrite | Message |
| --- | --- | --- |
| `6to4` (`2002::/16`) | embedded IPv4 from the 6to4 address | `Querying for the IPv4 endpoint …` |
| `Teredo` (`2001:0::/32`) | embedded IPv4, bits inverted | `Querying for the IPv4 endpoint …` |
| `InAddrArpa` | `c.b.a.in-addr.arpa` → `a.b.c.0` (the C reversal; four-label names are rejected) | none |
| `Ip6Arpa` | `.ip6.arpa` nibbles → an IPv6 literal | none |

`UnknownObject`, `NoServer`, `Web` and `UnknownAllocation` print the upstream
message and exit 1; `Web` prints the URL the TLD asks users to visit. `Default`
uses `$WHOIS_SERVER`, falling back to `whois.arin.net`.

## 7. Query rewriting before the WHOIS request

`queryformat::queryformat()` changes the bytes on the wire per server:

| Server | Rewrite |
| --- | --- |
| RIPE-style servers (`whois.ripe.net`, `whois.apnic.net`, `whois.afrinic.net`, `rr.arin.net`, `rr.level3.net`, `rr.ntt.net`, `whois.tcinet.ru`, `whois.ripn.net`, `whois.register.si`, `whois.nic.ir`) | prepend `-V <client tag>` |
| any non-RIPE server with RIPE flags | flags are still sent, and `Warning: RIPE flags used with a traditional server.` is printed |
| charset table (`data/servers_charset_list`) | prepend the table's options (e.g. `--charset UTF-8` for RIPE) and recode the response |
| new gTLD without a charset entry, query without a space | recode from UTF-8 |
| `whois.denic.de` + `.de`, no flags, one token | prepend `-T dn,ace` (no space: `-T dn,ace`, not `-T dn ,ace`) |
| `whois.punktum.dk` / `whois.dk-hostmaster.dk` + `.dk` | prepend `--show-handles` |
| `whois.nic.ad.jp` + `AS<n>` | send `AS <n>` |
| `whois.arin.net` + `AS<n>` | send `a <n>` |
| `whois.arin.net` + IP/CIDR | send `n + <ip>` or `r + = <cidr>` |
| `whois.nic.ad.jp` / `whois.jprs.jp`, locale not Japanese | append `/e` unless already present |

Not applied to: recursive registry targets (§2.2) and RDAP (the normalized
query is used as the URL path as-is).

## 8. Ports, config, environment and normalization

### 8.1 Server and port splitting

`normalize::split_server_port()` accepts `host`, `host:port`, `[v6]:port` and
bare IPv6 literals, lowercases the host and returns the port separately.

- A bare IPv6 literal keeps its colons; the first colon only starts a port when
  the remainder contains no further colon.
- `-p` wins over a port embedded in `-h`, but when `-p` is present the server
  string is **not** split at all (`-h host:9999 -p 43` passes `host:9999` to
  `getaddrinfo`). This is the C behaviour.
- Without a port, the connection uses the `nicname` service (TCP 43).

### 8.2 `whois.conf`

Compiled-in path from `$CONFIG_FILE` (default `/etc/whois.conf`). Semantics:

- missing file → no match, silently;
- unreadable file or a line that is not exactly two tokens → fatal, exit 2;
- blank lines and `#` comments are skipped;
- the pattern is a POSIX extended regular expression, matched case-insensitively
  and unanchored (`regexec`), first matching line wins;
- the second token is the server, which then follows the normal `host:port`
  rules.

A config match forces WHOIS in default mode. It is not consulted under
`--rdap`, nor when `-h`/`-I` already named a server.

### 8.3 Environment

| Variable | Effect |
| --- | --- |
| `WHOIS_OPTIONS` | prepended to the command line before `getopt` parsing; affects every mode |
| `WHOIS_SERVER` | server for `Default` targets and for an empty host; not used when the target is explicit |
| `WHOIS_HIDE` | same as `-H`: hide legal disclaimers in WHOIS output |
| `CONFIG_FILE` | build-time override of the `whois.conf` path |
| `LANG`, `LC_ALL`, `LC_CTYPE` | process locale (`setlocale(LC_ALL, "")`); its codeset is the target of WHOIS recoding |
| `LC_MESSAGES`, `LANG` | message language and the JP `/e` rule |

`-H`/`WHOIS_HIDE` has one hard failure: if a disclaimer block starts but never
ends, the client assumes the text changed and aborts with
`Catastrophic error: disclaimer text has been changed.` (exit 2). This applies
to every WHOIS hop, including referrals.

### 8.4 Query normalization

Before selection and sending:

- trailing dots, spaces and tabs are removed (but the query is never reduced
  below one byte);
- a leading `!` disables IDN conversion entirely and is passed through;
- only the last space-separated token is converted to punycode, so
  `person Müller` keeps `person` and converts only the name;
- conversion uses libidn2 when the build found it; without it, the optional
  `pure-idn` fallback is used, and if neither is available the name is passed
  through unchanged;
- `--emoji` first runs IDNA and only punycodes labels that IDNA rejects *and*
  that contain emoji code points. Compatibility emoji that IDNA maps to text
  (`™`, `Ⓜ`, `ℹ`) are never punycoded.

Multiple command-line arguments are joined with single spaces, which makes the
result a server-side search and disables referral following (§3.7).

## 9. Exit status summary

| Code | Meaning |
| --- | --- |
| 0 | successful answer; RDAP 404; empty referral; referral found under `--no-recursion` for Verisign/Recursive |
| 1 | no RDAP base for `--rdap`; RDAP non-2xx except 404; RDAP 2xx non-JSON; unknown TLD/object/allocation; `NoServer`; no referral on an encoded Verisign/Recursive/IANA path |
| 2 | DNS/connect/read/write/TLS failure; 60-second alarm (`Timeout.`); SIGINT/SIGTERM; `iconv_open` failure; unusable `whois.conf`; disclaimer text changed |

## 10. Upstream quirks kept on purpose

| Quirk | Where |
| --- | --- |
| Bare `ReferralServer:` skips 17 bytes, dropping the first host character | §3.3 |
| APNIC RIR names are matched case-sensitively | §3.2 |
| Verisign signals a nameserver answer with an empty referral | §2.1 |
| `-I` ignores `--no-recursion` | §3.4 |
| IPv6 routing uses only the first 32 bits | §6 |
| `-h host:port -p port` does not split the host | §8.1 |
| `-T dn,ace` is sent without a space | §7 |
| 4-octet `in-addr.arpa` names are rejected by the C reversal | §6 |
| `--rdap` on an IP/ASN fails instead of querying WHOIS | §1.2 |

## 11. Test map

| Area | Tests |
| --- | --- |
| protocol selection | `src/whois/query.rs` unit tests, `tests/rdap.rs` |
| RDAP nameserver retry | `tests/rdap.rs::rdap_falls_back_to_the_nameserver_endpoint_*` |
| RDAP referral merge | `tests/rdap.rs::rdap_follows_a_related_registrar_link` and neighbours |
| RDAP status handling | `tests/rdap.rs::rdap_not_found_*`, `rdap_server_error_*`, `rdap_error_without_a_json_body_*` |
| RDAP text hygiene | `tests/rdap.rs::rdap_*_cannot_inject_lines_or_escapes` |
| referral handlers | `tests/referral.rs` |
| server guessing | `tests/guess.rs` |
| query rewriting | `tests/queryformat.rs` |
| normalization and port split | `tests/normalize.rs` |
| byte-exact WHOIS behaviour | `tests/fidelity.rs` against the C reference |
