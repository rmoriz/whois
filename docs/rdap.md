# RDAP: TLD → base URL from the IANA bootstrap

Notes for the RDAP step. IANA publishes the RDAP bootstrap registry at
<https://data.iana.org/rdap/dns.json>. Its format is:

```json
{
  "services": [
    [["kg", "mg"], ["http://rdap.cctld.kg/"]],
    [["com", "net"], ["https://rdap.verisign.com/com/v1/"]]
  ]
}
```

`services[i][0]` is the list of TLDs and `services[i][1]` the list of base
URLs. The TLD→URL table can be generated directly from it:

```sh
curl -s https://data.iana.org/rdap/dns.json |
  jq -r '.services[] as $s | $s[0][] as $tld | [$tld, ($s[1] | join(","))] | @tsv'
```

The script is available in the repository as `scripts/rdap-tlds.sh`.

Example output (as of 2026-11-28, 1203 TLDs):

```
kg	http://rdap.cctld.kg/
mg	http://rdap.nic.mg/
xn--kpry57d	https://ccrdap.twnic.tw/taiwan/
tw	https://ccrdap.twnic.tw/tw/
samsung	https://nic.samsung/rdap/
xn--cg4bki	https://nic.samsung/rdap/
app	https://pubapi.registry.google/rdap/
```

Notes for the later integration:

- Multiple base URLs per TLD are joined with `,`; the order matches the
  bootstrap file.
- IDN TLDs are already listed in punycode (`xn--…`), matching
  `normalize_domain()`.
- Some entries use `http://`, not `https://`; redirects and TLS must be
  considered when selecting one.
- The bootstrap is not a WHOIS replacement: not every TLD has RDAP, and the
  response is JSON instead of the historical text format.
- A curated `data/rdap_defaults` list is sufficient for a compiled default
  (analogous to `tld_serv_list`); the bootstrap can serve as its source or for
  runtime updates.

## Mode in this implementation

RDAP is an additional mode; WHOIS behaviour remains the default and the
byte-exact golden tests stay unchanged. The new options are deliberately not
listed in `--help`, because its output must remain identical to the C client;
they are documented here.

```sh
whois --rdap example.de          # force RDAP (bootstrap/default table)
whois --rdap --json example.de   # raw JSON instead of the whois-style output
whois --rdap -h https://rdap.denic.de/ example.de
whois --whois example.de         # force WHOIS (even if RDAP would be the default)
```

- In RDAP mode, `-h` provides the base URL (scheme optional, default `https`).
- `-p`, `-I`, RIPE flags and `whois.conf` force WHOIS unless `--rdap` is given
  explicitly.
- The default output is a WHOIS-style `Key: value` rendering of the RDAP JSON,
  prefixed by a `%` notice stating that it was interpolated. It maps, among
  others, `ldhName`/`unicodeName`, `handle`, `port43`, registrar and abuse
  entities including addresses, `publicIds`, events, status, nameservers
  (including handle, status and IPs), `secureDNS` with DS/DNSKEY data, `links`,
  IDN variants, `redacted` entries and notices/remarks.
  When the registry record has no registrant or technical contact and
  advertises a `rel: related` RDAP link, the client follows that one link and
  merges the registrar's contact entities and redactions into the registry
  record. `--no-recursion` disables that follow; `--json` still returns the
  unmodified registry body.
  `--json` returns the unmodified JSON body instead (for scripts).
  Non-2xx answers are rendered as the same short `%` view on stdout: a 404 is a
  successful query (exit 0), other statuses exit 1; network/TLS errors go to
  stderr with status 2.
- There is no automatic fallback to WHOIS.
- Every RDAP request sends `Accept: application/rdap+json` and
  `User-Agent: whois-rmoriz/<version> (+https://github.com/rmoriz/whois)`.

### Per-TLD default

RDAP is the default as soon as a server is known: `data/rdap_defaults` is
checked first, followed by the embedded IANA bootstrap snapshot
`data/rdap_bootstrap.tsv`. The snapshot is updated with
`scripts/update-rdap-bootstrap.sh`. `--whois`, `-h`, `-p`, `-I`, RIPE flags and
`whois.conf` still force WHOIS.

TLDs missing from the bootstrap — currently e.g. `.de` (DENIC) — need `-h` or an
entry in the default table; otherwise they stay on WHOIS. `.ws` (whose
published WHOIS server is intermittent, while `https://rdap.website.ws/` works)
is already covered by an entry there.

`data/rdap_defaults` is an opt-in table `tld<TAB>base-url` compiled into a
lookup table at build time:

```
de	https://rdap.denic.de/
com	https://rdap.verisign.com/com/v1/
```

After adding an entry and running `cargo build`, `whois example.de` uses RDAP
automatically, unless `-h`/`-p`/`-I`/a RIPE flag/a `whois.conf` match forces
WHOIS. The table only ships the `.ws` override and serves as an override for
TLDs that the IANA bootstrap does not know. IDN TLDs are entered as `xn--…`.

Currently only **domain** queries are supported. IP and ASN queries continue to
use WHOIS; that would require the separate bootstrap registries
`ipv4.json`/`ipv6.json`/`asn.json`.
