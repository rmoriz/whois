# Vendored upstream snapshots

- `as-numbers-1.csv` — IANA 16-bit AS number registry
  <https://www.iana.org/assignments/as-numbers/as-numbers-1.csv>
- `as-numbers-2.csv` — IANA 32-bit AS number registry
  <https://www.iana.org/assignments/as-numbers/as-numbers-2.csv>
- `asn-<rir>.tsv.gz` — compressed ASN records (`start`, `count`, `status`)
  extracted from the five RIR `delegated-*-extended-latest` files
- `ipv6-unicast-address-assignments.csv` — IANA IPv6 unicast assignments
  <https://www.iana.org/assignments/ipv6-unicast-address-assignments/ipv6-unicast-address-assignments.csv>
- `ipv4-address-space.csv` — IANA IPv4 address space registry
  <https://www.iana.org/assignments/ipv4-address-space/ipv4-address-space.csv>
- `ipv4-<rir>.tsv.gz` — compressed IPv4 records (`start`, `count`, `status`)
  extracted from the same RIR files

Fetched on 2026-11-30. Each RIR file is downloaded from its own registry and
falls back to RIPE's byte-identical mirror (<https://ftp.ripe.net/pub/stats/>)
when that upstream is unreachable. Refresh with `scripts/update-as-list.sh`,
`scripts/update-ip4-list.sh` and `scripts/update-ip6-list.sh`. The generators
support `--check`; CI verifies the committed tables offline.
Curated exceptions live in `data/asn_overrides` and `data/ipv6_overrides`.
