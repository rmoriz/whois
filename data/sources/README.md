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
- `ipv4-<rir>.tsv.gz` — compressed IPv4 records (`start`, `count`, `status`),
  currently used only by the IPv4 generator prototype

Fetched on 2026-11-28. Refresh with `scripts/update-as-list.sh` and
`scripts/update-ip6-list.sh`; `scripts/generate-as-list.py --check` and
`scripts/generate-ip6-list.py --check` verify the committed tables offline.
Curated exceptions live in `data/asn_overrides` and `data/ipv6_overrides`.
