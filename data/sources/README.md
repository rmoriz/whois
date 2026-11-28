# Vendored upstream snapshots

- `as-numbers-1.csv` — IANA 16-bit AS number registry
  <https://www.iana.org/assignments/as-numbers/as-numbers-1.csv>
- `as-numbers-2.csv` — IANA 32-bit AS number registry
  <https://www.iana.org/assignments/as-numbers/as-numbers-2.csv>

Fetched on 2026-11-28. Refresh with `scripts/update-as-list.sh` (currently uses
the upstream Debian list) or `scripts/generate-as-list.py` after downloading
new snapshots. RIR delegated-stats files belong in `data/sources/rir/` and are
ignored by git.
