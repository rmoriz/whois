#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Refresh data/rdap_bootstrap.tsv from the IANA RDAP bootstrap registry.
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
out="${1:-$root/data/rdap_bootstrap.tsv}"
staging="$out.staging"
tmp=$(mktemp)
trap 'rm -f "$tmp" "$staging"' EXIT

"$root/scripts/rdap-tlds.sh" > "$tmp"
records=$(grep -c -v '^#' "$tmp" || true)
if [ "$records" -lt 500 ]; then
  echo "refusing to install $out: $records TLD records (expected >= 500)" >&2
  exit 1
fi
{
  printf '# Generated from https://data.iana.org/rdap/dns.json by scripts/update-rdap-bootstrap.sh\n'
  printf '# tld<TAB>base-url[,base-url...]\n'
  cat "$tmp"
} > "$staging"
mv "$staging" "$out"
