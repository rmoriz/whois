#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Refresh data/rdap_bootstrap.tsv from the IANA RDAP bootstrap registry.
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
out="${1:-$root/data/rdap_bootstrap.tsv}"
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT

"$root/scripts/rdap-tlds.sh" > "$tmp"
{
  printf '# Generated from https://data.iana.org/rdap/dns.json by scripts/update-rdap-bootstrap.sh\n'
  printf '# tld<TAB>base-url[,base-url...]\n'
  cat "$tmp"
} > "$out"
