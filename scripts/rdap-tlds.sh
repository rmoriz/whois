#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# List TLD -> RDAP base URL(s) from the IANA bootstrap registry.
set -eu

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT

curl -fsSL --retry 3 --retry-delay 2 --connect-timeout 30 --max-time 120 \
  --proto '=https' https://data.iana.org/rdap/dns.json -o "$tmp"
jq -e '.services | length > 0' "$tmp" >/dev/null
jq -r '.services[] as $s | $s[0][] as $tld | [$tld, ($s[1] | join(","))] | @tsv' "$tmp"
