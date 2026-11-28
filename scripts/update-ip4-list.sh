#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Refresh the IPv4 sources, regenerate data/ip_del_list and verify it.
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT
mkdir -p "$root/data/sources"

curl -fsSL https://www.iana.org/assignments/ipv4-address-space/ipv4-address-space.csv \
  -o "$root/data/sources/ipv4-address-space.csv"

for entry in \
  "ripencc https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest" \
  "apnic https://ftp.apnic.net/stats/apnic/delegated-apnic-extended-latest" \
  "arin https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest" \
  "lacnic https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-extended-latest" \
  "afrinic https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-extended-latest"
do
  set -- $entry
  name=$1
  url=$2
  curl -fsSL "$url" -o "$tmpdir/$name"
  {
    printf '# extracted from %s\n' "$url"
    awk -F'|' \
      '$3=="ipv4" && ($7=="allocated" || $7=="assigned" || $7=="reserved") {
        print $4 "\t" $5 "\t" $7
      }' "$tmpdir/$name"
  } | gzip -n > "$root/data/sources/ipv4-$name.tsv.gz"
done

cd "$root"
scripts/generate-ip4-list.py --diff-against data/ip_del_list
cargo test --locked --test tables
