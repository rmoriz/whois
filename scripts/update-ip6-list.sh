#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Refresh the IANA IPv6 snapshot, regenerate data/ip6_del_list and verify it.
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
sources="$root/data/sources"
tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"; rm -f "$sources/".*.staging' EXIT
mkdir -p "$sources"
. "$root/scripts/lib/fetch.sh"

url="https://www.iana.org/assignments/ipv6-unicast-address-assignments/ipv6-unicast-address-assignments.csv"
fetch "$tmpdir/ipv6.csv" "$url"

records=$(grep -c -v '^#' "$tmpdir/ipv6.csv" || true)
if [ "$records" -lt 30 ]; then
  echo "refusing to install the IPv6 snapshot: $records records (expected >= 30)" >&2
  exit 1
fi
cp "$tmpdir/ipv6.csv" "$sources/.ipv6-unicast-address-assignments.csv.staging"
mv "$sources/.ipv6-unicast-address-assignments.csv.staging" \
  "$sources/ipv6-unicast-address-assignments.csv"

cd "$root"
scripts/generate-ip6-list.py --diff-against data/ip6_del_list
cargo test --locked --test tables
