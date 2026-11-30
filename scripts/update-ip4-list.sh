#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Refresh the IPv4 sources, regenerate data/ip_del_list and verify it.
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
sources="$root/data/sources"
tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"; rm -f "$sources/".*.staging' EXIT
mkdir -p "$sources"
. "$root/scripts/lib/fetch.sh"

# Refuse to replace a snapshot with an empty, truncated or error-page file.
require_records() {
  file=$1
  minimum=$2
  count=$(grep -c -v '^#' "$file" || true)
  if [ "$count" -lt "$minimum" ]; then
    echo "refusing to install $file: $count records (expected >= $minimum)" >&2
    exit 1
  fi
}

iana="$tmpdir/ipv4-address-space.csv"
fetch "$iana" "https://www.iana.org/assignments/ipv4-address-space/ipv4-address-space.csv"
require_records "$iana" 256
cp "$iana" "$sources/.ipv4-address-space.csv.staging"
mv "$sources/.ipv4-address-space.csv.staging" "$sources/ipv4-address-space.csv"

for entry in \
  "ripencc https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest" \
  "apnic https://ftp.apnic.net/stats/apnic/delegated-apnic-extended-latest \
    https://ftp.ripe.net/pub/stats/apnic/delegated-apnic-extended-latest" \
  "arin https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest \
    https://ftp.ripe.net/pub/stats/arin/delegated-arin-extended-latest" \
  "lacnic https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-extended-latest \
    https://ftp.ripe.net/pub/stats/lacnic/delegated-lacnic-extended-latest" \
  "afrinic https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-extended-latest \
    https://ftp.ripe.net/pub/stats/afrinic/delegated-afrinic-extended-latest"
do
  set -f
  set -- $entry
  set +f
  name=$1
  url=$2
  shift 2
  # RIPE mirrors the other RIRs' files byte for byte, so a blocked upstream
  # still yields an identical snapshot. The header keeps the canonical registry
  # URL either way, otherwise every fallback would churn all snapshots.
  fetch "$tmpdir/$name.csv" "$url" "$@"
  {
    printf '# extracted from %s\n' "$url"
    awk -F'|' \
      '$3=="ipv4" && ($7=="allocated" || $7=="assigned" || $7=="reserved") {
        print $4 "\t" $5 "\t" $7
      }' "$tmpdir/$name.csv"
  } > "$tmpdir/ipv4-$name.tsv"
  require_records "$tmpdir/ipv4-$name.tsv" 1000
  gzip -n -c "$tmpdir/ipv4-$name.tsv" > "$sources/.ipv4-$name.tsv.gz.staging"
  mv "$sources/.ipv4-$name.tsv.gz.staging" "$sources/ipv4-$name.tsv.gz"
done

cd "$root"
scripts/generate-ip4-list.py --diff-against data/ip_del_list
cargo test --locked --test tables
