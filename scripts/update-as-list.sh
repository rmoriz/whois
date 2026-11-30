#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Refresh the IANA/RIR ASN snapshots, regenerate data/as_del_list and verify it.
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
sources="$root/data/sources"
tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"; rm -f "$sources/".*.staging' EXIT
mkdir -p "$sources"
. "$root/scripts/lib/fetch.sh"

require_records() {
  file=$1
  minimum=$2
  count=$(grep -c -v '^#' "$file" || true)
  if [ "$count" -lt "$minimum" ]; then
    echo "refusing to install $file: $count records (expected >= $minimum)" >&2
    exit 1
  fi
}

for number in 1 2; do
  name="as-numbers-$number.csv"
  fetch "$tmpdir/$name" "https://www.iana.org/assignments/as-numbers/$name"
  require_records "$tmpdir/$name" 100
  cp "$tmpdir/$name" "$sources/.$name.staging"
  mv "$sources/.$name.staging" "$sources/$name"
done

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
      '$3=="asn" && ($7=="allocated" || $7=="assigned" || $7=="reserved") {
        print $4 "\t" $5 "\t" $7
      }' "$tmpdir/$name.csv"
  } > "$tmpdir/asn-$name.tsv"
  require_records "$tmpdir/asn-$name.tsv" 100
  gzip -n -c "$tmpdir/asn-$name.tsv" > "$sources/.asn-$name.tsv.gz.staging"
  mv "$sources/.asn-$name.tsv.gz.staging" "$sources/asn-$name.tsv.gz"
done

cd "$root"
scripts/generate-as-list.py --diff-against data/as_del_list
cargo test --locked --test tables
