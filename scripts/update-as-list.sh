#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Replace data/as_del_list with the current upstream version and verify it.
#
# Usage: scripts/update-as-list.sh [URL-OR-FILE]
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
source=${1:-https://salsa.debian.org/md/whois/-/raw/master/as_del_list}
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT

case "$source" in
  http://*|https://*) curl -fsSL "$source" -o "$tmp" ;;
  *) cp "$source" "$tmp" ;;
esac

mv "$tmp" "$root/data/as_del_list"
cd "$root"
cargo test --locked --test tables
