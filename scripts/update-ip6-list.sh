#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Refresh the IANA IPv6 snapshot, regenerate data/ip6_del_list and verify it.
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
curl -fsSL \
  https://www.iana.org/assignments/ipv6-unicast-address-assignments/ipv6-unicast-address-assignments.csv \
  -o "$root/data/sources/ipv6-unicast-address-assignments.csv"
cd "$root"
scripts/generate-ip6-list.py --diff-against data/ip6_del_list
cargo test --locked --test tables
