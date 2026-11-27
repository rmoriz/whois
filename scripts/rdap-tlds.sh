#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# List TLD -> RDAP base URL(s) from the IANA bootstrap registry.
set -eu

curl -fsS https://data.iana.org/rdap/dns.json |
  jq -r '.services[] as $s | $s[0][] as $tld | [$tld, ($s[1] | join(","))] | @tsv'
