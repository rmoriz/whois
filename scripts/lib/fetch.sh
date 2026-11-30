#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Shared download helper for the data list refresh scripts.
#
# GitHub's runners cannot reach every upstream registry: AFRINIC has been
# unreachable for whole runs and www.iana.org (Cloudflare) has timed out as
# well. A single unreachable host used to abort the weekly refresh, so fetches
# retry and accept mirror URLs. The RIR delegated statistics are byte-identical
# on https://ftp.ripe.net/pub/stats/<rir>/.

# fetch <destination> <url> [mirror-url ...]
#
# Writes the first successful response to <destination> and records the URL
# that answered in $fetched_url, so callers can keep the snapshot header
# honest. Logs every attempt to stderr; a total failure names all URLs.
fetch() {
  fetch_dest=$1
  shift
  for fetch_url in "$@"; do
    printf 'fetching %s\n' "$fetch_url" >&2
    if curl -fsSL --retry 4 --retry-delay 3 --retry-all-errors \
      --connect-timeout 15 --max-time 600 --proto '=https' \
      "$fetch_url" -o "$fetch_dest"; then
      # shellcheck disable=SC2034  # consumed by the calling script
      fetched_url=$fetch_url
      return 0
    fi
    printf 'fetching %s failed, trying the next source\n' "$fetch_url" >&2
  done
  printf 'could not download %s from any of: %s\n' "$fetch_dest" "$*" >&2
  return 1
}
