#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Build the C reference with Debian's whois build features.
#
# Preferred (byte-exact reference):
#   scripts/build-reference.sh --container
# Local macOS build (subset, no NLS/regex):
#   scripts/build-reference.sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ref="$root/reference"
out="${WHOIS_REF_DIR:-$root/tests/tmp/ref}"

if [ "${1:-}" = "--container" ]; then
  docker run --rm -v "$root:/src" -w /src/reference debian:trixie sh -c '
    set -eu
    apt-get update >/dev/null
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      build-essential pkg-config libidn2-dev libcrypt-dev gettext locales perl >/dev/null
    locale-gen de_DE.UTF-8 fr_FR.UTF-8 >/dev/null
    make clean >/dev/null 2>&1 || true
    make CONFIG_FILE=/src/reference/whois.conf HAVE_ICONV=1 whois mkpasswd
    mkdir -p /src/tests/tmp/ref
    cp whois mkpasswd /src/tests/tmp/ref/
  '
  exit 0
fi

cd "$ref"
make clean >/dev/null 2>&1 || true
idn2_lib=$(pkg-config --libs libidn2 2>/dev/null || true)
make HAVE_ICONV=1 CONFIG_FILE="$ref/whois.conf" \
  CFLAGS="-g -O2 -D_DARWIN_C_SOURCE" \
  whois_LDADD="$idn2_lib -liconv" mkpasswd_LDADD="" \
  whois mkpasswd
mkdir -p "$out"
cp whois mkpasswd "$out/"
