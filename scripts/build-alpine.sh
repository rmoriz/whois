#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Build and package self-contained musl binaries inside Alpine.
#
# The glibc Linux tarballs do not run on Alpine, so the release workflows run
# this script in an alpine:3.22 container with the repository at /src. The
# caller passes the asset name; crt-static and the static libidn2/libunistring
# archives make the tarball independent of Alpine's shared libraries.
set -eu

name=${1:?usage: build-alpine.sh <asset-name>}
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
: "${CARGO_TARGET_DIR:=/tmp/target}"
export CARGO_TARGET_DIR

apk add --no-cache rust cargo pkgconf build-base cmake perl \
  libidn2-dev libidn2-static libunistring-static \
  openssl-dev openssl-libs-static >/dev/null

# The host triple has to be passed explicitly: crt-static in RUSTFLAGS would
# otherwise apply to build scripts and proc macros (openssl-macros), which musl
# refuses to build.
target=$(rustc -vV | sed -n 's/^host: //p')
RUSTFLAGS="${RUSTFLAGS:-} -C target-feature=+crt-static" \
WHOIS_STATIC_SYSTEM_LIBS=1 \
OPENSSL_STATIC=1 \
  cargo build --release --locked --target "$target" \
  --manifest-path "$root/Cargo.toml"

bin="$CARGO_TARGET_DIR/$target/release"
# A missing archive would fall back to a dynamic library, which defeats the
# point of this build.
if ldd "$bin/whois" 2>&1 | grep -q 'libidn2\|libunistring\|libgcc\|libssl\|libcrypto'; then
  echo "build-alpine.sh: $bin/whois is not statically linked" >&2
  exit 1
fi
"$bin/whois" --version >/dev/null
"$bin/mkpasswd" test >/dev/null

staging="$root/staging/$name"
rm -rf "$staging"
mkdir -p "$staging/man" "$staging/completions" "$root/dist"
cp "$bin/whois" "$bin/mkpasswd" "$staging/"
cp "$root/README.md" "$staging/"
cp "$root"/man/whois.1 "$root"/man/whois.conf.5 "$root"/man/mkpasswd.1 "$staging/man/"
cp "$root"/completions/whois.bash "$root"/completions/mkpasswd.bash "$staging/completions/"
tar -czf "$root/dist/$name.tar.gz" -C "$root/staging" "$name"
ls -l "$root/dist/$name.tar.gz"

# The container runs as root; hand the workspace back to the caller.
if [ -n "${RUN_UID:-}" ]; then
  chown -R "$RUN_UID:${RUN_GID:-$RUN_UID}" "$root/staging" "$root/dist"
fi
