#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Build the Alpine package. Run it inside alpine:3.22 with the repository
# mounted, like the other release steps do:
#
#   docker run --rm -v "$PWD":/src -w /src alpine:3.22 \
#     sh -c './scripts/build-alpine-apk.sh x86_64'
#
# Alpine is the only musl target, so the release ships an .apk that links the
# distribution's openssl and libidn2 instead of carrying a static OpenSSL copy.
#
# abuild refuses to run as root and cannot chown a bind mount, so the tree is
# copied into a builder-owned directory first.
set -eu

arch=${1:?usage: build-alpine-apk.sh <alpine-arch, e.g. x86_64>}
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=/tmp/abuild
builder=builder
log=/tmp/abuild.log

apk add --no-cache alpine-sdk cargo rust pkgconf \
  libidn2-dev openssl-dev gettext >/dev/null

rm -rf "$work"
mkdir -p "$work"
(
  cd "$root"
  tar -c --exclude=.git --exclude=target --exclude=reference \
    --exclude=dist --exclude=staging .
) | tar -x -C "$work"

adduser -D -s /bin/sh "$builder" >/dev/null 2>&1 || true
addgroup "$builder" abuild >/dev/null 2>&1 || true
chown -R "$builder" "$work"
mkdir -p /var/cache/distfiles
chown "$builder" /var/cache/distfiles

# abuild insists on a signing key even for local builds; the package is
# published next to the tarballs and installed with --allow-untrusted. The
# public key has to be known to apk before the build, because abuild verifies
# its own signature while indexing.
su "$builder" -c "cd '$work/alpine' && abuild-keygen -a -n" >/dev/null 2>&1 || true
mkdir -p /etc/apk/keys
cp /home/"$builder"/.abuild/*.rsa.pub /etc/apk/keys/ 2>/dev/null || true
if ! su "$builder" -c "cd '$work/alpine' && CARGO_TARGET_DIR='$work/target' abuild -d -r" \
  >"$log" 2>&1; then
  tail -n 20 "$log" >&2
  echo "build-alpine-apk.sh: abuild failed" >&2
  exit 1
fi
tail -n 4 "$log"

built=$(find /home/"$builder"/packages -name 'whois-rmoriz-*-r*.apk' ! -name '*-doc-*' | head -n 1)
if [ -z "$built" ]; then
  echo "build-alpine-apk.sh: abuild produced no package" >&2
  exit 1
fi

# Installing it proves the runtime dependencies resolve and the binary runs.
apk add --no-cache "$built" >/dev/null
whois-rmoriz --version >/dev/null

mkdir -p "$root/dist"
cp "$built" "$root/dist/whois-rmoriz_$arch.apk"
ls -l "$root/dist/whois-rmoriz_$arch.apk"

if [ -n "${RUN_UID:-}" ]; then
  # The directory too: it is created as root here, and a job that later needs
  # to clean the workspace cannot unlink the package from a root-owned
  # directory, even when the file itself belongs to the runner user.
  chown "${RUN_UID}:${RUN_GID:-$RUN_UID}" "$root/dist" "$root/dist/whois-rmoriz_$arch.apk"
fi
