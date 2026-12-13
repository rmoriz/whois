# AGENTS.md

## Project

This repository is a Rust reimplementation of Debian's `whois` 5.6.6
(`whois` and `mkpasswd`), plus an optional RDAP mode. The C reference is the
`reference/` clone (gitignored, pinned to upstream commit `1024386`); it is the
authority for WHOIS behaviour and the golden tests.

User-facing documentation is English. Keep it that way.

## Build and test

```sh
cargo build --release
cargo test
cargo fmt --check
cargo clippy --all-targets -- -D warnings
nix build .#                       # package.nix, built from this checkout
nix develop                        # toolchain plus the pkg-config libraries
```

Golden tests against the C reference:

```sh
scripts/build-reference.sh              # local macOS reference
scripts/build-reference.sh --container  # Debian reference, byte-exact
WHOIS_REF_DIR=$PWD/reference cargo test --test fidelity
```

MSRV is Rust 1.85 (Debian trixie). Do not introduce dependencies that need a
newer compiler. Prefer minimal, pure-Rust dependencies over large trees.

Build dependencies: libidn2, optionally libxcrypt for the full `mkpasswd`
method list, and OpenSSL for HTTPS (`libssl-dev` on Debian/Ubuntu, the base
system OpenSSL/LibreSSL on the BSDs). macOS needs nothing extra, because RDAP
uses Secure Transport.

## Layout

- `src/whois/` — CLI, getopt wrapper, server guessing, query formatting,
  referral and disclaimer state machines, sockets, charset recoding, RDAP.
- `src/mkpasswd/` — method table, salt construction, CLI.
- `src/idn.rs` — libidn2 wrapper and the opt-in emoji fallback.
- `src/crypt.rs` — libxcrypt FFI, `pwhash` fallback.
- `data/` — source lists and snapshots; `build.rs` generates the Rust tables.
- `po/` — upstream gettext catalogs, embedded at build time.
- `alpine/APKBUILD` — Alpine package definition;
  `scripts/build-alpine-apk.sh` builds it inside `alpine:3.22`.
- `package.nix` — Nix derivation, shared verbatim with nixpkgs;
  `flake.nix` is the thin repository wrapper (`nix build .#`, `nix develop`).
  Keep `package.nix` callPackage-clean: no flake references, no local paths.
- `docs/SPECIAL-CASES.md` — protocol selection, nameserver handling, WHOIS
  referrals, RDAP redirects and every fallback/exception.
- `tests/fidelity.rs` — byte-exact comparisons with the C reference.

## Behavioural rules

- WHOIS output, exit codes, server selection and error text are byte-exact.
  Do not "improve" them without an explicit request.
- Query, server, port, response lines and salts use `&[u8]`/`Vec<u8>`. Do not
  route user input through `String` or `to_string_lossy()`.
- `--help` must stay identical to the C client. New options (`--rdap`,
  `--whois`, `--json`, `--emoji`) are deliberately hidden from it and
  documented in the README.
- `--version` is project-specific (`0.3.1`), names the 5.6.6 base and Marco
  d'Itri. The RIPE client tag is `rmoriz/0.3.1`; keep it comma-free.
- RDAP is the default when a server is known (`data/rdap_defaults`, then the
  embedded IANA bootstrap). `--whois`, `-h`, `-p`, `-I`, RIPE flags and
  `whois.conf` force WHOIS. There is no automatic RDAP-to-WHOIS fallback.
- RDAP text output is a curated, interpolated view; `--json` prints the raw
  server body. `% Registry redaction:` lines are metadata from the registry.
- Emoji conversion is opt-in (`--emoji`): IDNA first, raw Punycode only for
  labels IDNA rejects. Never punycode compatibility emoji that map to text.
- HTTPS for RDAP goes through `native-tls`, so TLS is the platform's: Secure
  Transport on macOS, OpenSSL elsewhere. Trust anchors come from the host
  store, not from a bundled root list. Do not reintroduce a bundled TLS stack
  without a size and packaging decision, see `docs/releases/v0.2.0.md` for the
  measurements behind the current choice.

## Data lists and generators

- `data/as_del_list` is generated from IANA ASN snapshots, compressed RIR ASN
  extracts (`data/sources/asn-*.tsv.gz`) and `data/asn_overrides`.
  Refresh: `scripts/update-as-list.sh`.
- `data/ip6_del_list` is generated from the IANA IPv6 snapshot and
  `data/ipv6_overrides`. Refresh: `scripts/update-ip6-list.sh`.
- `data/ip_del_list` is generated from the IANA `/8` registry, compressed RIR
  extracts (`data/sources/ipv4-*.tsv.gz`) and `data/ipv4_overrides`.
  Refresh: `scripts/update-ip4-list.sh`. `data/ip_del_recovered.h` remains a
  separate layer included first. Private and loopback `/8`s are routed to ARIN
  for its explanatory answer; multicast/future-use `/8`s stay `UNKNOWN`.
- Generators support `--check`; CI verifies that committed tables match the
  generators and snapshots. Do not edit generated tables by hand.
- A twice-weekly workflow (Monday and Wednesday) refreshes the lists and
  commits data only. The project version stays `0.3.1`; data updates must not
  touch `Cargo.toml`. Because the commit is pushed with `GITHUB_TOKEN` and
  cannot start other workflows, the job dispatches `binaries.yml` itself so the
  rolling `latest` release follows the new data.
- Keep the lookup semantics: most-specific prefixes first, first match wins;
  IPv6 is limited to the first 32 bits for C compatibility.

## Code style

- Rust 2021; Unix-only. No async runtime and no CLI framework.
- Windows is not a target: it has no `getopt_long`, POSIX regex, `iconv` or
  `crypt(3)`. Documentation points Windows users at WSL with the Linux build
  instead of a native port.
- Keep FFI blocks small and documented. `unsafe` only around the C boundary.
- `WHOIS_STATIC_SYSTEM_LIBS=1` links libidn2/libunistring statically (used for
  the macOS release tarballs). It must stay opt-in so distro builds keep
  linking the distribution libraries.
- Tests go in `tests/`; pure helpers get unit tests next to the module.
- Run the full suite before claiming completion; a green subset is not a green
  suite.
- Every new file starts with
  `// SPDX-License-Identifier: GPL-2.0-or-later` (shell: `#`, Markdown not
  required).

## Git

- Branch: `main`; remote `origin https://github.com/rmoriz/whois.git`.
- Releases: tags `v*` publish versioned assets; every source push also moves
  the rolling `latest` release. Asset names are `whois-<target>.tar.gz`,
  `whois-rmoriz_<arch>.deb` and `whois-rmoriz_<arch>.apk`. `pkgver` in
  `alpine/APKBUILD`, the version in `debian/changelog` and `version` in
  `package.nix` follow `Cargo.toml`; the weekly data refresh must not touch
  any of them.
- Commit messages explain why, not just what.
- Do not add `Co-Authored-By: Claude` or other agent trailers.
- Keep `Cargo.lock`, `data/sources/*.csv`, `data/sources/*.tsv.gz` and
  generated tables tracked.
- `reference/`, `target/`, `tests/tmp/`, `*.mo`, `*.profraw`, `.superpowers/`
  and `__pycache__/` are ignored.
