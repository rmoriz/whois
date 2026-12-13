# whois — Enhanced Rust port of Debian whois

A behaviour-compatible Rust reimplementation of the Debian `whois` client and
`mkpasswd`. The goal is byte-identical output, exit codes and server selection.
RDAP is included as an additional mode.

## Install

Prebuilt binaries are attached to the rolling
[latest release](https://github.com/rmoriz/whois/releases/latest) and to every
`v*` tag:

| Platform | Archive |
| --- | --- |
| Linux x86_64 | [`whois-x86_64-unknown-linux-gnu.tar.gz`](https://github.com/rmoriz/whois/releases/latest/download/whois-x86_64-unknown-linux-gnu.tar.gz) |
| Linux aarch64 | [`whois-aarch64-unknown-linux-gnu.tar.gz`](https://github.com/rmoriz/whois/releases/latest/download/whois-aarch64-unknown-linux-gnu.tar.gz) |
| Alpine x86_64 | [`whois-rmoriz_x86_64.apk`](https://github.com/rmoriz/whois/releases/latest/download/whois-rmoriz_x86_64.apk) |
| Alpine aarch64 | [`whois-rmoriz_aarch64.apk`](https://github.com/rmoriz/whois/releases/latest/download/whois-rmoriz_aarch64.apk) |
| macOS Intel | [`whois-x86_64-apple-darwin.tar.gz`](https://github.com/rmoriz/whois/releases/latest/download/whois-x86_64-apple-darwin.tar.gz) |
| macOS Apple silicon | [`whois-aarch64-apple-darwin.tar.gz`](https://github.com/rmoriz/whois/releases/latest/download/whois-aarch64-apple-darwin.tar.gz) |
| Debian/Ubuntu amd64 | [`whois-rmoriz_amd64.deb`](https://github.com/rmoriz/whois/releases/latest/download/whois-rmoriz_amd64.deb) |
| Debian/Ubuntu arm64 | [`whois-rmoriz_arm64.deb`](https://github.com/rmoriz/whois/releases/latest/download/whois-rmoriz_arm64.deb) |
| FreeBSD amd64 | [`whois-x86_64-unknown-freebsd.tar.gz`](https://github.com/rmoriz/whois/releases/latest/download/whois-x86_64-unknown-freebsd.tar.gz) |
| OpenBSD amd64 | [`whois-x86_64-unknown-openbsd.tar.gz`](https://github.com/rmoriz/whois/releases/latest/download/whois-x86_64-unknown-openbsd.tar.gz) |
| NetBSD amd64 | [`whois-x86_64-unknown-netbsd.tar.gz`](https://github.com/rmoriz/whois/releases/latest/download/whois-x86_64-unknown-netbsd.tar.gz) |

Verify with [`SHA256SUMS`](https://github.com/rmoriz/whois/releases/latest/download/SHA256SUMS).

Homebrew:

```sh
brew install -y rmoriz/tools/whois-rmoriz
alias whois=whois-rmoriz
whois nic.google
```

The formula installs `whois-rmoriz` and `mkpasswd-rmoriz`, so the commands do
not shadow `/usr/bin/whois` or the `mkpasswd` shipped with `expect`.

Nix and NixOS, straight from this repository:

```sh
nix run github:rmoriz/whois -- nic.google
nix profile install github:rmoriz/whois
```

The flake builds the checkout, so what you get is the current data lists and
not a release tarball. `nix develop` gives a shell with the Rust toolchain and
the libraries `build.rs` looks for through `pkg-config` (`libidn2`,
`libxcrypt`, OpenSSL). The package installs `whois-rmoriz` and
`mkpasswd-rmoriz` like the Debian and Alpine packages do. It is not in nixpkgs
yet, so nothing is served from `cache.nixos.org` and the first build compiles
locally; `package.nix` is meant to be upstreamed as-is.

Debian and Ubuntu packages for amd64 and arm64 are attached to the same
releases:

```sh
curl -LO https://github.com/rmoriz/whois/releases/latest/download/whois-rmoriz_amd64.deb
sudo apt install ./whois-rmoriz_amd64.deb
```

Use `arm64` instead of `amd64` on ARM machines.

They install `whois-rmoriz` and `mkpasswd-rmoriz` next to Debian's `whois`
package. To make the port the default `whois` and `mkpasswd` system-wide, run
`sudo link-whois-rmoriz`; `sudo unlink-whois-rmoriz` removes the links again.
See `debian/README.Debian` for the details.

## Building

Rust 1.85 or newer is required; use rustup on distributions that ship an
older toolchain.

Debian/Ubuntu:

```sh
apt install build-essential cargo pkg-config libidn2-dev libcrypt-dev \
  libssl-dev gettext
cargo build --release
```

macOS:

```sh
brew install libidn2 libxcrypt gettext pkg-config rust
cargo build --release
```

FreeBSD:

```sh
pkg install -y rust pkgconf libidn2
cargo build --release   # links the base system OpenSSL
```

Alpine Linux (musl):

```sh
curl -fsSLO https://github.com/rmoriz/whois/releases/latest/download/whois-rmoriz_x86_64.apk
apk add --allow-untrusted ./whois-rmoriz_x86_64.apk
```

Or build the package from a checkout:

```sh
apk add alpine-sdk cargo rust pkgconf libidn2-dev openssl-dev gettext
cd alpine && abuild -r
```

Alpine is the only musl target, so it gets a package instead of a
self-contained tarball: the binary links the distribution's `openssl` and
`libidn2`, and `scripts/build-alpine-apk.sh` builds it inside
`alpine:3.22` for the releases. Packages are signed with a throwaway key, so
install a downloaded one with `apk add --allow-untrusted`.

OpenBSD and NetBSD:

```sh
pkg_add rust libidn2 pkgconf
cargo build --release
```

The BSDs must be built natively: each has its own libc, and the client links
`libidn2`, POSIX regex and `getopt_long`, so there is no usable cross sysroot.
They build against the base system OpenSSL/LibreSSL; no extra package is
needed. On macOS HTTPS uses Secure Transport, so no OpenSSL is required
there either.

Without `libxcrypt`, `mkpasswd` builds with pure-Rust fallbacks: `auto` then
maps to SHA-512, and yescrypt/scrypt/sm3/nt are unavailable. With `libxcrypt`,
the method list matches the Debian build.

## Examples

```sh
whois münchen.de            # German ccTLD, WHOIS (DENIC)
whois nic.google            # RDAP-only gTLD, automatically uses RDAP
whois nic.vermögensberater  # IDN gTLD, converted to punycode
whois nic.天主教            # CJK IDN gTLD
```

IDN input is normalized to punycode before the lookup; the mode is chosen per
TLD (RDAP when a server is known, otherwise WHOIS).

## Testing

```sh
cargo test
cargo fmt --check
cargo clippy --all-targets -- -D warnings
```

The golden tests compare against the C reference build:

```sh
scripts/build-reference.sh --container        # Debian, byte-exact
WHOIS_REF_DIR=$PWD/tests/tmp/ref cargo test --test fidelity
```

Locally on macOS:

```sh
scripts/build-reference.sh
WHOIS_REF_DIR=$PWD/tests/tmp/ref cargo test --test fidelity
```

The locale and mkpasswd golden tests run automatically when the reference build
supports them.

## Installing

```sh
make install PREFIX=/usr DESTDIR=/tmp/stage
```

Installs `whois`, `mkpasswd`, the man pages (`whois.1`, `whois.conf.5`,
`mkpasswd.1`), the `.mo` catalogs and the bash completions.
`CONFIG_FILE` (default `/etc/whois.conf`), `LOCALEDIR` and `BASHCOMPDIR` can be
overridden.

## Layout

- `data/` — unmodified upstream lists from which `build.rs` generates the tables
- `po/` — unmodified translations; embedded into the binary
- `reference/` — C reference (gitignored)
- `src/whois/` — client, query logic, protocol handling
- `src/mkpasswd/` — methods, salt construction, CLI
- `debian/`, `alpine/`, `package.nix` — distribution packaging for Debian,
  Alpine and Nix; `flake.nix` is the `nix build .#` / `nix develop` wrapper
- `tests/fidelity.rs` — golden harness

## Platforms

Linux (x86_64 and aarch64), macOS (x86_64/aarch64) and the amd64 BSDs
(FreeBSD, OpenBSD, NetBSD) are built in CI; the BSD jobs are best effort and
compile the port natively in a VM. Windows is **not supported natively**: the
port relies on Unix `getopt_long`, POSIX regex, signals, `iconv` and Unix
socket/errno semantics.

### Windows via WSL

Use the Linux binary inside WSL — it is the same client, not a reduced port:

```powershell
wsl --install -d Ubuntu
```

```sh
sudo apt install -y libidn2-0 libcrypt1 libssl3
curl -fsSLO https://github.com/rmoriz/whois/releases/latest/download/whois-x86_64-unknown-linux-gnu.tar.gz
tar xzf whois-x86_64-unknown-linux-gnu.tar.gz
mkdir -p ~/.local/bin
install -m755 whois-x86_64-unknown-linux-gnu/whois \
                whois-x86_64-unknown-linux-gnu/mkpasswd ~/.local/bin/
whois nic.google
```

`~/.local/bin` must be on `PATH`; `/etc/whois.conf` and `~/.whois.conf` work as
on Linux. WSL interop runs the binary, but there is no native `.exe` build.

Release binaries are built for Linux x86_64/aarch64 (glibc), macOS
x86_64/aarch64 and FreeBSD/OpenBSD/NetBSD amd64 on tags matching `v*`, plus
Alpine `.apk` packages for x86_64/aarch64.
Every push to `main` that touches source, build files, data or translations
also refreshes a rolling `latest` release. Assets use
stable target names (`whois-<target>.tar.gz`), so
`/releases/latest/download/whois-x86_64-apple-darwin.tar.gz` always points at
the newest build, just like a versioned release. `SHA256SUMS` ships alongside.
Dependabot keeps Cargo and GitHub Actions dependencies current.

The macOS tarballs are self-contained: libidn2 and libunistring are linked
statically, so only the system `libiconv` and `libSystem` remain
(`WHOIS_STATIC_SYSTEM_LIBS=1` enables this when building locally). The glibc
Linux tarballs link `libidn2`, `libcrypt` and `libssl` dynamically, like
Debian's own package; HTTPS for RDAP uses the platform TLS stack through
`native-tls` (OpenSSL on Linux and the BSDs, Secure Transport on macOS). The
Alpine packages depend on `openssl`, `libidn2` and `libgcc`; without libxcrypt,
`mkpasswd` uses the pure-Rust fallbacks described above.
The BSD tarballs are native VM builds for amd64 and need `libidn2` at runtime
(`pkg install libidn2` / `pkg_add libidn2`); OpenBSD also needs `libiconv`
(`pkg_add libiconv`), because its libc has no `iconv(3)`.

## WHOIS vs RDAP

Without an explicit mode, the first matching rule wins:

1. `-h`/`--host`, `-p`/`--port`, `-I` or a RIPE flag → WHOIS
2. a match in `whois.conf` → WHOIS
3. the TLD appears in `data/rdap_defaults` → RDAP
4. the TLD appears in the embedded IANA bootstrap → RDAP
5. otherwise `guess_server()` → WHOIS

`--whois` forces WHOIS and `--rdap` forces RDAP. In RDAP mode `-h` provides the
base URL (scheme optional, default `https`) and `-p` is ignored; if no server is
known the command fails with exit status 1. `--verbose`, `--no-recursion`, `-H`,
`-V` and `--json` do not change the mode. Queries are normalized to punycode
before the lookup, and there is no automatic fallback to WHOIS when an RDAP
request fails.

By default, RDAP responses are rendered as WHOIS-style `Key: value` output,
prefixed with `%` comments stating that the data was interpolated and naming the
RDAP source. Common fields are mapped: domain names, registry ID, the `port43`
WHOIS server, registrar/abuse/registrant entities, events, status, nameservers,
DNSSEC with DS/DNSKEY data, links, IDN variants, redactions and notices.
When the registry record has no registrant or technical contact and advertises
a `rel: related` RDAP link, the client follows that one link and merges the
registrar's contacts and redactions into the registry record. `--no-recursion`
disables that follow; `--json` prints the unmodified registry body instead.

A negative answer gets the same curated treatment: the client prints the
registry's `title` and `description` as `%` lines and leaves the notice
boilerplate and the raw error object out. A 404 is a successful query, like
the WHOIS "No match" reply, and exits 0; any other HTTP status exits 1 and
still shows the registry's wording. Without a usable JSON body the view falls
back to `% HTTP <status>` and points at `--json`, which prints the raw body.
Network and TLS errors go to stderr with status 2.

`% Registry redaction: …` lines come from the registry's RDAP `redacted`
metadata (e.g. GDPR/ICANN redaction); the client does not remove fields itself.
The text rendering is a curated view, so use `--json` to see every field the
server actually returned.

The full decision order, the nameserver endpoint fallback and every WHOIS
referral/RDAP redirect exception are documented in
[docs/SPECIAL-CASES.md](docs/SPECIAL-CASES.md).

## Updating data lists

`data/` is the source of truth for the generated tables; `reference/` is only
the frozen 5.6.6 C reference. The ASN table is generated from three layers:

1. the IANA 16-bit and 32-bit AS number registries,
2. the five RIR `delegated-*-extended-latest` files (legacy allocations,
   transfers and reserved ASNs),
3. `data/asn_overrides` for NIR and military ranges.

```sh
scripts/update-as-list.sh
```

The script refreshes the IANA CSV snapshots and the compressed RIR ASN extracts
(`data/sources/asn-*.tsv.gz`, together ~280 KB), regenerates
`data/as_del_list`, prints a semantic diff against the previous table and runs
`cargo test --test tables`. The snapshots are committed, so
`scripts/generate-as-list.py --check` verifies offline that the generated list
is current; CI runs exactly that. Use `--no-rir` for an IANA-only run.

Ranges are emitted sorted by their upper bound; `build.rs` rejects unsorted
input. Keep NIR/military exceptions in `data/asn_overrides`, not in the
generated file.

The IPv6 table is generated separately from the IANA unicast assignments and
`data/ipv6_overrides` (6to4, Teredo, KRNIC):

```sh
scripts/update-ip6-list.sh
```

It stays C-compatible and only emits prefixes up to /32, because the runtime
compares the first 32 bits.

A scheduled GitHub Actions workflow runs every Monday at 03:17 UTC, refreshes
all three lists, runs the full test suite and commits/pushes the result. If the
refresh or tests fail, it opens or comments on an issue instead.

The IPv4 table combines the IANA `/8` registry, the RIR delegated records
(legacy/transfer deviations) and `data/ipv4_overrides` (NIR and other hosts):

```sh
scripts/update-ip4-list.sh
```

`data/ip_del_recovered.h` remains a separate layer that is included first.
Private (`10/8`) and loopback (`127/8`) space is routed to ARIN, which answers
with an explanation; multicast and future-use `/8`s stay `UNKNOWN`. `0/8`
remains `UNKNOWN` as before.

## Emoji domains

Emoji are not valid IDNA2008 and the normal client (like the C original) passes
them through unchanged. Use `--emoji` for a conservative conversion:

```sh
whois --emoji 😉.to          # queries xn--n28h.to
whois --emoji 🍕.ws          # queries xn--vi8h.ws
whois --emoji Ⓜ️icrosoft.com # queries microsoft.com
```

IDNA/UTS-46 runs first, so compatibility emoji that map to text (`Ⓜ️`→`m`,
`ℹ️`→`i`, `™️`→`tm`, `🈁`→`ココ`) are not punycoded. Only labels that IDNA
rejects and that contain emoji code points are encoded with raw Punycode
(`🍕`→`xn--vi8h`). Variation selectors and ZWJ sequences are kept verbatim; if
a registry used a different sequence, pass the `xn--` form directly.

## Client identification

- WHOIS sends `-V rmoriz/0.3.1` to RIPE-like servers (overridable with
  `-V TAG`). RIPE treats an identifier without a comma as client information
  only; a comma would trigger proxy accounting and is deliberately not included.
- RDAP sends `Accept: application/rdap+json` and
  `User-Agent: whois-rmoriz/0.3.1 (+https://github.com/rmoriz/whois)`.

## Status

Port of whois 5.6.6. RDAP is available as an additional mode (`--rdap` is the
default as soon as a server is known; `--whois` forces WHOIS; the IANA bootstrap
is embedded). Per-TLD defaults live in `data/rdap_defaults` and currently hold
the `.ws` override. Details, the bootstrap query and limitations:
[docs/rdap.md](docs/rdap.md), `scripts/rdap-tlds.sh`.

## Acknowledgements

This project is a port of Debian's `whois`, originally written and maintained
by **Marco d'Itri**. Many thanks to him for his long-standing work on the
original client, its data lists and its translations.

> "In 1999 I wrote this Whois client from scratch because the alternatives
> were obsolete or bloated."
>
> — Marco d'Itri
