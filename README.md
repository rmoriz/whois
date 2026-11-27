# whois — Rust-Port von Debian whois 5.6.6

Ein verhaltensgleicher Rust-Nachbau des Debian-`whois`-Clients und von
`mkpasswd`. Ziel ist Byte-Gleichheit bei Ausgabe, Exit-Codes und
Server-Auswahl. RDAP ist als zusätzlicher Modus eingebaut.

## Bauen

Debian/Ubuntu:

```sh
apt install build-essential pkg-config libidn2-dev libcrypt-dev gettext
cargo build --release
```

macOS:

```sh
brew install libidn2 libxcrypt gettext pkg-config
cargo build --release
```

Ohne `libxcrypt` baut `mkpasswd` mit reinen Rust-Fallbacks: `auto` wird dann
zu SHA-512, und yescrypt/scrypt/sm3/nt stehen nicht zur Verfügung. Mit
`libxcrypt` entspricht die Methodenliste dem Debian-Build.

## Testen

```sh
cargo test
cargo fmt --check
cargo clippy --all-targets -- -D warnings
```

Die Golden-Tests vergleichen gegen den C-Referenzbuild:

```sh
scripts/build-reference.sh --container        # Debian, byte-genau
WHOIS_REF_DIR=$PWD/tests/tmp/ref cargo test --test fidelity
```

Lokal auf macOS:

```sh
scripts/build-reference.sh
WHOIS_REF_DIR=$PWD/tests/tmp/ref cargo test --test fidelity
```

Die Locale- und mkpasswd-Golden-Tests sind zusätzlich über
`WHOIS_REF_LOCALES=1` und `WHOIS_REF_MKPASSWD=1` freigeschaltet und nur im
Debian-Container sinnvoll.

## Installieren

```sh
make install PREFIX=/usr DESTDIR=/tmp/stage
```

Installiert `whois`, `mkpasswd`, die Manpages (`whois.1`, `whois.conf.5`,
`mkpasswd.1`), die `.mo`-Kataloge und die Bash-Completions.
`CONFIG_FILE` (Default `/etc/whois.conf`), `LOCALEDIR` und `BASHCOMPDIR`
sind überschreibbar.

## Struktur

- `data/` — unveränderte Upstream-Listen, aus denen `build.rs` die Tabellen
  erzeugt
- `po/` — unveränderte Übersetzungen; werden in das Binary eingebettet
- `reference/` — C-Referenz (gitignored)
- `src/whois/` — Client, Query-Logik, Protokoll-Handling
- `src/mkpasswd/` — Methoden, Salt-Bau, CLI
- `tests/fidelity.rs` — Golden-Harness

## Client-Identifikation

- WHOIS sendet an RIPE-artige Server `-V rmoriz/0.1.0` (überschreibbar mit
  `-V TAG`). RIPE wertet eine Kennung ohne Komma nur als Client-Info; ein
  Komma würde Proxy-Accounting auslösen und ist hier bewusst nicht enthalten.
- RDAP sendet `Accept: application/rdap+json` und
  `User-Agent: whois-rmoriz/0.1.0 (+https://github.com/rmoriz/whois)`.

## Status

Port von whois 5.6.6. RDAP ist als zusätzlicher Modus verfügbar
(`whois --rdap example.de`, `--whois` erzwingt WHOIS; der IANA-Bootstrap ist
eingebettet). Per-TLD-Defaults
stehen in `data/rdap_defaults` und sind standardmäßig leer. Details,
Bootstrap-Abfrage und Grenzen: [docs/rdap.md](docs/rdap.md),
`scripts/rdap-tlds.sh`.
