# Rust-Port von Debian `whois` 5.6.6 — Implementierungsplan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ein byte-genau verhaltensgleicher Rust-Nachbau von `whois` und `mkpasswd` 5.6.6, inklusive Datenlisten, Übersetzungen, Manpages und Completions.

**Architecture:** Ein Cargo-Paket mit Library und zwei Binaries. Reine Logik (Tabellen, Parser, Mathe, Zustandsmaschinen) lebt in testbaren Modulen; die C-nahen Systemgrenzen (getopt, iconv, libidn2, libxcrypt, POSIX-Regex, Sockets, Signale) laufen über dünne FFI-Wrapper. Daten und Kataloge werden aus den unveränderten Originaldateien generiert bzw. eingebettet. Query-, Server- und Portpfade arbeiten mit Bytes, nicht mit `String`, damit Nicht-UTF-8-Eingaben exakt wie im C-Client behandelt werden.

**Tech Stack:** Rust 2021 (MSRV 1.75), `libc`, `idna`, `pwhash`, `getrandom`; optionale Systembibliotheken `libidn2`, `libxcrypt`, `iconv`, POSIX `regcomp`. Keine Async-Runtime, kein CLI-Framework.

**Spec:** `docs/superpowers/specs/2026-11-27-whois-rust-port-design.md`

## Global Constraints

- Lizenz GPL-2.0-or-later; jede neue Quelldatei beginnt mit `// SPDX-License-Identifier: GPL-2.0-or-later`.
- Nur Unix (`#[cfg(unix)]` wo nötig). Linux/Debian ist die kanonische Referenz, macOS muss bauen und laufen.
- Query, Server, Port, Antwortzeilen, Salt: `&[u8]`/`Vec<u8>`. `String` nur für Tabellenwerte, Übersetzungen, Fehlermeldungen und Dateipfade. Kein `to_string_lossy()` auf Nutzereingaben.
- Ausgabe: jeder Pfad schreibt genau die Bytes des Originals; stdout wird nicht zusätzlich gepuffert; Exit-Codes 0/1/2 wie im C-Code; Fehlermeldungen auf stderr.
- `data/`, `po/`, `man/`, `completions/` sind Kopien aus `reference/` und werden inhaltlich nicht verändert.
- Kanonische Referenz ist der Debian-Build: `make CONFIG_FILE=<testpfad> HAVE_ICONV=1` plus gestagte `po/`-Kataloge, byte-genau verglichen im Debian-Container.
- Keine Panics auf Nutzereingaben. `unwrap`/`expect` nur in Tests und nach erwiesenen Invarianten.
- Systembibliotheken werden in `build.rs` per `pkg-config` erkannt und als `cargo:rustc-cfg` gesetzt; fehlen sie, greifen die Pure-Rust-Fallbacks.
- Alle Tests laufen mit `cargo test`; Golden-Tests zusätzlich über `WHOIS_REF_DIR=<pfad>`.

## Review Focus

Diese fünf Eingabeklassen sind laut Spezifikation leicht zu übersehen und werden in den genannten Tasks mit Tests festgenagelt:

1. **Nicht-UTF-8-Queries** (z. B. Latin-1-Domain `b"m\xfcnchen.de"`): dürfen nirgends durch `String` verloren gehen — Task 4/5 und Task 15.
2. **Zeilen über 1999 Byte und reine `\r`-Zeilenenden**: `fgets(buf, 2000)`-Chunking und Abschneiden am ersten `\r`/`\n` — Task 10 und Task 15.
3. **Referral-Zustand über rekursive Queries** und Selbst-Referral-Schleifen: statischer FSM-Zustand bleibt prozessweit, `found` pro Query — Task 8 und Task 12.
4. **`mkpasswd`-Salt-/Rounds-Randfälle**: `$6$rounds=…`, bcrypt-Log2, direkter `$…$`-Prefix, ungültige Länge/Zeichen — Task 13.
5. **Locale-Verhalten**: `LANG=C`, `de_DE.UTF-8`, fuzzy/obsolete Katalog-Einträge, Pluralformen — Task 1 und Task 15.

## Dateistruktur

```
Cargo.toml
build.rs
Makefile
README.md
.gitignore
data/                      # Kopien: *.list, ip_del_recovered.h, debian-changelog
po/                        # Kopien der 16 .po-Dateien
man/                       # whois.1, whois.conf.5, mkpasswd.1
completions/               # whois.bash, mkpasswd.bash
src/lib.rs
src/version.rs             # generiert
src/getopt.rs
src/error.rs
src/printf.rs
src/i18n.rs
src/idn.rs
src/crypt.rs
src/whois/mod.rs
src/whois/tables.rs        # generiert
src/whois/target.rs
src/whois/text.rs
src/whois/ipmath.rs
src/whois/normalize.rs
src/whois/guess.rs
src/whois/hide.rs
src/whois/referral.rs
src/whois/recode.rs
src/whois/queryformat.rs
src/whois/net.rs
src/whois/config.rs
src/whois/cli.rs
src/whois/query.rs
src/whois/session.rs
src/mkpasswd/mod.rs
src/mkpasswd/methods.rs
src/mkpasswd/cli.rs
src/bin/whois.rs
src/bin/mkpasswd.rs
tests/i18n.rs
tests/getopt.rs
tests/tables.rs
tests/text_ipmath.rs
tests/normalize.rs
tests/guess.rs
tests/hide.rs
tests/referral.rs
tests/queryformat.rs
tests/net.rs
tests/config.rs
tests/whois_cli.rs
tests/mkpasswd_core.rs
tests/mkpasswd_cli.rs
tests/fidelity.rs
tests/support/fake_server.rs
scripts/build-reference.sh
```

---

### Task 1: Gerüst, Version, i18n, printf, Fehlerroutinen

**Files:**
- Create: `Cargo.toml`, `.gitignore`, `build.rs`, `src/lib.rs`, `src/error.rs`, `src/printf.rs`, `src/i18n.rs`, `src/bin/whois.rs`, `src/bin/mkpasswd.rs`
- Copy: `reference/debian/changelog` → `data/debian-changelog`; `reference/po/*.po` → `po/`
- Test: `tests/i18n.rs` (neu)

**Interfaces:**
- Produces: `whois::VERSION: &str`, `whois::IDSTRING: &str`
- Produces: `whois::i18n::set_locale()`, `whois::i18n::gettext(&str) -> Cow<'static, str>`, `whois::i18n::ngettext(&str, &str, u64) -> Cow<'static, str>`
- Produces (testbar, ohne Env-Mutation): `whois::i18n::gettext_for(lang: &str, msgid: &str) -> Cow<'static, str>`, `whois::i18n::ngettext_for(lang: &str, singular: &str, plural: &str, n: u64) -> Cow<'static, str>`
- Produces: `whois::i18n::codeset() -> String` (`nl_langinfo(CODESET)`, nach `set_locale`)
- Produces: `whois::printf::Arg<'a> { Str(&'a str), Int(i64), UInt(u64), Char(char) }`, `whois::printf::format(fmt: &str, args: &[Arg]) -> String`
- Produces: `whois::error::err_quit(msg: &str) -> !`, `whois::error::err_sys(prefix: &str) -> !`

- [ ] **Step 1: Projekt anlegen und Referenzdaten kopieren**

```bash
git init
mkdir -p data po man completions src/bin src/whois src/mkpasswd tests/support scripts
cp reference/debian/changelog data/debian-changelog
cp reference/po/*.po po/
```

`.gitignore`: `/target`, `/reference`, `tests/tmp`, `*.mo`.

`Cargo.toml`: Paket `whois`, `edition = "2021"`, `rust-version = "1.75"`, `license = "GPL-2.0-or-later"`, Dependencies `libc = "0.2"`, `idna = "1"`, `pwhash = "1"`, `getrandom = "0.4"`, `[lib] name = "whois"`, `[[bin]] name = "whois" path = "src/bin/whois.rs"`, `[[bin]] name = "mkpasswd" path = "src/bin/mkpasswd.rs"`.

- [ ] **Step 2: Fehlschlagende Tests für Version, i18n und printf schreiben**

```rust
// tests/i18n.rs
use whois::printf::{format, Arg};

#[test] fn version_from_changelog() {
    assert_eq!(whois::VERSION, "5.6.6");
    assert_eq!(whois::IDSTRING, "Md5.6.6");
}
#[test] fn german_catalog_lookup() {
    assert_eq!(whois::i18n::gettext_for("de", "Using server %s.\n"), "Server %s wird benutzt.\n");
}
#[test] fn plural_german() {
    let s = whois::i18n::ngettext_for("de", "Wrong salt length: %d byte when %d expected.\n",
                                      "Wrong salt length: %d bytes when %d expected.\n", 2);
    assert!(s.starts_with("Falsche Salt-Länge"));
}
#[test] fn c_locale_is_english() {
    assert_eq!(whois::i18n::gettext_for("C", "Using server %s.\n"), "Using server %s.\n");
}
#[test] fn printf_subset() {
    assert_eq!(format("%s: %d (%c) %%", &[Arg::Str("x"), Arg::Int(-2), Arg::Char('z')]), "x: -2 (z) %");
}
```

- [ ] **Step 3: Tests laufen lassen, Fehlschlag bestätigen**

Run: `cargo test --test i18n`
Expected: FAIL, weil `whois::VERSION`, `printf` und `i18n` fehlen.

- [ ] **Step 4: `build.rs` implementieren**

`build.rs` liest `data/debian-changelog`, wendet dieselbe Regex wie `reference/make_version_h.pl` an (`^whois\s+\(([^)]+)\)\s+\S+`, danach Entfernen von `build\d+`, `ubuntu\d+`, `~\S+`, `\+\S+` am Ende) und schreibt `OUT_DIR/version.rs` mit `pub const VERSION: &str` und `pub const IDSTRING: &str` (`Md` + Version). Zusätzlich erzeugt es `OUT_DIR/catalogs.rs` mit `pub static CATALOGS: &[(&str, &str)]` aus allen `po/*.po` (`include_str!` mit absolutem Pfad; Sprachcode = Dateistamm ohne `.po`, `pt_BR` bleibt `pt_BR`). Außerdem setzt es `cargo:rustc-env=CONFIG_FILE` auf `/etc/whois.conf`, falls nicht gesetzt, und erkennt per `pkg-config --exists libidn2` / `libxcrypt` die Cfgs `have_libidn2`, `have_libxcrypt`.

- [ ] **Step 5: `printf`, `i18n`, `error` implementieren**

`printf::format` unterstützt in Reihenfolge `%s`, `%d`, `%c`, `%%`; jeder andere Platzhalter bleibt unverändert. `i18n` parst `.po`-Dateien beim ersten Zugriff (`OnceLock`), ignoriert `#~`-Zeilen und `#, fuzzy`-Einträge, versteht `msgid`/`msgstr`/`msgstr[n]` mit mehrzeiligen Strings und wertet `Plural-Forms` (`nplurals`/`plural`) mit einem kleinen Ausdrucksparser aus (`n`, Klammern, `? :`, `||`, `&&`, `==`, `!=`, `<`, `>`, `<=`, `>=`, `%`, `+`, `-`, `*`, `/`). Sprachauswahl wie gettext: `LANGUAGE` (Doppelpunktliste), sonst `LC_ALL`, `LC_MESSAGES`, `LANG`; `C`/`POSIX` und leere Werte → Englisch; Normalisierung `de_DE.UTF-8@x` → `de_DE` → `de`. `set_locale()` ruft `libc::setlocale(LC_ALL, "")`.

`error::err_quit` schreibt `msg` + `\n` auf stderr und beendet mit 2. `err_sys` schreibt `prefix: <strerror(errno)>\n` und beendet mit 2.

- [ ] **Step 6: Tests laufen lassen**

Run: `cargo test --test i18n`
Expected: PASS. Danach `cargo build` und prüfen, dass beide Binaries mit `--version`-Stub bauen (der Stub darf noch nichts ausgeben).

- [ ] **Step 7: Commit**

```bash
git add Cargo.toml .gitignore build.rs data po src tests
git commit -m "chore: scaffold Rust port with generated version and gettext catalogs"
```

---

### Task 2: `getopt_long`-Wrapper und Env-Merge

**Files:**
- Create: `src/getopt.rs`, `tests/getopt.rs`
- Modify: `src/lib.rs`

**Interfaces:**
- Produces: `whois::getopt::HasArg { No, Required, Optional }`
- Produces: `whois::getopt::OptDef { name: &'static str, has_arg: HasArg, val: i32 }`
- Produces: `whois::getopt::ParsedOpt { code: i32, arg: Option<std::ffi::OsString>, long_name: Option<&'static str> }`
- Produces: `whois::getopt::parse(argv: Vec<OsString>, optstring: &str, longopts: &'static [OptDef]) -> (Vec<ParsedOpt>, Vec<OsString>)`
- Produces: `whois::getopt::merge_args(env: Option<&OsStr>, argv: Vec<OsString>) -> Vec<OsString>`

- [ ] **Step 1: Fehlschlagende Tests schreiben**

```rust
// tests/getopt.rs
use std::ffi::{OsStr, OsString};
use whois::getopt::*;
const LONG: &[OptDef] = &[
    OptDef { name: "verbose", has_arg: HasArg::No, val: 2 },
    OptDef { name: "server", has_arg: HasArg::Required, val: 'h' as i32 },
    OptDef { name: "version", has_arg: HasArg::No, val: 1 },
];

fn os(v: &[&str]) -> Vec<OsString> { v.iter().map(OsString::from).collect() }

#[test] fn short_and_long_with_argument() {
    let (opts, rest) = parse(os(&["whois", "-h", "example.net", "--verbose", "foo"]), "h:v", LONG);
    assert_eq!(opts[0].code, 'h' as i32); assert_eq!(opts[1].code, 2);
    assert_eq!(rest, os(&["foo"]));
}
#[test] fn long_equals_and_abbreviation() {
    let (opts, _) = parse(os(&["whois", "--server=whois.example", "--verb"]), "h:v", LONG);
    assert_eq!(opts[0].arg.unwrap(), "whois.example");
    assert_eq!(opts[1].long_name, Some("verbose"));
}
#[test] fn permutation_and_double_dash() {
    let (opts, rest) = parse(os(&["whois", "foo", "--", "--verbose"]), "h:v", LONG);
    assert!(opts.is_empty()); assert_eq!(rest, os(&["foo", "--verbose"]));
}
#[test] fn env_is_split_on_spaces_only() {
    let merged = merge_args(Some(OsStr::new(" -H  --verbose ")), os(&["whois", "x"]));
    assert_eq!(merged, os(&["whois", "-H", "--verbose", "x"]));
}
```

- [ ] **Step 2: Test laufen lassen, Fehlschlag bestätigen**

Run: `cargo test --test getopt`
Expected: FAIL, Modul fehlt.

- [ ] **Step 3: Implementieren**

`parse` baut aus den `OsString`s ein `Vec<CString>` (Unix-Bytes über `OsStrExt`), ruft `libc::getopt_long` mit `optstring` und einem aus `longopts` gebauten `Vec<libc::option>`, liest `optarg`/`optind` und gibt die Optionsliste plus die übrig gebliebenen Argumente zurück. `long_name` wird über `longindex` auf den Namen abgebildet (für die Codes 10/11/12 nötig). Fehler meldet libc selbst (`opterr` bleibt 1); der Code `'?'` wird wie im C-Code weitergereicht. `merge_args` splittet den Env-String an einzelnen Leerzeichen (mehrfache Leerzeichen überspringen, keine Quotes) und stellt ihn vor `argv`.

- [ ] **Step 4: Tests laufen lassen**

Run: `cargo test --test getopt`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/getopt.rs src/lib.rs tests/getopt.rs
git commit -m "feat: add libc getopt_long wrapper and option merging"
```

---

### Task 3: Datentabellen und Server-Ziele

**Files:**
- Copy: `reference/tld_serv_list`, `ip_del_list`, `ip_del_recovered.h`, `ip6_del_list`, `as_del_list`, `new_gtlds_list`, `nic_handles_list`, `servers_charset_list` → `data/`
- Modify: `build.rs`
- Create: `src/whois/mod.rs`, `src/whois/target.rs`
- Test: `tests/tables.rs`

**Interfaces:**
- Produces: `whois::whois::target::ServerTarget { Host(&'static str), Verisign(&'static str), Recursive(&'static str), Web(&'static str), NoServer, UnknownObject, UnknownAllocation, SixToFour, Teredo, InAddrArpa, Ip6Arpa, Iana, Default }` — `#[derive(Debug, Clone, Copy, PartialEq, Eq)]`
- Produces: `target::tld_serv() -> &'static [(&'static str, ServerTarget)]`
- Produces: `target::ipv4_assign() -> &'static [(u32, u32, ServerTarget)]` (net, mask)
- Produces: `target::ipv6_assign() -> &'static [(u32, u8, ServerTarget)]` (net, masklen)
- Produces: `target::asn_assign() -> &'static [(u32, u32, ServerTarget)]` (first, last)
- Produces: `target::new_gtlds() -> &'static [&'static str]`
- Produces: `target::nic_handles_pre() -> &'static [(&'static str, &'static str)]`
- Produces: `target::nic_handles_post() -> &'static [(&'static str, &'static str)]`
- Produces: `target::servers_charset() -> &'static [CharsetSpec]`, `CharsetSpec { name: &'static str, charset: &'static str, options: Option<&'static str> }`

- [ ] **Step 1: Fehlschlagende Tests schreiben**

```rust
// tests/tables.rs
use whois::whois::target::*;
#[test] fn tld_order_and_specials() {
    let t = tld_serv();
    assert_eq!(t.len(), 403);
    assert_eq!(t[0].0, ".br.com");
    assert!(matches!(t.iter().find(|(d, _)| *d == ".com").unwrap().1, ServerTarget::Verisign(_)));
    assert!(matches!(t.iter().find(|(d, _)| *d == ".az").unwrap().1, ServerTarget::Web(_)));
}
#[test] fn ipv4_and_asn_entries() {
    let zero = ipv4_assign().iter().find(|(n, m, _)| *n == 0 && *m == 0xFF00_0000).unwrap();
    assert!(matches!(zero.2, ServerTarget::UnknownObject));
    assert!(ipv4_assign().first().unwrap().0 > 0); // recovered-Netze stehen zuerst
    assert!(asn_assign().windows(2).all(|w| w[0].1 <= w[1].1));
}
#[test] fn generated_lists_are_complete() {
    assert_eq!(new_gtlds().len(), 1104);
    assert_eq!(servers_charset().len(), 74);
    assert_eq!(nic_handles_pre().len(), 11);
    assert_eq!(nic_handles_post().len(), 25);
}
```

- [ ] **Step 2: Test laufen lassen, Fehlschlag bestätigen**

Run: `cargo test --test tables`
Expected: FAIL, Modul fehlt.

- [ ] **Step 3: Generator in `build.rs` implementieren**

Die Logik spiegelt die Perl-Skripte in `reference/` exakt:

- `tld_serv_list`: `#`-Kommentare, Blanks trimmen, Zeilen mit `.` + Name + Server; `WEB`/`W` → `Web`, `VERISIGN` → `Verisign`, `NONE` → `NoServer`, `RECURSIVE` → `Recursive`, `ARPA` → `InAddrArpa`, `IP6` → `Ip6Arpa`; die Hosts `whois.flexireg.net` und `whois.nixiregistry.in` werden zu `Recursive`. Reihenfolge bleibt.
- `ip_del_recovered.h`: Einträge der Form `{ <net>UL, <mask>UL, "<serv>" }` parsen und **vor** `ip_del_list` einsortieren (wie `data.h`); `UNKNOWN` → `UnknownObject`, `UNALLOCATED` → `UnknownAllocation`, Hosts ohne Punkt → `whois.<host>.net`.
- `ip6_del_list`: `hhhh:hhhh::/len serv`; `6to4`/`teredo`/`UNALLOCATED` als Varianten.
- `as_del_list`: beide Formen (`a.b c.d serv` und `first last serv`).
- `new_gtlds_list`, `nic_handles_list` (post), `servers_charset_list` (2–3 Spalten).
- `nic_handles_pre` ist die im C-Code hartkodierte Liste (`net-`, `netblk-`, `poem-`, `form-`, `pgpkey-`, `denic-`, `as-`, `rs-`, `rtrs-`, `fltr-`, `prng-`).
- Generierte Datei: `OUT_DIR/tables.rs`; `src/whois/tables.rs` enthält nur `include!(concat!(env!("OUT_DIR"), "/tables.rs"));`.

- [ ] **Step 4: Tests laufen lassen**

Run: `cargo test --test tables`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add build.rs data src/whois tests/tables.rs
git commit -m "feat: generate whois server tables from upstream lists"
```

---

### Task 4: Textprädikate und IP-Mathematik

**Files:**
- Create: `src/whois/text.rs`, `src/whois/ipmath.rs`
- Test: `tests/text_ipmath.rs`

**Interfaces:**
- Produces: `text::is_asn(s: &[u8], allow_space: bool, suffix_separators: Option<&[u8]>) -> bool`
- Produces: `text::in_domain(dom: &[u8], tld: &str) -> bool`
- Produces: `text::endstrcaseeq(dom: &[u8], tld: &str) -> bool`
- Produces: `ipmath::myinet_aton(s: &[u8]) -> u32` (0 = ungültig, wie C)
- Produces: `ipmath::convert_6to4(s: &[u8]) -> Vec<u8>`
- Produces: `ipmath::convert_teredo(s: &[u8]) -> Vec<u8>`
- Produces: `ipmath::convert_inaddr(s: &[u8]) -> Vec<u8>`
- Produces: `ipmath::convert_in6arpa(s: &[u8]) -> Vec<u8>`

- [ ] **Step 1: Fehlschlagende Tests mit den C-Randfällen schreiben**

```rust
// tests/text_ipmath.rs
use whois::whois::{text::*, ipmath::*};
#[test] fn asn_forms() {
    assert!(is_asn(b"AS123", true, None));
    assert!(is_asn(b"as 123", true, None));
    assert!(is_asn(b"AS1:", false, Some(&b":"[..]")));
    assert!(!is_asn(b"AS", true, None));
    assert!(!is_asn(b"AS1234567", true, None));
}
#[test] fn domain_suffixes() {
    assert!(in_domain(b"example.de", "de"));
    assert!(!in_domain(b".de", "de"));
    assert!(!in_domain(b"de", "de"));
    assert!(endstrcaseeq(b"Example.DE", "de"));
}
#[test] fn ipv4_scanning_matches_sscanf() {
    assert_eq!(myinet_aton(b"1.2.3.4"), 0x01020304);
    assert_eq!(myinet_aton(b"1.2.3.4/24"), 0x01020304);
    assert_eq!(myinet_aton(b"1.2.3.4x"), 0);
    assert_eq!(myinet_aton(b"0.0.0.0"), 0);
    assert_eq!(myinet_aton(b"256.1.1.1"), 0);
}
#[test] fn ipv6_conversions() {
    assert_eq!(convert_6to4(b"2002:0102:0304::1"), b"1.2.3.4".to_vec());
    assert_eq!(convert_6to4(b"2002:102:304::"), b"1.2.3.4".to_vec());
    assert_eq!(convert_6to4(b"2002:zz"), b"0.0.0.0".to_vec());
    assert_eq!(convert_teredo(b"2001:0:4136:e378:8000:63bf:3fff:fdd2"), b"192.0.2.45".to_vec());
    assert_eq!(convert_inaddr(b"1.2.3.in-addr.arpa"), b"3.2.1.0".to_vec());
    assert_eq!(convert_in6arpa(b"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"),
               b"2001:0db8:0000:0000:0000:0000:0000:0001".to_vec());
}
```

- [ ] **Step 2: Test laufen lassen, Fehlschlag bestätigen**

Run: `cargo test --test text_ipmath`
Expected: FAIL.

- [ ] **Step 3: Implementieren**

`myinet_aton`, `convert_6to4` und `convert_teredo` brauchen `sscanf`-Semantik (`%lu`, `%x` akzeptieren führende Blanks und optionales Vorzeichen, stoppen am ersten nicht passenden Zeichen; `%c` liest genau ein Byte). Kleine Scanner in `ipmath.rs` implementieren, keine `str::parse`-Kurzschlüsse. `in_domain`/`endstrcaseeq` arbeiten byteweise mit ASCII-Case-Folding. `convert_inaddr` und `convert_in6arpa` folgen den C-Schleifen inklusive der Abbruchbedingungen.

- [ ] **Step 4: Tests laufen lassen**

Run: `cargo test --test text_ipmath`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/whois/text.rs src/whois/ipmath.rs tests/text_ipmath.rs
git commit -m "feat: port whois text predicates and IP conversions"
```

---

### Task 5: Query-Normalisierung, IDN und Server-/Port-Split

**Files:**
- Create: `src/idn.rs`, `src/whois/normalize.rs`
- Test: `tests/normalize.rs`

**Interfaces:**
- Produces: `idn::to_ascii(domain: &[u8]) -> Option<Vec<u8>>`
- Produces: `normalize::normalize_domain(dom: &[u8]) -> Vec<u8>`
- Produces: `normalize::split_server_port(input: &[u8]) -> (Vec<u8>, Option<Vec<u8>>)`

- [ ] **Step 1: Fehlschlagende Tests schreiben**

```rust
// tests/normalize.rs
use whois::whois::normalize::*;
#[test] fn trims_trailing_dots_and_blanks() {
    assert_eq!(normalize_domain(b"example.de. \t"), b"example.de".to_vec());
}
#[test] fn idn_on_last_token_only() {
    whois::i18n::set_locale();
    if !whois::i18n::codeset().eq_ignore_ascii_case("utf-8") {
        return; // C nutzt idn2_lookup_ul: ohne UTF-8-Locale keine Konvertierung
    }
    assert_eq!(normalize_domain("domain münchen.de".as_bytes()), b"domain xn--mnchen-3ya.de".to_vec());
}
#[test] fn leading_bang_skips_idn() {
    assert_eq!(normalize_domain("!AS-FOO".as_bytes()), b"!AS-FOO".to_vec());
}
#[test] fn invalid_utf8_is_preserved() {
    whois::i18n::set_locale();
    if !whois::i18n::codeset().eq_ignore_ascii_case("utf-8") {
        return; // in Latin-1-Locales sind diese Bytes gültig und werden konvertiert
    }
    assert_eq!(normalize_domain(b"m\xfcnchen.de"), b"m\xfcnchen.de".to_vec());
}
#[test] fn server_port_split() {
    assert_eq!(split_server_port(b"[::1]:43"), (b"::1".to_vec(), Some(b"43".to_vec())));
    assert_eq!(split_server_port(b"::1"), (b"::1".to_vec(), None));
    assert_eq!(split_server_port(b"WHOIS.Example:43"), (b"whois.example".to_vec(), Some(b"43".to_vec())));
}
```

- [ ] **Step 2: Test laufen lassen, Fehlschlag bestätigen**

Run: `cargo test --test normalize`
Expected: FAIL.

- [ ] **Step 3: Implementieren**

`idn::to_ascii` nutzt bei `cfg(have_libidn2)` `idn2_lookup_ul` mit `IDN2_NONTRANSITIONAL` per FFI (Eingabe als `CString` aus den Rohbytes, Ergebnis kopieren und `idn2_free`), sonst das `idna`-Crate (`domain_to_ascii`). `normalize_domain` trimmt nur abschließende `.`/Leerzeichen/Tabs, überspringt IDN bei führendem `!`, findet das letzte Leerzeichen-getrennte Token und setzt bei Erfolg das konvertierte Token wieder zusammen; bei Fehler bleibt die Eingabe unverändert. `split_server_port` folgt den drei C-Zweigen (`[v6]:port`, v6 ohne Klammern, v4:port) und lowercased den Host byteweise.

- [ ] **Step 4: Tests laufen lassen**

Run: `cargo test --test normalize`
Expected: PASS (IDN-Test läuft in beiden Backends).

- [ ] **Step 5: Commit**

```bash
git add src/idn.rs src/whois/normalize.rs tests/normalize.rs
git commit -m "feat: normalize domains and split server ports"
```

---

### Task 6: Server-Auswahl (`guess_server`)

**Files:**
- Create: `src/whois/guess.rs`
- Test: `tests/guess.rs`

**Interfaces:**
- Consumes: `target::*`, `text::*`, `ipmath::*`
- Produces: `guess::guess_server(s: &[u8]) -> ServerTarget`
- Produces: `guess::is_new_gtld(s: &[u8]) -> Option<&'static str>`
- Produces: `guess::whereas(asn: u32) -> ServerTarget`

- [ ] **Step 1: Fehlschlagende Tests schreiben**

```rust
// tests/guess.rs
use whois::whois::{guess::*, target::ServerTarget};
#[test] fn domains_use_tld_table() {
    assert_eq!(guess_server(b"example.de"), ServerTarget::Host("whois.denic.de"));
    assert!(matches!(guess_server(b"example.com"), ServerTarget::Verisign(_)));
}
#[test] fn tld_alone_asks_iana() {
    assert_eq!(guess_server(b"xyz"), ServerTarget::Iana);       // new gTLD ohne Punkt
    assert_eq!(guess_server(b"de"), ServerTarget::UnknownObject); // C vergleicht "de" gegen ".de"
}
#[test] fn ipv4_asn_email() {
    assert_eq!(guess_server(b"1.2.3.4"), ServerTarget::Host("whois.apnic.net"));
    assert_eq!(guess_server(b"AS248"), ServerTarget::Host("whois.ripe.net"));
    assert_eq!(guess_server(b"foo@example.net"), ServerTarget::UnknownObject);
}
#[test] fn rpsl_ipv6_and_unknown() {
    assert_eq!(guess_server(b"AS1:"), ServerTarget::UnknownAllocation);
    assert_eq!(guess_server(b"2001:600::1"), ServerTarget::Host("whois.ripe.net"));
    assert_eq!(guess_server(b"unknown-object"), ServerTarget::Default);
}
#[test] fn new_gtld_uses_nic_host() {
    assert_eq!(guess_server(b"example.xyz"), ServerTarget::Host("whois.nic.xyz"));
}
```

- [ ] **Step 2: Test laufen lassen, Fehlschlag bestätigen**

Run: `cargo test --test guess`
Expected: FAIL.

- [ ] **Step 3: Implementieren**

Reihenfolge exakt wie `guess_server` in `whois.c`: IPv6/`:` (inkl. `is_asn(..., ":")` und RPSL) → E-Mail → TLD/new-gTLD ohne Punkt → ohne `.` und `-` ASN/`!`-Handle/UnknownObject → IPv4 → TLD-Tabelle (`in_domain`) → new gTLD (`whois.nic.<tld>`) → ohne Punkt: NIC-Handle-Präfixe, dann Suffixe, sonst `Default` → sonst `UnknownObject`. `v6net` wird wie im C-Code aus den ersten beiden 16-Bit-Gruppen gebildet; die Maskenprüfung ist `(net & (!0u32 << (32 - masklen))) == entry.net`.

- [ ] **Step 4: Tests laufen lassen**

Run: `cargo test --test guess`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/whois/guess.rs tests/guess.rs
git commit -m "feat: port server guessing logic"
```

---

### Task 7: Disclaimer-Filter

**Files:**
- Create: `src/whois/hide.rs`
- Test: `tests/hide.rs`

**Interfaces:**
- Produces: `hide::DisclaimerFilter::new(enabled: bool) -> Self`
- Produces: `hide::DisclaimerFilter::hide_line(&mut self, line: &[u8]) -> bool`
- Produces: `hide::DisclaimerFilter::verified(&self) -> bool` (false entspricht „Catastrophic error“)

- [ ] **Step 1: Fehlschlagende Tests schreiben**

```rust
// tests/hide.rs
use whois::whois::hide::DisclaimerFilter;
#[test] fn hides_until_blank_line() {
    let mut f = DisclaimerFilter::new(true);
    assert!(f.hide_line(b"# Welcome to the OVH WHOIS Server"));
    assert!(f.hide_line(b"more"));
    assert!(!f.hide_line(b""));
    assert!(f.verified());
}
#[test] fn disabled_passes_everything() {
    let mut f = DisclaimerFilter::new(false);
    assert!(!f.hide_line(b"It is not authorized to use this data"));
}
#[test] fn to_the_end_variant() {
    let mut f = DisclaimerFilter::new(true);
    assert!(f.hide_line(b"The data in Networksolutions.com's WHOIS database"));
    assert!(f.hide_line(b"anything"));
    assert!(f.verified());
}
#[test] fn changed_disclaimer_is_catastrophic() {
    let mut f = DisclaimerFilter::new(true);
    assert!(f.hide_line(b"Corporation Service Company(c) (CSC)  The Trusted Partner"));
    assert!(f.hide_line(b"anything"));
    assert!(!f.verified());
}
```

- [ ] **Step 2: Test laufen lassen, Fehlschlag bestätigen**

Run: `cargo test --test hide`
Expected: FAIL.

- [ ] **Step 3: Implementieren**

`hide_strings` aus `data.h` als `&[(&str, Option<&str>)]` übernehmen (Paare: Startzeile, Endzeile; `None` = bis zum Ende). Zustand als Enum `Disabled | NotStarted | Hiding(usize) | ToTheEnd`. `hide_line` vergleicht Start-/Endzeilen byteweise mit `starts_with` (kein Case-Folding, wie `strncmp`); bei `Some("")` beendet die nächste Leerzeile (`\n`, `\r` oder leer) den Filter, wobei die Leerzeile nicht versteckt wird. `verified()` ist false, wenn am Ende `Hiding(_)` übrig ist.

- [ ] **Step 4: Tests laufen lassen**

Run: `cargo test --test hide`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/whois/hide.rs tests/hide.rs
git commit -m "feat: port disclaimer filtering state machine"
```

---

### Task 8: Referral-Erkennung

**Files:**
- Create: `src/whois/referral.rs`
- Test: `tests/referral.rs`

**Interfaces:**
- Produces: `referral::HandlerKind { Apnic, Arin, Iana, Verisign, Recursive }`
- Produces: `referral::handler_for_host(host: &[u8]) -> Option<HandlerKind>`
- Produces: `referral::ReferralTracker::new() -> Self` (prozessweiter FSM-Zustand)
- Produces: `referral::ReferralTracker::scan(&mut self, kind: Option<HandlerKind>) -> ReferralScan<'_>`
- Produces: `ReferralScan::feed(&mut self, line: &[u8])`, `ReferralScan::finish(self, server: &[u8]) -> Option<Vec<u8>>`

- [ ] **Step 1: Fehlschlagende Tests schreiben**

```rust
// tests/referral.rs
use whois::whois::referral::*;
#[test] fn arin_last_referral_wins() {
    let mut t = ReferralTracker::new();
    let mut s = t.scan(Some(HandlerKind::Arin));
    s.feed(b"ReferralServer: whois://whois.ripe.net");
    s.feed(b"ReferralServer: rwhois://rwhois.example:4321/");
    assert_eq!(s.finish(b"whois.arin.net").unwrap(), b"rwhois.example:4321");
}
#[test] fn iana_first_refer_wins() {
    let mut t = ReferralTracker::new();
    let mut s = t.scan(Some(HandlerKind::Iana));
    s.feed(b"refer:        whois.apnic.net");
    s.feed(b"refer:        whois.ripe.net");
    assert_eq!(s.finish(b"whois.iana.org").unwrap(), b"whois.apnic.net");
}
#[test] fn recursive_ignores_first_domain_name_block() {
    let mut t = ReferralTracker::new();
    let mut s = t.scan(Some(HandlerKind::Recursive));
    s.feed(b"Domain Name: EXAMPLE.COM");
    s.feed(b"Registrar WHOIS Server: whois.example-registrar.com");
    assert_eq!(s.finish(b"whois.verisign-grs.com").unwrap(), b"whois.example-registrar.com");
}
#[test] fn self_referral_is_suppressed() {
    let mut t = ReferralTracker::new();
    let mut s = t.scan(Some(HandlerKind::Iana));
    s.feed(b"refer: whois.iana.org");
    assert!(s.finish(b"whois.iana.org").is_none());
}
```

- [ ] **Step 2: Test laufen lassen, Fehlschlag bestätigen**

Run: `cargo test --test referral`
Expected: FAIL.

- [ ] **Step 3: Implementieren**

Fünf Handler aus `whois.c` portieren. `handler_for_host`: exakte Hosts `whois.apnic.net`, `whois.arin.net`, `whois.iana.org`; `Verisign`/`Recursive` kommen aus dem `ServerTarget`-Variant, nicht aus dem Hostnamen (Übergabe erfolgt durch `query.rs`). Der FSM-Zustand (`state`, `rir_name`) lebt in `ReferralTracker` und bleibt über Queries erhalten; `found` lebt im `ReferralScan` und wird pro Query neu angelegt. `finish` entfernt bei ARIN alles ab dem ersten `/`, vergleicht den gefundenen Server mit dem aktuellen (byteweise) und liefert `None` bei Gleichheit. APNIC übernimmt `descr: Transferred to the <RIR>` nur zusammen mit `mnt-by: APNIC-STUB` und mappt AFRINIC/ARIN/LACNIC/RIPE auf ihre Hosts.

- [ ] **Step 4: Tests laufen lassen**

Run: `cargo test --test referral`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/whois/referral.rs tests/referral.rs
git commit -m "feat: port referral handlers and their state machines"
```

---

### Task 9: Charset-Recode und Query-Formatierung

**Files:**
- Create: `src/whois/recode.rs`, `src/whois/queryformat.rs`
- Test: `tests/queryformat.rs`

**Interfaces:**
- Produces: `recode::Recoder::open(output_charset: &str, input_charset: &str) -> io::Result<Self>`, `Recoder::recode(&mut self, input: &[u8]) -> Vec<u8>`
- Produces: `recode::output_charset() -> String` (`nl_langinfo(CODESET)`)
- Produces: `queryformat::PreparedQuery { bytes: Vec<u8>, charset: Option<&'static CharsetSpec> }`
- Produces: `queryformat::queryformat(server: &[u8], flags: &[u8], query: &[u8], client_tag: &str) -> PreparedQuery`

- [ ] **Step 1: Fehlschlagende Tests schreiben**

```rust
// tests/queryformat.rs
use whois::whois::queryformat::*;
#[test] fn ripe_server_gets_client_tag() {
    let q = queryformat(b"whois.ripe.net", b"", b"AS248", "Md5.6.6");
    assert_eq!(q.bytes, b"-V Md5.6.6 AS248");
}
#[test] fn traditional_server_warns_and_keeps_flags() {
    let q = queryformat(b"whois.denic.de", b"-T dn ", b"example.de", "Md5.6.6");
    assert_eq!(q.bytes, b"-T dn example.de");
}
#[test] fn arin_mangles_query() {
    assert_eq!(queryformat(b"whois.arin.net", b"", b"AS248", "Md5.6.6").bytes, b"a 248");
    assert_eq!(queryformat(b"whois.arin.net", b"", b"1.2.3.0/24", "Md5.6.6").bytes, b"r + = 1.2.3.0/24");
    assert_eq!(queryformat(b"whois.arin.net", b"", b"1.2.3.4", "Md5.6.6").bytes, b"n + 1.2.3.4");
}
#[test] fn charset_options_and_new_gtld_default() {
    let q = queryformat(b"whois.ripe.net", b"", b"example.net", "Md5.6.6");
    assert_eq!(q.charset.unwrap().charset, "utf-8");
    assert_eq!(q.bytes, b"-V Md5.6.6 --charset UTF-8 example.net".to_vec());
    assert_eq!(queryformat(b"whois.nic.xyz", b"", b"example.xyz", "Md5.6.6").charset.unwrap().charset, "utf-8");
}
#[test] fn denic_default_flags() {
    assert_eq!(queryformat(b"whois.denic.de", b"", b"example.de", "Md5.6.6").bytes,
               b"-T dn ,ace example.de".to_vec());
}
#[test] fn recodes_latin1_to_utf8() {
    let mut r = whois::whois::recode::Recoder::open("UTF-8", "iso-8859-1").unwrap();
    assert_eq!(r.recode(b"caf\xe9"), "café".as_bytes().to_vec());
}
```

- [ ] **Step 2: Test laufen lassen, Fehlschlag bestätigen**

Run: `cargo test --test queryformat`
Expected: FAIL.

- [ ] **Step 3: Implementieren**

`queryformat` portiert `queryformat()` inklusive `ripe_servers`-Liste, Warnung bei Flags auf traditionellen Servern, DENIC-/DK-Defaults, AD.JP-ASN-Umschreibung, ARIN-Mangling und japanischem `/e`. Charset-Zusatzoptionen aus `target::servers_charset()` werden **nach** den Flags, aber **vor** der Query eingefügt; `is_new_gtld`-Default `utf-8` nur ohne Leerzeichen in der Query. `Recoder` kapselt `iconv_open`/`iconv` mit der GIGO-Fehlerbehandlung aus `simple_recode.c` (EINVAL/EILSEQ: Byte unverändert übernehmen; E2BIG: Puffer verdoppeln, Startgröße 256, sonst `len + 1 + len/2`), `Drop` schließt das Handle.

- [ ] **Step 4: Tests laufen lassen**

Run: `cargo test --test queryformat`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/whois/recode.rs src/whois/queryformat.rs tests/queryformat.rs
git commit -m "feat: port query formatting and charset recoding"
```

---

### Task 10: Netzwerk, Zeilenlesen, Timeouts, Signale

**Files:**
- Create: `src/whois/net.rs`
- Test: `tests/net.rs`

**Interfaces:**
- Produces: `net::Connection::open(host: &[u8], port: Option<&[u8]>) -> io::Result<Connection>`
- Produces: `Connection::write_all(&mut self, buf: &[u8]) -> io::Result<()>`
- Produces: `Connection::read_line(&mut self, out: &mut Vec<u8>) -> io::Result<bool>` (false = EOF)
- Produces: `net::install_signal_handlers()`, `net::set_sockfd(fd: RawFd)`, `net::start_alarm(seconds: u32)`

- [ ] **Step 1: Fehlschlagende Tests schreiben**

```rust
// tests/net.rs
use std::io::Write;
use std::net::TcpListener;
use whois::whois::net::Connection;

#[test] fn reads_in_1999_byte_chunks_without_newline() {
    let l = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut c = l.accept().unwrap().0;
        c.write_all(&vec![b'x'; 4500]).unwrap();
    });
    let port = addr.port().to_string();
    let mut c = Connection::open(b"127.0.0.1", Some(port.as_bytes())).unwrap();
    let mut line = Vec::new();
    assert!(c.read_line(&mut line).unwrap());
    assert_eq!(line.len(), 1999);
    line.clear();
    assert!(c.read_line(&mut line).unwrap());
    assert_eq!(line.len(), 1999);
    line.clear();
    assert!(c.read_line(&mut line).unwrap());
    assert_eq!(line.len(), 502);
}
#[test] fn reads_until_newline_and_keeps_it() {
    let l = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut c = l.accept().unwrap().0;
        c.write_all(b"hello\r\nrest").unwrap();
    });
    let port = addr.port().to_string();
    let mut c = Connection::open(b"127.0.0.1", Some(port.as_bytes())).unwrap();
    let mut line = Vec::new();
    assert!(c.read_line(&mut line).unwrap());
    assert_eq!(line, b"hello\r\n");
}
```

- [ ] **Step 2: Test laufen lassen, Fehlschlag bestätigen**

Run: `cargo test --test net`
Expected: FAIL.

- [ ] **Step 3: Implementieren**

`open` nutzt `libc::getaddrinfo` mit `AF_UNSPEC`, `SOCK_STREAM`, `AI_ADDRCONFIG|AI_IDN`, Service `port` oder `"nicname"`; pro Adresse `connect_with_timeout` mit 10 s (letzte Adresse ohne Timeout), implementiert über `O_NONBLOCK` + `select` wie `connect_with_timeout` im C-Code. `Connection` besitzt den Filedescriptor und schließt ihn in `Drop`. `read_line` liest maximal 1999 Byte oder bis `\n` (inklusive `\n` im Puffer; das Abschneiden macht der Aufrufer). `install_signal_handlers` registriert SIGTERM/SIGINT/SIGALRM; die Handler schreiben `Interrupted by signal %d...\n` bzw. `Timeout.\n` via `libc::write` auf fd 2, schließen den globalen Socket und rufen `libc::_exit(2)`. `start_alarm` ruft `libc::alarm`.

- [ ] **Step 4: Tests laufen lassen**

Run: `cargo test --test net`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/whois/net.rs tests/net.rs
git commit -m "feat: port socket handling, chunked line reads and timeouts"
```

---

### Task 11: `whois.conf`

**Files:**
- Create: `src/whois/config.rs`
- Test: `tests/config.rs`

**Interfaces:**
- Produces: `config::match_config_file(query: &[u8]) -> Option<Vec<u8>>`
- Produces (testbar): `config::match_query_in(path: &Path, query: &[u8]) -> Result<Option<Vec<u8>>, String>`
- Uses: `env!("CONFIG_FILE")` (Build-Zeit, Default `/etc/whois.conf`)

- [ ] **Step 1: Fehlschlagende Tests schreiben**

```rust
// tests/config.rs
use whois::whois::config::match_query_in;
#[test] fn matches_case_insensitive_ere() {
    let dir = std::env::temp_dir().join("whois-conf-test");
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("whois.conf");
    std::fs::write(&p, "# comment\n\\.example\\.net$ whois.example.net\n").unwrap();
    assert_eq!(match_query_in(&p, b"host.example.net").unwrap(), b"whois.example.net");
    assert!(match_query_in(&p, b"example.org").is_none());
}
#[test] fn rejects_three_tokens() {
    let dir = std::env::temp_dir().join("whois-conf-test2");
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("whois.conf");
    std::fs::write(&p, "\\.x$ host extra\n").unwrap();
    assert!(match_query_in(&p, b"a.x").is_err());
}
```

- [ ] **Step 2: Test laufen lassen, Fehlschlag bestätigen**

Run: `cargo test --test config`
Expected: FAIL.

- [ ] **Step 3: Implementieren**

`match_config_file` liest `CONFIG_FILE`; `match_query_in(path, query)` ist die testbare Kernfunktion. Zeilen werden in 511-Byte-Stücken gelesen (`fgets(buf, 512)`-Semantik), an `\r`/`\n` abgeschnitten, führende Blanks entfernt, `#`/leer übersprungen. Zwei durch Leerzeichen/Tabs getrennte Tokens; ein drittes Token ist ein Fehler (`err_quit("Cannot parse this line: %s")`). Muster werden mit `libc::regcomp(REG_EXTENDED|REG_ICASE|REG_NOSUB)` kompiliert; `regexec`-Treffer liefert den Server, ungültige Regexe führen zu `err_quit` mit `regerror`-Text.

- [ ] **Step 4: Tests laufen lassen**

Run: `cargo test --test config`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/whois/config.rs tests/config.rs
git commit -m "feat: port whois.conf matching with POSIX regex"
```

---

### Task 12: `whois`-CLI und Ablaufsteuerung

**Files:**
- Create: `src/whois/cli.rs`, `src/whois/session.rs`, `src/whois/query.rs`
- Modify: `src/bin/whois.rs`, `src/whois/mod.rs`
- Test: `tests/whois_cli.rs`

**Interfaces:**
- Produces: `cli::Cli { server: Option<Vec<u8>>, port: Option<Vec<u8>>, query: Vec<u8>, flags: Vec<u8>, nopar: bool, verbose: bool, no_recursion: bool, hide_discl: bool, client_tag: String }`
- Produces: `cli::parse_from(argv: Vec<OsString>) -> Cli` (nutzt `getopt`, `merge_args`, `usage`)
- Produces: `cli::usage(error: i32) -> !`
- Produces: `session::Session { output: std::io::Stdout, recoder: Option<Recoder>, referral: ReferralTracker, hide: bool, verbose: bool, no_recursion: bool, client_tag: String }`
- Produces: `query::run(cli: Cli) -> i32`
- Produces: `query::handle_query(session: &mut Session, target: QueryTarget, query: &[u8], flags: &[u8]) -> i32`
- Produces: `query::QueryTarget { Encoded(ServerTarget), Host { host: Vec<u8>, port: Option<Vec<u8>> } }`
- Produces: `query::QueryMode { Whois }` (Naht für RDAP)

- [ ] **Step 1: Fehlschlagende Tests schreiben**

```rust
// tests/whois_cli.rs
use std::ffi::OsString;
use whois::whois::cli::parse_from;
fn os(v: &[&str]) -> Vec<OsString> { v.iter().map(OsString::from).collect() }
#[test] fn ripe_flags_keep_order() {
    let c = parse_from(os(&["whois", "-B", "-i", "mnt-by", "AS248"]));
    assert_eq!(c.flags, b"-B -i mnt-by ".to_vec());
    assert_eq!(c.query, b"AS248".to_vec());
}
#[test] fn dns_flags_go_to_fstring() {
    let c = parse_from(os(&["whois", "-T", "dn", "--show-tag-info", "example.de"]));
    assert_eq!(c.flags, b"-T dn --show-tag-info ".to_vec());
}
#[test] fn i_sets_iana_target_and_H_hides() {
    let c = parse_from(os(&["whois", "-I", "-H", "example.de"]));
    assert_eq!(c.server.unwrap(), b"\x0e".to_vec());
    assert!(c.hide_discl);
}
```

- [ ] **Step 2: Test laufen lassen, Fehlschlag bestätigen**

Run: `cargo test --test whois_cli`
Expected: FAIL.

- [ ] **Step 3: CLI implementieren**

Optionstabellen und `usage()`-Texte 1:1 aus `whois.c` übernehmen (inkl. Langoptionen ohne Kurzform mit den Codes 10/11/12 und der `--show-tag-info`-Zuordnung). RIPE-Flags landen in `flags` (`-<c> ` bzw. `-<c> <arg> ` für `ripeflagsp`), `-t/-v/-q` setzen `nopar`. `-H`/`WHOIS_HIDE` aktivieren `hide_discl`, `-V` setzt den Client-Tag, `-I` den Server `\x0e`, `--version`/`--help` bedienen sich `printf`+`i18n` und beenden mit 0. Ohne Argumente und ohne `nopar` → `usage(1)`. Query ist die mit Leerzeichen verbundene Positionsliste; `normalize_domain` läuft danach. `nopar` lässt die Query leer.

- [ ] **Step 4: Ablauf implementieren**

`query::run` bestimmt den Start-Target: expliziter `-h`/`-p` → `QueryTarget::Host` (dabei `split_server_port` auf den `-h`-Wert anwenden, wenn `-p` fehlt), sonst `-I` (`\x0e`) → `ServerTarget::Iana`, sonst `config::match_config_file`, sonst `guess::guess_server`. Der leere Host (`ServerTarget::Default` bzw. `Host("")`) nutzt `WHOIS_SERVER`, sonst `whois.arin.net`. `handle_query` portiert die `switch(server[0])`-Fälle über `ServerTarget` (Web/NoServer/UnknownObject/UnknownAllocation-Nachrichten, 6to4/Teredo/in-addr/ip6.arpa-Konvertierung mit erneutem `guess_server`, IANA, Verisign, Recursive). Danach `queryformat`, `query_server`, Rekursion mit `Found a referral to %s.`-Meldung, aber nur wenn `!no_recursion`, ein Referral existiert und die Query kein Leerzeichen enthält. `query_server` liest mit `Connection::read_line`, schneidet am ersten `\r`/`\n` ab, füttert Referral-Scan und Disclaimer-Filter, gibt über `Session` recodiert aus und prüft am Ende `hide.verified()`. Selbst-Referralen werden unterdrückt.

- [ ] **Step 5: Tests laufen lassen**

Run: `cargo test --test whois_cli`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add src/whois/cli.rs src/whois/session.rs src/whois/query.rs src/bin/whois.rs src/whois/mod.rs tests/whois_cli.rs
git commit -m "feat: port whois CLI and query orchestration"
```

---

### Task 13: `mkpasswd`-Kern (Methoden, Salt, crypt)

**Files:**
- Create: `src/mkpasswd/mod.rs`, `src/mkpasswd/methods.rs`, `src/crypt.rs`
- Test: `tests/mkpasswd_core.rs`

**Interfaces:**
- Produces: `methods::RoundsKind { None, Count, Log2 }`
- Produces: `methods::CryptMethod { name: &'static str, prefix: Option<&'static str>, minlen: u32, maxlen: u32, rounds: RoundsKind, desc: Option<&'static str> }` — `#[derive(Debug, Clone, Copy)]`
- Produces: `methods::all() -> &'static [CryptMethod]`, `methods::find(name: &[u8]) -> Option<&'static CryptMethod>`
- Produces: `methods::build_salt(method: &CryptMethod, prefix_override: Option<&str>, rounds: u32, salt_arg: Option<&[u8]>, generated: Option<&[u8]>) -> Result<String, SaltError>`
- Produces: `methods::SaltError { Length { actual: usize, min: u32, max: u32 }, IllegalChar(char) }` — `#[derive(Debug, Clone, Copy, PartialEq, Eq)]`
- Produces: `crypt::crypt(password: &[u8], salt: &str) -> Option<String>`, `crypt::gensalt(prefix: Option<&str>, rounds: u32, entropy: &[u8; 64]) -> Option<String>`

- [ ] **Step 1: Fehlschlagende Tests schreiben**

```rust
// tests/mkpasswd_core.rs
use whois::mkpasswd::methods::*;
#[test] fn known_prefixes_and_defaults() {
    assert_eq!(find(b"md5crypt").unwrap().prefix, Some("$1$"));
    assert_eq!(find(b"sha512crypt").unwrap().prefix, Some("$6$"));
    assert_eq!(find(b"BCRYPT").unwrap().prefix, Some("$2b$"));
    assert!(find(b"nope").is_none());
}
#[test] fn rounds_metadata() {
    let sha = find(b"sha512crypt").unwrap();
    assert_eq!(build_salt(sha, None, 5000, Some(&b"abcdefgh"[..]), None).unwrap(), "$6$rounds=5000$abcdefgh");
    let bc = find(b"bcrypt").unwrap();
    assert_eq!(build_salt(bc, None, 3, Some(&[b'a'; 22][..]), None).unwrap(), "$2b$05$aaaaaaaaaaaaaaaaaaaaaa");
}
#[test] fn salt_validation() {
    assert!(matches!(build_salt(find(b"md5crypt").unwrap(), None, 0, Some(&b"short"[..]), None),
                     Err(SaltError::Length { actual: 5, .. })));
    assert!(matches!(build_salt(find(b"md5crypt").unwrap(), None, 0, Some(&b"bad*char"[..]), None),
                     Err(SaltError::IllegalChar('*'))));
}
#[test] fn direct_prefix_passthrough() {
    let sha = find(b"sha512crypt").unwrap();
    assert_eq!(build_salt(sha, Some("$6$"), 0, Some(&b"$6$abcdefgh"[..]), None).unwrap(), "$6$abcdefgh");
}
```

- [ ] **Step 2: Test laufen lassen, Fehlschlag bestätigen**

Run: `cargo test --test mkpasswd_core`
Expected: FAIL.

- [ ] **Step 3: Implementieren**

Methodentabelle aus `mkpasswd.c` übernehmen, abhängig von `cfg(have_libxcrypt)`: mit libxcrypt `auto`, `yescrypt`, `scrypt`, `bcrypt`, `bcrypt_a`, `sha512crypt`, `sha256crypt`, `sunmd5`, `md5crypt`, `descrypt`, `sm3crypt`, `sm3_yescrypt`, `gost_yescrypt`, `nt` plus Aliase `des`, `md5`, `sha-256`, `sha-512`; ohne libxcrypt nur die von `pwhash` abgedeckten Methoden und `auto` als Alias für `sha512crypt`. Rounds-String exakt wie C: bcrypt `%02u$` (Minimum 5), Count `rounds=%u$`, sonst leer. Salt-Bau in der Reihenfolge des C-Codes: `$…$`-Argument → Prefix + Rounds + Salt; Salt ohne Prefix → Prefix + Rounds + Salt; sonst generiert (bei libxcrypt `crypt_gensalt`, sonst `getrandom` + Salt-Zeichenalphabet). Längen- und Zeichenprüfung vor dem Zusammenbau.

- [ ] **Step 4: crypt-Backend implementieren**

`crypt.rs` ruft bei `cfg(have_libxcrypt)` `crypt_gensalt`/`crypt` per FFI (Rückgabe `*0` = Fehler) und fällt sonst auf `pwhash::unix::crypt` zurück; `gensalt` erzeugt ohne libxcrypt ein Salt im jeweiligen Format. `crypt::crypt` liefert `None`, wenn das Ergebnis leer ist, mit `*` beginnt oder nicht mit dem Salt-Präfix übereinstimmt (der Aufrufer entscheidet über die Meldung).

- [ ] **Step 5: Tests laufen lassen**

Run: `cargo test --test mkpasswd_core`
Expected: PASS (Salt-Tests laufen in beiden Backends; der bcrypt-Test nur mit bcrypt-Unterstützung).

- [ ] **Step 6: Commit**

```bash
git add src/mkpasswd src/crypt.rs tests/mkpasswd_core.rs
git commit -m "feat: port mkpasswd method table, salt building and crypt backends"
```

---

### Task 14: `mkpasswd`-CLI und Passworteingabe

**Files:**
- Create: `src/mkpasswd/cli.rs`, `src/bin/mkpasswd.rs`
- Modify: `src/mkpasswd/mod.rs` (Run-Funktion)
- Test: `tests/mkpasswd_cli.rs`

**Interfaces:**
- Produces: `mkpasswd::run(argv: Vec<OsString>) -> i32`
- Nutzt: `getopt`-Wrapper, `methods`, `crypt`, `i18n`, `printf`

- [ ] **Step 1: Fehlschlagende Tests schreiben**

```rust
// tests/mkpasswd_cli.rs
use std::process::Command;
fn bin() -> Command { Command::new(env!("CARGO_BIN_EXE_mkpasswd")) }
#[test] fn deterministic_md5crypt() {
    let out = bin().args(["-m", "md5crypt", "-S", "abcdefgh", "secret"]).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout), "$1$abcdefgh$cHJi5PXp/ki/ktXzqlk6I1\n".to_string());
}
#[test] fn five_is_md5crypt() {
    let a = bin().args(["-5", "-S", "abcdefgh", "secret"]).output().unwrap();
    let b = bin().args(["-m", "md5crypt", "-S", "abcdefgh", "secret"]).output().unwrap();
    assert_eq!(a.stdout, b.stdout);
}
#[test] fn invalid_method_exits_1() {
    let out = bin().args(["-m", "nope", "x"]).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("Invalid method"));
}
#[test] fn stdin_password_fd() {
    use std::io::Write;
    let mut c = bin().args(["-s", "-m", "md5crypt", "-S", "abcdefgh"]).stdin(std::process::Stdio::piped()).spawn().unwrap();
    c.stdin.as_mut().unwrap().write_all(b"secret\n").unwrap();
    let out = c.wait_with_output().unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("$1$abcdefgh$"));
}
```

- [ ] **Step 2: Test laufen lassen, Fehlschlag bestätigen**

Run: `cargo test --test mkpasswd_cli`
Expected: FAIL; der erwartete md5-Hash wird im Schritt 4 durch den C-Lauf bestätigt und ggf. korrigiert.

- [ ] **Step 3: CLI implementieren**

Optionen `-h -H -m -5 -P -R -s -S -V` und Langoptionen `--method --hash --help --password-fd --stdin --salt --rounds --version` wie im C-Code; `-m`/`-H` ohne Argument oder `help` zeigt die Methodenliste und beendet mit 0; `--method=$y$` nutzt den direkten Prefix. Positionsargumente: `[PASSWORD [SALT]]`, mehr als zwei → `usage(1)`. Fehlertexte, `Try '%s --help'…`, Exit-Codes 1/2 wie im Original. Passwort: Argument, sonst `-P`-FD (Zeile bis `\n`/`\r`, Prompt nur wenn `isatty`), sonst `readpassphrase`/`getpass` mit `Password: ` und ohne Echo. Ergebnis mit `printf("%s\n")` ausgeben.

- [ ] **Step 4: Tests laufen lassen**

Run: `cargo test --test mkpasswd_cli`
Expected: PASS. Den md5-Erwartungswert einmal mit `reference/mkpasswd -5 -S abcdefgh secret` abgleichen und im Test fixieren.

- [ ] **Step 5: Commit**

```bash
git add src/mkpasswd src/bin/mkpasswd.rs tests/mkpasswd_cli.rs
git commit -m "feat: port mkpasswd CLI and password input"
```

---

### Task 15: Golden-Fidelity-Harness gegen den Debian-Build

**Files:**
- Create: `tests/support/fake_server.rs`, `tests/fidelity.rs`, `scripts/build-reference.sh`
- Modify: `Cargo.toml` (dev-dependency-frei; nur `std`)

**Interfaces:**
- Produces: `fake_server::FakeWhois::start(responses: Vec<Vec<u8>>) -> (SocketAddr, JoinHandle<()>)`
- Nutzt: die gebauten Binaries aus `env!("CARGO_BIN_EXE_whois")` und `env!("CARGO_BIN_EXE_mkpasswd")`

- [ ] **Step 1: Referenz-Build-Skript schreiben**

`scripts/build-reference.sh` baut im Debian-Container (`debian:trixie`) den Referenzbaum mit `make CONFIG_FILE="$PWD/reference/whois.conf" HAVE_ICONV=1 whois mkpasswd`, stagt `po/` per `DESTDIR` und legt die Binaries unter `$WHOIS_REF_DIR/bin/` ab. Auf macOS baut es lokal mit `-D_DARWIN_C_SOURCE`, `-liconv` und ohne `ENABLE_NLS` (nur für die Teilmenge).

- [ ] **Step 2: Fehlschlagende Golden-Tests schreiben**

```rust
// tests/fidelity.rs
fn ref_dir() -> Option<std::path::PathBuf> {
    std::env::var_os("WHOIS_REF_DIR").map(Into::into)
}
#[test] fn golden_help_version_and_cli_errors() {
    let Some(dir) = ref_dir() else { return };
    for args in [&["--version"][..], &["--help"][..], &["--bogus"][..], &["-Z"][..]] {
        assert_same(&dir, args);
    }
}
#[test] fn golden_query_with_referral_and_disclaimer() {
    let Some(dir) = ref_dir() else { return };
    // Fake-Server liefert Disclaimer + Referral; beide Binaries laufen mit
    // -h 127.0.0.1 -p <port> --no-recursion gegen denselben Ablauf.
    assert_same_with_server(&dir, &["-h", "127.0.0.1", "-p", PORT, "example.net"]);
}
#[test] fn golden_long_line_chunking() {
    // 4500 Byte ohne Newline, Antwort mit CR-only-Zeilen.
}
#[test] fn golden_locales() {
    // LANG=C, de_DE.UTF-8, fr_FR.UTF-8 für --help/--version und Fehlerpfade.
}
#[test] fn golden_mkpasswd_deterministic() {
    // -m md5crypt|sha256crypt|sha512crypt -S <salt> password, Exit-Code + stdout.
}
```

`assert_same` startet Referenz und Port mit identischen `argv`, `env_clear` (plus `PATH`, `LANG`, `WHOIS_OPTIONS`, `WHOIS_HIDE`, `CONFIG_FILE`) und `arg0("whois")`/`arg0("mkpasswd")` und vergleicht stdout, stderr, Exit-Code byteweise. `assert_same_with_server` startet zusätzlich den Fake-Server und hängt `-h 127.0.0.1 -p <port>` an beide Aufrufe. Nicht gesetzte `WHOIS_REF_DIR` überspringt die Tests. Das Referenz-Image installiert `locales`, `libidn2-dev`, `libcrypt-dev`, `gettext` und generiert `de_DE.UTF-8`/`fr_FR.UTF-8`.

- [ ] **Step 3: Fake-Server implementieren**

`FakeWhois::start` bindet `127.0.0.1:0`, akzeptiert Verbindungen, liest die Query bis `\r\n`, schreibt die nächste vorbereitete Antwort und schließt. Antworten decken ab: normalen Record, Disclaimer mit Leerzeile, ARIN-/IANA-Referral, 4500-Byte-Zeile, `\r`-only-Zeilen, Latin-1-Bytes, leere Antwort.

- [ ] **Step 4: Tests laufen lassen**

Run: `WHOIS_REF_DIR=$PWD/tests/tmp/ref cargo test --test fidelity -- --test-threads=1`
Expected: PASS. Abweichungen werden taskweise behoben, nicht im Harness normalisiert (außer dokumentierten macOS-Unterschieden).

- [ ] **Step 5: Commit**

```bash
git add tests/fidelity.rs tests/support scripts/build-reference.sh
git commit -m "test: add golden fidelity harness against the Debian build"
```

---

### Task 16: Installation, Manpages, Completions, Dokumentation

**Files:**
- Copy: `reference/whois.1`, `whois.conf.5`, `mkpasswd.1` → `man/`; `reference/whois.bash`, `mkpasswd.bash` → `completions/`
- Create: `Makefile`, `README.md`
- Modify: `.gitignore`

**Interfaces:**
- Makefile-Ziele: `all`, `install`, `install-whois`, `install-mkpasswd`, `install-pos`, `install-bashcomp`, `clean`, `test`
- Variablen: `PREFIX ?= /usr`, `DESTDIR`, `LOCALEDIR`, `CONFIG_FILE`, `BASHCOMPDIR`

- [ ] **Step 1: Dateien kopieren und Makefile schreiben**

`Makefile` baut mit `cargo build --release`, installiert `target/release/whois`/`mkpasswd` nach `$(DESTDIR)$(PREFIX)/bin`, Manpages nach `share/man/man1|man5`, `msgfmt`-erzeugte `.mo` nach `share/locale/<lang>/LC_MESSAGES/whois.mo`, Completions nach `$(BASHCOMPDIR)`. `CONFIG_FILE` und `LOCALEDIR` werden als Umgebungsvariablen an `cargo build` durchgereicht.

- [ ] **Step 2: Installation testen**

Run: `make -n install PREFIX=/tmp/whois-prefix | tee /tmp/install.txt && grep -E 'bin/whois|bin/mkpasswd|man1/whois.1|man5/whois.conf.5|locale/de/LC_MESSAGES/whois.mo|whois.bash' /tmp/install.txt`
Expected: alle sechs Pfade vorhanden.

- [ ] **Step 3: README schreiben**

README beschreibt: Zweck, Status (Port von 5.6.6), Bauen unter Debian (`libidn2-dev`, `libcrypt-dev`, `pkg-config`), Bauen unter macOS (`brew install libidn2 libxcrypt gettext`; ohne libxcrypt eingeschränkte mkpasswd-Methoden), Testkommandos inkl. `WHOIS_REF_DIR`, Installationsziele und den Hinweis, dass RDAP im nächsten Schritt folgt.

- [ ] **Step 4: Voller Testlauf**

Run: `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add Makefile README.md .gitignore man completions
git commit -m "build: add installation targets, manpages and completions"
```

---

## Self-Review-Notizen

- **Spec-Abdeckung:** Tabellen/Generierung (Task 3), CLI/getopt (2, 12, 14), Server-Auswahl (6), Query/Charset/IDN (5, 9), Netz/Timeout/Signale (10), Disclaimer (7), Referrals (8), `whois.conf` (11), mkpasswd (13, 14), i18n/po (1), Manpages/Completions/Install (16), Golden-Tests (15), RDAP-Naht (`QueryMode`, Task 12).
- **Bewusste Auslassung:** RDAP selbst ist kein Task; die Naht ist in Task 12 angelegt.
- **Reihenfolge:** Jede Task baut nur auf den Interfaces der vorherigen auf; `cargo test --test <name>` ist jeweils eigenständig lauffähig.
