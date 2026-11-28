# Rust port of Debian `whois` 5.6.6 — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A byte-exact, behaviorally identical Rust reimplementation of `whois` and `mkpasswd` 5.6.6, including data lists, translations, manpages and completions.

**Architecture:** One Cargo package with a library and two binaries. Pure logic (tables, parsers, math, state machines) lives in testable modules; the system boundaries close to C (getopt, iconv, libidn2, libxcrypt, POSIX regex, sockets, signals) run through thin FFI wrappers. Data and catalogs are generated from or embedded from the unmodified original files. Query, server and port paths work with bytes, not with `String`, so that non-UTF-8 input is handled exactly as in the C client.

**Tech Stack:** Rust 2021 (MSRV 1.85), `libc`, optional `idna` (`pure-idn`), `pwhash`, `getrandom`, `minreq`, `serde_json`; optional system libraries `libidn2`, `libxcrypt`, `iconv`, POSIX `regcomp`. No async runtime, no CLI framework.

**Spec:** `docs/superpowers/specs/2026-11-27-whois-rust-port-design.md`

## Global Constraints

- License GPL-2.0-or-later; every new source file starts with `// SPDX-License-Identifier: GPL-2.0-or-later`.
- Unix only (`#[cfg(unix)]` where needed). Linux/Debian is the canonical reference, macOS must build and run.
- Query, server, port, response lines, salt: `&[u8]`/`Vec<u8>`. `String` only for table values, translations, error messages and file paths. No `to_string_lossy()` on user input.
- Output: every path writes exactly the bytes of the original; stdout is not additionally buffered; exit codes 0/1/2 as in the C code; error messages on stderr.
- `data/`, `po/`, `man/`, `completions/` are copies from `reference/` and are not changed in content.
- The canonical reference is the Debian build: `make CONFIG_FILE=<testpath> HAVE_ICONV=1` plus staged `po/` catalogs, compared byte-exactly in the Debian container.
- No panics on user input. `unwrap`/`expect` only in tests and after proven invariants.
- System libraries are detected in `build.rs` via `pkg-config` and set as `cargo:rustc-cfg`; if they are missing, the pure-Rust fallbacks apply.
- All tests run with `cargo test`; golden tests additionally via `WHOIS_REF_DIR=<path>`.

## Review Focus

These five input classes are easy to overlook according to the specification and are pinned down with tests in the named tasks:

1. **Non-UTF-8 queries** (e.g. Latin-1 domain `b"m\xfcnchen.de"`): must not be lost anywhere through `String` — Task 4/5 and Task 15.
2. **Lines over 1999 bytes and pure `\r` line endings**: `fgets(buf, 2000)` chunking and truncation at the first `\r`/`\n` — Task 10 and Task 15.
3. **Referral state across recursive queries** and self-referral loops: static FSM state stays process-wide, `found` per query — Task 8 and Task 12.
4. **`mkpasswd` salt/rounds edge cases**: `$6$rounds=…`, bcrypt log2, direct `$…$` prefix, invalid length/characters — Task 13.
5. **Locale behavior**: `LANG=C`, `de_DE.UTF-8`, fuzzy/obsolete catalog entries, plural forms — Task 1 and Task 15.

## File Structure

```
Cargo.toml
build.rs
Makefile
README.md
.gitignore
data/                      # copies: *.list, ip_del_recovered.h, debian-changelog
po/                        # copies of the 16 .po files
man/                       # whois.1, whois.conf.5, mkpasswd.1
completions/               # whois.bash, mkpasswd.bash
src/lib.rs
src/version.rs             # generated
src/getopt.rs
src/error.rs
src/printf.rs
src/i18n.rs
src/idn.rs
src/crypt.rs
src/whois/mod.rs
src/whois/tables.rs        # generated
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

### Task 1: Scaffold, version, i18n, printf, error routines

**Files:**
- Create: `Cargo.toml`, `.gitignore`, `build.rs`, `src/lib.rs`, `src/error.rs`, `src/printf.rs`, `src/i18n.rs`, `src/bin/whois.rs`, `src/bin/mkpasswd.rs`
- Copy: `reference/debian/changelog` → `data/debian-changelog`; `reference/po/*.po` → `po/`
- Test: `tests/i18n.rs` (new)

**Interfaces:**
- Produces: `whois::VERSION: &str`, `whois::IDSTRING: &str`
- Produces: `whois::i18n::set_locale()`, `whois::i18n::gettext(&str) -> Cow<'static, str>`, `whois::i18n::ngettext(&str, &str, u64) -> Cow<'static, str>`
- Produces (testable, without env mutation): `whois::i18n::gettext_for(lang: &str, msgid: &str) -> Cow<'static, str>`, `whois::i18n::ngettext_for(lang: &str, singular: &str, plural: &str, n: u64) -> Cow<'static, str>`
- Produces: `whois::i18n::codeset() -> String` (`nl_langinfo(CODESET)`, after `set_locale`)
- Produces: `whois::printf::Arg<'a> { Str(&'a str), Int(i64), UInt(u64), Char(char) }`, `whois::printf::format(fmt: &str, args: &[Arg]) -> String`
- Produces: `whois::error::err_quit(msg: &str) -> !`, `whois::error::err_sys(prefix: &str) -> !`

- [ ] **Step 1: Create the project and copy reference data**

```bash
git init
mkdir -p data po man completions src/bin src/whois src/mkpasswd tests/support scripts
cp reference/debian/changelog data/debian-changelog
cp reference/po/*.po po/
```

`.gitignore`: `/target`, `/reference`, `tests/tmp`, `*.mo`.

`Cargo.toml`: package `whois`, `edition = "2021"`, `rust-version = "1.85"`, `license = "GPL-2.0-or-later"`, dependencies `libc = "0.2"`, `idna = { version = "0.5", optional = true }`, `pwhash = "1"`, `getrandom = "0.4"`, `[lib] name = "whois"`, `[[bin]] name = "whois" path = "src/bin/whois.rs"`, `[[bin]] name = "mkpasswd" path = "src/bin/mkpasswd.rs"`.

- [ ] **Step 2: Write failing tests for version, i18n and printf**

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

- [ ] **Step 3: Run tests, confirm failure**

Run: `cargo test --test i18n`
Expected: FAIL, because `whois::VERSION`, `printf` and `i18n` are missing.

- [ ] **Step 4: Implement `build.rs`**

`build.rs` reads `data/debian-changelog`, applies the same regex as `reference/make_version_h.pl` (`^whois\s+\(([^)]+)\)\s+\S+`, then removes `build\d+`, `ubuntu\d+`, `~\S+`, `\+\S+` at the end) and writes `OUT_DIR/version.rs` with `pub const VERSION: &str` and `pub const IDSTRING: &str` (`Md` + version). In addition it generates `OUT_DIR/catalogs.rs` with `pub static CATALOGS: &[(&str, &str)]` from all `po/*.po` (`include_str!` with absolute path; language code = file stem without `.po`, `pt_BR` stays `pt_BR`). It also sets `cargo:rustc-env=CONFIG_FILE` to `/etc/whois.conf` if not set, and detects the Cfgs `have_libidn2`, `have_libxcrypt` via `pkg-config --exists libidn2` / `libxcrypt`.

- [ ] **Step 5: Implement `printf`, `i18n`, `error`**

`printf::format` supports in order `%s`, `%d`, `%c`, `%%`; every other placeholder remains unchanged. `i18n` parses the `.po` files on first access (`OnceLock`), ignores `#~` lines and `#, fuzzy` entries, understands `msgid`/`msgstr`/`msgstr[n]` with multi-line strings and evaluates `Plural-Forms` (`nplurals`/`plural`) with a small expression parser (`n`, parentheses, `? :`, `||`, `&&`, `==`, `!=`, `<`, `>`, `<=`, `>=`, `%`, `+`, `-`, `*`, `/`). Language selection as in gettext: `LANGUAGE` (colon list), otherwise `LC_ALL`, `LC_MESSAGES`, `LANG`; `C`/`POSIX` and empty values → English; normalization `de_DE.UTF-8@x` → `de_DE` → `de`. `set_locale()` calls `libc::setlocale(LC_ALL, "")`.

`error::err_quit` writes `msg` + `\n` to stderr and exits with 2. `err_sys` writes `prefix: <strerror(errno)>\n` and exits with 2.

- [ ] **Step 6: Run tests**

Run: `cargo test --test i18n`
Expected: PASS. Then `cargo build` and verify that both binaries build with a `--version` stub (the stub may not output anything yet).

- [ ] **Step 7: Commit**

```bash
git add Cargo.toml .gitignore build.rs data po src tests
git commit -m "chore: scaffold Rust port with generated version and gettext catalogs"
```

---

### Task 2: `getopt_long` wrapper and env merge

**Files:**
- Create: `src/getopt.rs`, `tests/getopt.rs`
- Modify: `src/lib.rs`

**Interfaces:**
- Produces: `whois::getopt::HasArg { No, Required, Optional }`
- Produces: `whois::getopt::OptDef { name: &'static str, has_arg: HasArg, val: i32 }`
- Produces: `whois::getopt::ParsedOpt { code: i32, arg: Option<std::ffi::OsString>, long_name: Option<&'static str> }`
- Produces: `whois::getopt::parse(argv: Vec<OsString>, optstring: &str, longopts: &'static [OptDef]) -> (Vec<ParsedOpt>, Vec<OsString>)`
- Produces: `whois::getopt::merge_args(env: Option<&OsStr>, argv: Vec<OsString>) -> Vec<OsString>`

- [ ] **Step 1: Write failing tests**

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

- [ ] **Step 2: Run test, confirm failure**

Run: `cargo test --test getopt`
Expected: FAIL, module missing.

- [ ] **Step 3: Implement**

`parse` builds a `Vec<CString>` from the `OsString`s (Unix bytes via `OsStrExt`), calls `libc::getopt_long` with `optstring` and a `Vec<libc::option>` built from `longopts`, reads `optarg`/`optind` and returns the option list plus the remaining arguments. `long_name` is mapped to the name via `longindex` (needed for codes 10/11/12). libc reports errors itself (`opterr` stays 1); the code `'?'` is passed through as in the C code. `merge_args` splits the env string on single spaces (skipping multiple spaces, no quotes) and places it before `argv`.

- [ ] **Step 4: Run tests**

Run: `cargo test --test getopt`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/getopt.rs src/lib.rs tests/getopt.rs
git commit -m "feat: add libc getopt_long wrapper and option merging"
```

---

### Task 3: Data tables and server targets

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

- [ ] **Step 1: Write failing tests**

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
    assert!(ipv4_assign().first().unwrap().0 > 0); // recovered networks come first
    assert!(asn_assign().windows(2).all(|w| w[0].1 <= w[1].1));
}
#[test] fn generated_lists_are_complete() {
    assert_eq!(new_gtlds().len(), 1104);
    assert_eq!(servers_charset().len(), 74);
    assert_eq!(nic_handles_pre().len(), 11);
    assert_eq!(nic_handles_post().len(), 25);
}
```

- [ ] **Step 2: Run test, confirm failure**

Run: `cargo test --test tables`
Expected: FAIL, module missing.

- [ ] **Step 3: Implement the generator in `build.rs`**

The logic mirrors the Perl scripts in `reference/` exactly:

- `tld_serv_list`: `#` comments, trim blanks, lines with `.` + name + server; `WEB`/`W` → `Web`, `VERISIGN` → `Verisign`, `NONE` → `NoServer`, `RECURSIVE` → `Recursive`, `ARPA` → `InAddrArpa`, `IP6` → `Ip6Arpa`; the hosts `whois.flexireg.net` and `whois.nixiregistry.in` become `Recursive`. Order is preserved.
- `ip_del_recovered.h`: parse entries of the form `{ <net>UL, <mask>UL, "<serv>" }` and sort them in **before** `ip_del_list` (as in `data.h`); `UNKNOWN` → `UnknownObject`, `UNALLOCATED` → `UnknownAllocation`, hosts without a dot → `whois.<host>.net`.
- `ip6_del_list`: `hhhh:hhhh::/len serv`; `6to4`/`teredo`/`UNALLOCATED` as variants.
- `as_del_list`: both forms (`a.b c.d serv` and `first last serv`).
- `new_gtlds_list`, `nic_handles_list` (post), `servers_charset_list` (2–3 columns).
- `nic_handles_pre` is the list hard-coded in the C code (`net-`, `netblk-`, `poem-`, `form-`, `pgpkey-`, `denic-`, `as-`, `rs-`, `rtrs-`, `fltr-`, `prng-`).
- Generated file: `OUT_DIR/tables.rs`; `src/whois/tables.rs` contains only `include!(concat!(env!("OUT_DIR"), "/tables.rs"));`.

- [ ] **Step 4: Run tests**

Run: `cargo test --test tables`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add build.rs data src/whois tests/tables.rs
git commit -m "feat: generate whois server tables from upstream lists"
```

---

### Task 4: Text predicates and IP math

**Files:**
- Create: `src/whois/text.rs`, `src/whois/ipmath.rs`
- Test: `tests/text_ipmath.rs`

**Interfaces:**
- Produces: `text::is_asn(s: &[u8], allow_space: bool, suffix_separators: Option<&[u8]>) -> bool`
- Produces: `text::in_domain(dom: &[u8], tld: &str) -> bool`
- Produces: `text::endstrcaseeq(dom: &[u8], tld: &str) -> bool`
- Produces: `ipmath::myinet_aton(s: &[u8]) -> u32` (0 = invalid, like C)
- Produces: `ipmath::convert_6to4(s: &[u8]) -> Vec<u8>`
- Produces: `ipmath::convert_teredo(s: &[u8]) -> Vec<u8>`
- Produces: `ipmath::convert_inaddr(s: &[u8]) -> Vec<u8>`
- Produces: `ipmath::convert_in6arpa(s: &[u8]) -> Vec<u8>`

- [ ] **Step 1: Write failing tests with the C edge cases**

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

- [ ] **Step 2: Run test, confirm failure**

Run: `cargo test --test text_ipmath`
Expected: FAIL.

- [ ] **Step 3: Implement**

`myinet_aton`, `convert_6to4` and `convert_teredo` need `sscanf` semantics (`%lu`, `%x` accept leading blanks and an optional sign, stop at the first non-matching character; `%c` reads exactly one byte). Implement small scanners in `ipmath.rs`, no `str::parse` shortcuts. `in_domain`/`endstrcaseeq` work byte-wise with ASCII case folding. `convert_inaddr` and `convert_in6arpa` follow the C loops including the termination conditions.

- [ ] **Step 4: Run tests**

Run: `cargo test --test text_ipmath`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/whois/text.rs src/whois/ipmath.rs tests/text_ipmath.rs
git commit -m "feat: port whois text predicates and IP conversions"
```

---

### Task 5: Query normalization, IDN and server/port split

**Files:**
- Create: `src/idn.rs`, `src/whois/normalize.rs`
- Test: `tests/normalize.rs`

**Interfaces:**
- Produces: `idn::to_ascii(domain: &[u8]) -> Option<Vec<u8>>`
- Produces: `normalize::normalize_domain(dom: &[u8]) -> Vec<u8>`
- Produces: `normalize::split_server_port(input: &[u8]) -> (Vec<u8>, Option<Vec<u8>>)`

- [ ] **Step 1: Write failing tests**

```rust
// tests/normalize.rs
use whois::whois::normalize::*;
#[test] fn trims_trailing_dots_and_blanks() {
    assert_eq!(normalize_domain(b"example.de. \t"), b"example.de".to_vec());
}
#[test] fn idn_on_last_token_only() {
    whois::i18n::set_locale();
    if !whois::i18n::codeset().eq_ignore_ascii_case("utf-8") {
        return; // C uses idn2_lookup_ul: no conversion without a UTF-8 locale
    }
    assert_eq!(normalize_domain("domain münchen.de".as_bytes()), b"domain xn--mnchen-3ya.de".to_vec());
}
#[test] fn leading_bang_skips_idn() {
    assert_eq!(normalize_domain("!AS-FOO".as_bytes()), b"!AS-FOO".to_vec());
}
#[test] fn invalid_utf8_is_preserved() {
    whois::i18n::set_locale();
    if !whois::i18n::codeset().eq_ignore_ascii_case("utf-8") {
        return; // in Latin-1 locales these bytes are valid and are converted
    }
    assert_eq!(normalize_domain(b"m\xfcnchen.de"), b"m\xfcnchen.de".to_vec());
}
#[test] fn server_port_split() {
    assert_eq!(split_server_port(b"[::1]:43"), (b"::1".to_vec(), Some(b"43".to_vec())));
    assert_eq!(split_server_port(b"::1"), (b"::1".to_vec(), None));
    assert_eq!(split_server_port(b"WHOIS.Example:43"), (b"whois.example".to_vec(), Some(b"43".to_vec())));
}
```

- [ ] **Step 2: Run test, confirm failure**

Run: `cargo test --test normalize`
Expected: FAIL.

- [ ] **Step 3: Implement**

`idn::to_ascii` uses `idn2_lookup_ul` with `IDN2_NONTRANSITIONAL` via FFI under `cfg(have_libidn2)` (input as `CString` from the raw bytes, copy the result and `idn2_free`), otherwise the `idna` crate (`domain_to_ascii`). `normalize_domain` trims only trailing `.`/spaces/tabs, skips IDN with a leading `!`, finds the last space-separated token and, on success, reassembles it with the converted token; on failure the input remains unchanged. `split_server_port` follows the three C branches (`[v6]:port`, v6 without brackets, v4:port) and lowercases the host byte-wise.

- [ ] **Step 4: Run tests**

Run: `cargo test --test normalize`
Expected: PASS (the IDN test runs in both backends).

- [ ] **Step 5: Commit**

```bash
git add src/idn.rs src/whois/normalize.rs tests/normalize.rs
git commit -m "feat: normalize domains and split server ports"
```

---

### Task 6: Server selection (`guess_server`)

**Files:**
- Create: `src/whois/guess.rs`
- Test: `tests/guess.rs`

**Interfaces:**
- Consumes: `target::*`, `text::*`, `ipmath::*`
- Produces: `guess::guess_server(s: &[u8]) -> ServerTarget`
- Produces: `guess::is_new_gtld(s: &[u8]) -> Option<&'static str>`
- Produces: `guess::whereas(asn: u32) -> ServerTarget`

- [ ] **Step 1: Write failing tests**

```rust
// tests/guess.rs
use whois::whois::{guess::*, target::ServerTarget};
#[test] fn domains_use_tld_table() {
    assert_eq!(guess_server(b"example.de"), ServerTarget::Host("whois.denic.de"));
    assert!(matches!(guess_server(b"example.com"), ServerTarget::Verisign(_)));
}
#[test] fn tld_alone_asks_iana() {
    assert_eq!(guess_server(b"xyz"), ServerTarget::Iana);       // new gTLD without a dot
    assert_eq!(guess_server(b"de"), ServerTarget::UnknownObject); // C compares "de" against ".de"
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

- [ ] **Step 2: Run test, confirm failure**

Run: `cargo test --test guess`
Expected: FAIL.

- [ ] **Step 3: Implement**

Order exactly as `guess_server` in `whois.c`: IPv6/`:` (incl. `is_asn(..., ":")` and RPSL) → e-mail → TLD/new gTLD without a dot → without `.` and `-` ASN/`!` handle/UnknownObject → IPv4 → TLD table (`in_domain`) → new gTLD (`whois.nic.<tld>`) → without a dot: NIC handle prefixes, then suffixes, otherwise `Default` → otherwise `UnknownObject`. `v6net` is formed as in the C code from the first two 16-bit groups; the mask check is `(net & (!0u32 << (32 - masklen))) == entry.net`.

- [ ] **Step 4: Run tests**

Run: `cargo test --test guess`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/whois/guess.rs tests/guess.rs
git commit -m "feat: port server guessing logic"
```

---

### Task 7: Disclaimer filter

**Files:**
- Create: `src/whois/hide.rs`
- Test: `tests/hide.rs`

**Interfaces:**
- Produces: `hide::DisclaimerFilter::new(enabled: bool) -> Self`
- Produces: `hide::DisclaimerFilter::hide_line(&mut self, line: &[u8]) -> bool`
- Produces: `hide::DisclaimerFilter::verified(&self) -> bool` (false corresponds to "Catastrophic error")

- [ ] **Step 1: Write failing tests**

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

- [ ] **Step 2: Run test, confirm failure**

Run: `cargo test --test hide`
Expected: FAIL.

- [ ] **Step 3: Implement**

Take `hide_strings` from `data.h` as `&[(&str, Option<&str>)]` (pairs: start line, end line; `None` = until the end). State as enum `Disabled | NotStarted | Hiding(usize) | ToTheEnd`. `hide_line` compares start/end lines byte-wise with `starts_with` (no case folding, like `strncmp`); with `Some("")` the next blank line (`\n`, `\r` or empty) ends the filter, with the blank line not being hidden. `verified()` is false if `Hiding(_)` remains at the end.

- [ ] **Step 4: Run tests**

Run: `cargo test --test hide`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/whois/hide.rs tests/hide.rs
git commit -m "feat: port disclaimer filtering state machine"
```

---

### Task 8: Referral detection

**Files:**
- Create: `src/whois/referral.rs`
- Test: `tests/referral.rs`

**Interfaces:**
- Produces: `referral::HandlerKind { Apnic, Arin, Iana, Verisign, Recursive }`
- Produces: `referral::handler_for_host(host: &[u8]) -> Option<HandlerKind>`
- Produces: `referral::ReferralTracker::new() -> Self` (process-wide FSM state)
- Produces: `referral::ReferralTracker::scan(&mut self, kind: Option<HandlerKind>) -> ReferralScan<'_>`
- Produces: `ReferralScan::feed(&mut self, line: &[u8])`, `ReferralScan::finish(self, server: &[u8]) -> Option<Vec<u8>>`

- [ ] **Step 1: Write failing tests**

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

- [ ] **Step 2: Run test, confirm failure**

Run: `cargo test --test referral`
Expected: FAIL.

- [ ] **Step 3: Implement**

Port five handlers from `whois.c`. `handler_for_host`: exact hosts `whois.apnic.net`, `whois.arin.net`, `whois.iana.org`; `Verisign`/`Recursive` come from the `ServerTarget` variant, not from the hostname (passed in by `query.rs`). The FSM state (`state`, `rir_name`) lives in `ReferralTracker` and persists across queries; `found` lives in `ReferralScan` and is re-created per query. `finish` strips everything from the first `/` for ARIN, compares the found server with the current one (byte-wise) and returns `None` on equality. APNIC adopts `descr: Transferred to the <RIR>` only together with `mnt-by: APNIC-STUB` and maps AFRINIC/ARIN/LACNIC/RIPE to their hosts.

- [ ] **Step 4: Run tests**

Run: `cargo test --test referral`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/whois/referral.rs tests/referral.rs
git commit -m "feat: port referral handlers and their state machines"
```

---

### Task 9: Charset recode and query formatting

**Files:**
- Create: `src/whois/recode.rs`, `src/whois/queryformat.rs`
- Test: `tests/queryformat.rs`

**Interfaces:**
- Produces: `recode::Recoder::open(output_charset: &str, input_charset: &str) -> io::Result<Self>`, `Recoder::recode(&mut self, input: &[u8]) -> Vec<u8>`
- Produces: `recode::output_charset() -> String` (`nl_langinfo(CODESET)`)
- Produces: `queryformat::PreparedQuery { bytes: Vec<u8>, charset: Option<&'static CharsetSpec> }`
- Produces: `queryformat::queryformat(server: &[u8], flags: &[u8], query: &[u8], client_tag: &str) -> PreparedQuery`

- [ ] **Step 1: Write failing tests**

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

- [ ] **Step 2: Run test, confirm failure**

Run: `cargo test --test queryformat`
Expected: FAIL.

- [ ] **Step 3: Implement**

`queryformat` ports `queryformat()` including the `ripe_servers` list, warning on flags for traditional servers, DENIC/DK defaults, AD.JP ASN rewriting, ARIN mangling and Japanese `/e`. Charset extra options from `target::servers_charset()` are inserted **after** the flags but **before** the query; `is_new_gtld` default `utf-8` only without a space in the query. `Recoder` wraps `iconv_open`/`iconv` with the GIGO error handling from `simple_recode.c` (EINVAL/EILSEQ: pass the byte through unchanged; E2BIG: double the buffer, initial size 256, otherwise `len + 1 + len/2`), `Drop` closes the handle.

- [ ] **Step 4: Run tests**

Run: `cargo test --test queryformat`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/whois/recode.rs src/whois/queryformat.rs tests/queryformat.rs
git commit -m "feat: port query formatting and charset recoding"
```

---

### Task 10: Network, line reading, timeouts, signals

**Files:**
- Create: `src/whois/net.rs`
- Test: `tests/net.rs`

**Interfaces:**
- Produces: `net::Connection::open(host: &[u8], port: Option<&[u8]>) -> io::Result<Connection>`
- Produces: `Connection::write_all(&mut self, buf: &[u8]) -> io::Result<()>`
- Produces: `Connection::read_line(&mut self, out: &mut Vec<u8>) -> io::Result<bool>` (false = EOF)
- Produces: `net::install_signal_handlers()`, `net::set_sockfd(fd: RawFd)`, `net::start_alarm(seconds: u32)`

- [ ] **Step 1: Write failing tests**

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

- [ ] **Step 2: Run test, confirm failure**

Run: `cargo test --test net`
Expected: FAIL.

- [ ] **Step 3: Implement**

`open` uses `libc::getaddrinfo` with `AF_UNSPEC`, `SOCK_STREAM`, `AI_ADDRCONFIG|AI_IDN`, service `port` or `"nicname"`; per address `connect_with_timeout` with 10 s (last address without timeout), implemented via `O_NONBLOCK` + `select` like `connect_with_timeout` in the C code. `Connection` owns the file descriptor and closes it in `Drop`. `read_line` reads at most 1999 bytes or until `\n` (including `\n` in the buffer; truncation is done by the caller). `install_signal_handlers` registers SIGTERM/SIGINT/SIGALRM; the handlers write `Interrupted by signal %d...\n` or `Timeout.\n` via `libc::write` to fd 2, close the global socket and call `libc::_exit(2)`. `start_alarm` calls `libc::alarm`.

- [ ] **Step 4: Run tests**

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
- Produces (testable): `config::match_query_in(path: &Path, query: &[u8]) -> Result<Option<Vec<u8>>, String>`
- Uses: `env!("CONFIG_FILE")` (build time, default `/etc/whois.conf`)

- [ ] **Step 1: Write failing tests**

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

- [ ] **Step 2: Run test, confirm failure**

Run: `cargo test --test config`
Expected: FAIL.

- [ ] **Step 3: Implement**

`match_config_file` reads `CONFIG_FILE`; `match_query_in(path, query)` is the testable core function. Lines are read in 511-byte chunks (`fgets(buf, 512)` semantics), truncated at `\r`/`\n`, leading blanks removed, `#`/empty skipped. Two tokens separated by spaces/tabs; a third token is an error (`err_quit("Cannot parse this line: %s")`). Patterns are compiled with `libc::regcomp(REG_EXTENDED|REG_ICASE|REG_NOSUB)`; a `regexec` match returns the server, invalid regexes lead to `err_quit` with the `regerror` text.

- [ ] **Step 4: Run tests**

Run: `cargo test --test config`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/whois/config.rs tests/config.rs
git commit -m "feat: port whois.conf matching with POSIX regex"
```

---

### Task 12: `whois` CLI and orchestration

**Files:**
- Create: `src/whois/cli.rs`, `src/whois/session.rs`, `src/whois/query.rs`
- Modify: `src/bin/whois.rs`, `src/whois/mod.rs`
- Test: `tests/whois_cli.rs`

**Interfaces:**
- Produces: `cli::Cli { server: Option<Vec<u8>>, port: Option<Vec<u8>>, query: Vec<u8>, flags: Vec<u8>, nopar: bool, verbose: bool, no_recursion: bool, hide_discl: bool, client_tag: String }`
- Produces: `cli::parse_from(argv: Vec<OsString>) -> Cli` (uses `getopt`, `merge_args`, `usage`)
- Produces: `cli::usage(error: i32) -> !`
- Produces: `session::Session { output: std::io::Stdout, recoder: Option<Recoder>, referral: ReferralTracker, hide: bool, verbose: bool, no_recursion: bool, client_tag: String }`
- Produces: `query::run(cli: Cli) -> i32`
- Produces: `query::handle_query(session: &mut Session, target: QueryTarget, query: &[u8], flags: &[u8]) -> i32`
- Produces: `query::QueryTarget { Encoded(ServerTarget), Host { host: Vec<u8>, port: Option<Vec<u8>> } }`
- Produces: `query::QueryMode { Whois }` (seam for RDAP)

- [ ] **Step 1: Write failing tests**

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

- [ ] **Step 2: Run test, confirm failure**

Run: `cargo test --test whois_cli`
Expected: FAIL.

- [ ] **Step 3: Implement the CLI**

Take option tables and `usage()` texts 1:1 from `whois.c` (incl. long options without a short form with codes 10/11/12 and the `--show-tag-info` mapping). RIPE flags end up in `flags` (`-<c> ` or `-<c> <arg> ` for `ripeflagsp`), `-t/-v/-q` set `nopar`. `-H`/`WHOIS_HIDE` enable `hide_discl`, `-V` sets the client tag, `-I` the server `\x0e`, `--version`/`--help` use `printf`+`i18n` and exit with 0. Without arguments and without `nopar` → `usage(1)`. The query is the positional list joined with spaces; `normalize_domain` runs afterwards. `nopar` leaves the query empty.

- [ ] **Step 4: Implement the flow**

`query::run` determines the start target: explicit `-h`/`-p` → `QueryTarget::Host` (applying `split_server_port` to the `-h` value when `-p` is missing), otherwise `-I` (`\x0e`) → `ServerTarget::Iana`, otherwise `config::match_config_file`, otherwise `guess::guess_server`. The empty host (`ServerTarget::Default` or `Host("")`) uses `WHOIS_SERVER`, otherwise `whois.arin.net`. `handle_query` ports the `switch(server[0])` cases via `ServerTarget` (Web/NoServer/UnknownObject/UnknownAllocation messages, 6to4/Teredo/in-addr/ip6.arpa conversion with a renewed `guess_server`, IANA, Verisign, Recursive). Then `queryformat`, `query_server`, recursion with the `Found a referral to %s.` message, but only if `!no_recursion`, a referral exists and the query contains no space. `query_server` reads with `Connection::read_line`, truncates at the first `\r`/`\n`, feeds the referral scan and disclaimer filter, outputs recoded via `Session` and checks `hide.verified()` at the end. Self-referrals are suppressed.

- [ ] **Step 5: Run tests**

Run: `cargo test --test whois_cli`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add src/whois/cli.rs src/whois/session.rs src/whois/query.rs src/bin/whois.rs src/whois/mod.rs tests/whois_cli.rs
git commit -m "feat: port whois CLI and query orchestration"
```

---

### Task 13: `mkpasswd` core (methods, salt, crypt)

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

- [ ] **Step 1: Write failing tests**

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

- [ ] **Step 2: Run test, confirm failure**

Run: `cargo test --test mkpasswd_core`
Expected: FAIL.

- [ ] **Step 3: Implement**

Take the method table from `mkpasswd.c`, depending on `cfg(have_libxcrypt)`: with libxcrypt `auto`, `yescrypt`, `scrypt`, `bcrypt`, `bcrypt_a`, `sha512crypt`, `sha256crypt`, `sunmd5`, `md5crypt`, `descrypt`, `sm3crypt`, `sm3_yescrypt`, `gost_yescrypt`, `nt` plus aliases `des`, `md5`, `sha-256`, `sha-512`; without libxcrypt only the methods covered by `pwhash` and `auto` as an alias for `sha512crypt`. Rounds string exactly as in C: bcrypt `%02u$` (minimum 5), count `rounds=%u$`, otherwise empty. Salt building in the order of the C code: `$…$` argument → prefix + rounds + salt; salt without prefix → prefix + rounds + salt; otherwise generated (with libxcrypt `crypt_gensalt`, otherwise `getrandom` + salt character alphabet). Length and character validation before assembly.

- [ ] **Step 4: Implement the crypt backend**

`crypt.rs` calls `crypt_gensalt`/`crypt` via FFI under `cfg(have_libxcrypt)` (return `*0` = error) and otherwise falls back to `pwhash::unix::crypt`; without libxcrypt `gensalt` generates a salt in the respective format. `crypt::crypt` returns `None` if the result is empty, starts with `*` or does not match the salt prefix (the caller decides on the message).

- [ ] **Step 5: Run tests**

Run: `cargo test --test mkpasswd_core`
Expected: PASS (the salt tests run in both backends; the bcrypt test only with bcrypt support).

- [ ] **Step 6: Commit**

```bash
git add src/mkpasswd src/crypt.rs tests/mkpasswd_core.rs
git commit -m "feat: port mkpasswd method table, salt building and crypt backends"
```

---

### Task 14: `mkpasswd` CLI and password input

**Files:**
- Create: `src/mkpasswd/cli.rs`, `src/bin/mkpasswd.rs`
- Modify: `src/mkpasswd/mod.rs` (run function)
- Test: `tests/mkpasswd_cli.rs`

**Interfaces:**
- Produces: `mkpasswd::run(argv: Vec<OsString>) -> i32`
- Uses: `getopt` wrapper, `methods`, `crypt`, `i18n`, `printf`

- [ ] **Step 1: Write failing tests**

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

- [ ] **Step 2: Run test, confirm failure**

Run: `cargo test --test mkpasswd_cli`
Expected: FAIL; the expected md5 hash is confirmed and possibly corrected by the C run in Step 4.

- [ ] **Step 3: Implement the CLI**

Options `-h -H -m -5 -P -R -s -S -V` and long options `--method --hash --help --password-fd --stdin --salt --rounds --version` as in the C code; `-m`/`-H` without argument or `help` shows the method list and exits with 0; `--method=$y$` uses the direct prefix. Positional arguments: `[PASSWORD [SALT]]`, more than two → `usage(1)`. Error texts, `Try '%s --help'…`, exit codes 1/2 as in the original. Password: argument, otherwise `-P` fd (line until `\n`/`\r`, prompt only if `isatty`), otherwise `readpassphrase`/`getpass` with `Password: ` and without echo. Print the result with `printf("%s\n")`.

- [ ] **Step 4: Run tests**

Run: `cargo test --test mkpasswd_cli`
Expected: PASS. Compare the md5 expected value once with `reference/mkpasswd -5 -S abcdefgh secret` and pin it in the test.

- [ ] **Step 5: Commit**

```bash
git add src/mkpasswd src/bin/mkpasswd.rs tests/mkpasswd_cli.rs
git commit -m "feat: port mkpasswd CLI and password input"
```

---

### Task 15: Golden fidelity harness against the Debian build

**Files:**
- Create: `tests/support/fake_server.rs`, `tests/fidelity.rs`, `scripts/build-reference.sh`
- Modify: `Cargo.toml` (dev-dependency-free; only `std`)

**Interfaces:**
- Produces: `fake_server::FakeWhois::start(responses: Vec<Vec<u8>>) -> (SocketAddr, JoinHandle<()>)`
- Uses: the built binaries from `env!("CARGO_BIN_EXE_whois")` and `env!("CARGO_BIN_EXE_mkpasswd")`

- [ ] **Step 1: Write the reference build script**

`scripts/build-reference.sh` builds the reference tree in the Debian container (`debian:trixie`) with `make CONFIG_FILE="$PWD/reference/whois.conf" HAVE_ICONV=1 whois mkpasswd`, stages `po/` via `DESTDIR` and places the binaries under `$WHOIS_REF_DIR/bin/`. On macOS it builds locally with `-D_DARWIN_C_SOURCE`, `-liconv` and without `ENABLE_NLS` (only for the subset).

- [ ] **Step 2: Write failing golden tests**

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
    // Fake server returns disclaimer + referral; both binaries run with
    // -h 127.0.0.1 -p <port> --no-recursion against the same flow.
    assert_same_with_server(&dir, &["-h", "127.0.0.1", "-p", PORT, "example.net"]);
}
#[test] fn golden_long_line_chunking() {
    // 4500 bytes without newline, response with CR-only lines.
}
#[test] fn golden_locales() {
    // LANG=C, de_DE.UTF-8, fr_FR.UTF-8 for --help/--version and error paths.
}
#[test] fn golden_mkpasswd_deterministic() {
    // -m md5crypt|sha256crypt|sha512crypt -S <salt> password, exit code + stdout.
}
```

`assert_same` starts reference and port with identical `argv`, `env_clear` (plus `PATH`, `LANG`, `WHOIS_OPTIONS`, `WHOIS_HIDE`, `CONFIG_FILE`) and `arg0("whois")`/`arg0("mkpasswd")` and compares stdout, stderr, exit code byte-wise. `assert_same_with_server` additionally starts the fake server and appends `-h 127.0.0.1 -p <port>` to both invocations. An unset `WHOIS_REF_DIR` skips the tests. The reference image installs `locales`, `libidn2-dev`, `libcrypt-dev`, `gettext` and generates `de_DE.UTF-8`/`fr_FR.UTF-8`.

- [ ] **Step 3: Implement the fake server**

`FakeWhois::start` binds `127.0.0.1:0`, accepts connections, reads the query until `\r\n`, writes the next prepared response and closes. Responses cover: normal record, disclaimer with blank line, ARIN/IANA referral, 4500-byte line, `\r`-only lines, Latin-1 bytes, empty response.

- [ ] **Step 4: Run tests**

Run: `WHOIS_REF_DIR=$PWD/tests/tmp/ref cargo test --test fidelity -- --test-threads=1`
Expected: PASS. Deviations are fixed task by task, not normalized in the harness (except documented macOS differences).

- [ ] **Step 5: Commit**

```bash
git add tests/fidelity.rs tests/support scripts/build-reference.sh
git commit -m "test: add golden fidelity harness against the Debian build"
```

---

### Task 16: Installation, manpages, completions, documentation

**Files:**
- Copy: `reference/whois.1`, `whois.conf.5`, `mkpasswd.1` → `man/`; `reference/whois.bash`, `mkpasswd.bash` → `completions/`
- Create: `Makefile`, `README.md`
- Modify: `.gitignore`

**Interfaces:**
- Makefile targets: `all`, `install`, `install-whois`, `install-mkpasswd`, `install-pos`, `install-bashcomp`, `clean`, `test`
- Variables: `PREFIX ?= /usr`, `DESTDIR`, `LOCALEDIR`, `CONFIG_FILE`, `BASHCOMPDIR`

- [ ] **Step 1: Copy files and write the Makefile**

`Makefile` builds with `cargo build --release`, installs `target/release/whois`/`mkpasswd` to `$(DESTDIR)$(PREFIX)/bin`, manpages to `share/man/man1|man5`, `msgfmt`-generated `.mo` to `share/locale/<lang>/LC_MESSAGES/whois.mo`, completions to `$(BASHCOMPDIR)`. `CONFIG_FILE` and `LOCALEDIR` are passed through to `cargo build` as environment variables.

- [ ] **Step 2: Test the installation**

Run: `make -n install PREFIX=/tmp/whois-prefix | tee /tmp/install.txt && grep -E 'bin/whois|bin/mkpasswd|man1/whois.1|man5/whois.conf.5|locale/de/LC_MESSAGES/whois.mo|whois.bash' /tmp/install.txt`
Expected: all six paths present.

- [ ] **Step 3: Write the README**

README describes: purpose, status (port of 5.6.6), building on Debian (`libidn2-dev`, `libcrypt-dev`, `pkg-config`), building on macOS (`brew install libidn2 libxcrypt gettext`; limited mkpasswd methods without libxcrypt), test commands incl. `WHOIS_REF_DIR`, installation targets and the note that RDAP follows in the next step.

- [ ] **Step 4: Full test run**

Run: `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add Makefile README.md .gitignore man completions
git commit -m "build: add installation targets, manpages and completions"
```

---

## Self-Review Notes

- **Spec coverage:** tables/generation (Task 3), CLI/getopt (2, 12, 14), server selection (6), query/charset/IDN (5, 9), net/timeout/signals (10), disclaimer (7), referrals (8), `whois.conf` (11), mkpasswd (13, 14), i18n/po (1), manpages/completions/install (16), golden tests (15), RDAP seam (`QueryMode`, Task 12).
- **Deliberate omission:** RDAP itself is not a task; the seam is created in Task 12.
- **Order:** Each task builds only on the interfaces of the previous ones; `cargo test --test <name>` can be run independently each time.
