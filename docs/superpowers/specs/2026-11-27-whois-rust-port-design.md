# Rust-Port von Debian `whois` 5.6.6 — Design

Datum: 2026-11-27
Status: Entwurf zur Freigabe
Referenz: `reference/` (git clone von salsa.debian.org/md/whois.git, Commit `1024386`, Version 5.6.6)

## 1. Ziel und Warum

Das Debian-Paket `whois` soll als Rust-Implementierung neu entstehen, die sich
für Nutzer, Skripte und Paketierung wie das Original verhält. „1:1“ heißt hier:

- gleiche Kommandozeile und Long-Options, inklusive `getopt_long`-Eigenheiten
- gleiche Ausgabe auf stdout/stderr (byte-gleich), gleiche Exit-Codes
- gleiche Server-Auswahl, Query-Formatierung, Rekursion, Disclaimer-Filter
- gleiche Übersetzungen (`po/`), Manpages und Bash-Completions
- `whois` **und** `mkpasswd` als Binaries

Im zweiten Schritt kommt RDAP als zusätzlicher Modus hinzu, ohne das
bestehende Verhalten zu verändern. RDAP ist **nicht** Teil dieses Designs.

## 2. Nicht-Ziele

- Keine neuen Optionen, keine geänderte Semantik, kein „moderner“ CLI-Umbau.
- Kein RDAP in diesem Schritt (eigenes Design, eigener Plan).
- Keine Windows-Unterstützung. Ziel sind Linux/Debian (primär) und macOS
  (Entwicklung).
- Keine Debian-Paketierung (`debian/`) — Installation über Makefile-Targets.
  Kann später ergänzt werden.
- Keine Async-Runtime. Der Client bleibt ein simpler, blockierender
  Verbindungsablauf wie im Original.

## 3. Randbedingungen

- Lizenz: GPL-2.0-or-later. Der Port ist ein abgeleitetes Werk; alle Dateien
  tragen den passenden SPDX-Header.
- Systembibliotheken dort, wo Verhalten exakt gleich bleiben muss:
  `libidn2` (IDN), `iconv` (Charset), `libxcrypt` (crypt, Linux), POSIX
  `regcomp` (whois.conf). Auf macOS werden diese durch Rust-Fallbacks bzw.
  Systemäquivalente ersetzt, mit dokumentierten Plattformunterschieden.
- Keine Panics im Normalbetrieb. Alle Fehlerpfade enden mit den originalen
  Meldungen und Exit-Codes (whois: 0/1/2; mkpasswd: 0/1/2).

## 4. Betrachtete Ansätze

1. **Zeilengetreue Übersetzung.** Schnell, maximal ähnlich, aber C im
   Rust-Mantel und schlecht pflegbar.
2. **Idiomatischer Neubau.** Schön, aber jede Abweichung bei Server-Auswahl,
   Rekursion, Disclaimer-Erkennung oder Fehlertexten bricht „1:1“.
3. **Behaviour-first-Hybrid (gewählt).** Ablauf und Entscheidungsbäume werden
   faithful portiert; innerhalb der Module wird idiomatisches Rust verwendet
   (Enums, Structs, `Result`, Iteratoren, Tests). Datengetriebene Teile werden
   aus den Original-Listen generiert.

Der gewählte Weg ist 3, mit der Maßgabe: **Rust-Muster wo möglich, Verhalten
unverändert.** Konkret heißt das: Die C-Steuerbytes in den Tabellen werden zu
einem typisierten Enum, die Zustandsmaschinen zu Structs mit Methoden, die
String-Bastelei zu klaren Funktionen — aber die Reihenfolge der Prüfungen,
Texte und Seiteneffekte bleibt identisch.

## 5. Aufbau

Ein Cargo-Paket mit Library und zwei Binaries (kein Workspace nötig; beide
Binaries teilen `getopt`, Fehlerroutinen und i18n):

```
Cargo.toml
build.rs                 # Tabellen + Version + Kataloge generieren
src/lib.rs               # gemeinsame Module
src/bin/whois.rs         # dünner main(), ruft whois::whois::run()
src/bin/mkpasswd.rs      # dünner main(), ruft whois::mkpasswd::run()
src/getopt.rs            # sicherer Wrapper um libc getopt_long
src/i18n.rs              # gettext/ngettext über eingebettete Kataloge
src/error.rs             # err_quit/err_sys-Äquivalente
src/whois/
  cli.rs                 # Options, Env-Merge, usage()
  tables.rs              # vom build.rs erzeugt (include!)
  target.rs              # ServerTarget-Enum + Tabellenzugriff
  guess.rs               # guess_server, whereas, is_asn, in_domain, ...
  ipmath.rs              # myinet_aton, 6to4, teredo, in-addr, ip6.arpa
  normalize.rs           # normalize_domain, split_server_port, IDN
  query.rs               # handle_query, queryformat, query_verisign
  referral.rs            # Referral-Handler + Session-State
  hide.rs                # Disclaimer-State-Machine
  net.rs                 # getaddrinfo, connect-Timeout, alarm, I/O
  recode.rs              # iconv-Wrapper
  config.rs              # whois.conf (POSIX regex)
src/mkpasswd/
  cli.rs
  methods.rs             # Methodentabelle, Salt-/Rounds-Logik
  crypt.rs               # libxcrypt-FFI bzw. Rust-Fallback
data/                    # unveränderte *.list + debian/changelog
po/                      # unveränderte Kataloge
man/                     # whois.1, whois.conf.5, mkpasswd.1
completions/             # whois.bash, mkpasswd.bash
tests/                   # Golden-/Fidelity-Tests
```

`data/`, `po/`, `man/`, `completions/` werden aus `reference/` übernommen und
bleiben unverändert. Updates aus dem C-Repo sind damit reine Dateikopien.

## 6. Daten und Generierung

`build.rs` liest die Original-Listen und erzeugt Rust-Statics. Die Logik
spiegelt die Perl-Generatoren exakt:

- `tld_serv_list` → `&[(&str, ServerTarget)]`; Sonderfälle `WEB`, `VERISIGN`,
  `NONE`, `RECURSIVE`, `ARPA`, `IP6` werden zu Enum-Varianten. Die zwei
  Hosts, die in `make_tld_serv.pl` hart rekursiv markiert werden
  (`whois.flexireg.net`, `whois.nixiregistry.in`), werden ebenfalls dort
  abgebildet.
- `ip_del_list` + `ip_del_recovered.h`-Daten → sortierte `(net, mask, target)`
  Liste. `ip_del_recovered.h` bleibt als Datenquelle erhalten (kein
  CSV-Werkzeug nötig).
- `ip6_del_list` → `(net, masklen, target)`.
- `as_del_list` → `(first, last, target)`; die Sortiertheits-Invariante wird
  beim Build geprüft.
- `new_gtlds_list`, `nic_handles_list`, `servers_charset_list` → einfache
  Tabellen.
- `debian/changelog` → `VERSION` und `IDSTRING` mit derselben Regex wie
  `make_version_h.pl`; ein Test vergleicht mit `CARGO_PKG_VERSION`.

Die C-Steuerbytes (`\x01`, `\x03` … `\x0E`) werden **nicht** als Bytes durch
den Rust-Code geschleust, sondern beim Build in `ServerTarget` übersetzt. Das
Verhalten (inkl. `server[0] < ' '`-Dispatch) bleibt identisch, weil das Enum
dieselben Fälle unterscheidet.

## 7. CLI-Parsing

Der C-Code ruft die Plattform-`getopt_long` auf. Statt sie nachzubauen (und
dabei Abkürzungen, Permutation, `POSIXLY_CORRECT`, Mehrdeutigkeitsfehler und
die lokalisierten libc-Meldungen nachbilden zu müssen), ruft der Port
dieselbe Funktion über einen kleinen, sicheren Wrapper auf. Das ist die
exakteste Lösung: Referenz und Port verhalten sich schon deshalb gleich,
weil sie denselben Parser benutzen — inklusive der Meldungen aus `libc.mo`.

Der Wrapper:

- baut aus den (ggf. um `WHOIS_OPTIONS`/`MKPASSWD_OPTIONS` erweiterten)
  Rust-Argumenten ein `argv`-Array aus `CString`s,
- ruft `libc::getopt_long` mit demselben `optstring`, denselben
  `struct option`-Einträgen und demselben `longindex`-Verhalten auf,
- liefert eine geordnete Liste von `ParsedOpt { code, arg }`, damit die
  whois-Logik RIPE-Flags in derselben Reihenfolge in den `fstring` bauen kann
  wie das Original,
- setzt `optind`-Semantik für die verbleibenden Positionsargumente um.

`usage()`-Texte werden 1:1 aus dem C-Quelltext übernommen und über die
i18n-Schicht übersetzt; die getopt-Diagnosen selbst kommen unverändert von
libc. Der Wrapper wird mit Tests gegen die C-Referenz abgesichert
(Abkürzungen, `--opt=value`, `--`, Permutation, Fehlerfälle).

## 8. Kernlogik `whois`

- **Initialisierung:** `setlocale(LC_ALL, "")`, Signal-Handler für TERM/INT,
  `alarm(60)` pro Verbindung, `WHOIS_HIDE`.
- **Normalisierung:** abschließende Punkte/Blanks entfernen; IDN nur auf das
  letzte Token; führendes `!` überspringt IDN.
- **Server-Auswahl:** `-h`/`-p`/`-I`/`WHOIS_SERVER`, `whois.conf`, sonst
  `guess_server` mit exakt der C-Reihenfolge: IPv6/RPSL → E-Mail →
  TLD/new-gTLD → ASN/NIC-Handle → IPv4 → TLD-Liste → new-gTLD →
  NIC-Handle-Präfixe/Suffixe → unbekannt.
- **Query-Formatierung:** RIPE-Client-Tag `-V Md<version>`, RIPE-Flags,
  charset-spezifische Zusatzoptionen, DENIC-/DK-Sonderfälle, AD.JP-ASN,
  ARIN-Präfixe (`a `, `n + `, `r + = `), japanisches `/e`.
- **Rekursion:** `Found a referral to …` und rekursiver Aufruf, außer bei
  `--no-recursion` oder Queries mit Leerzeichen. Kein künstliches Depth-Limit
  (wie im Original).
- **Referral-Erkennung:** APNIC-, ARIN-, IANA-, Verisign- und rekursive
  Registry-Handler. Die C-Handler nutzen `static`-Zustand; dieser lebt im Port
  in einem `Session`-Struct, das über die Rekursion hinweg geteilt wird — das
  reproduziert das Originalverhalten inklusive des Zustands über mehrere
  Queries.
- **Disclaimer-Filter:** exakte State-Machine (`HIDE_DISABLED`,
  `HIDE_NOT_STARTED`, Index, `HIDE_TO_THE_END`), inklusive der
  „Catastrophic error“-Erkennung.
- **I/O:** Query wird als `<query>\r\n` geschrieben. Antwort wird in
  1999-Byte-Stücken gelesen (`fgets(buf, 2000)`-Semantik), am ersten `\r`
  oder `\n` abgeschnitten und mit `\n` ausgegeben. Das ist wichtig für lange
  Zeilen und muss byte-genau erhalten bleiben.
- **Netzwerk:** `getaddrinfo` mit `AI_ADDRCONFIG|AI_IDN`, `nicname` als
  Default-Service, 10 s Connect-Timeout pro Adresse außer der letzten (dort
  kein Timeout), Gesamt-Timeout 60 s über `alarm`. Fehlertexte wie
  `getaddrinfo(%s): %s`, `connect: %s`.
- **whois.conf:** `CONFIG_FILE` zur Build-Zeit (Default `/etc/whois.conf`),
  POSIX-ERE via `regcomp`/`regexec` (`REG_EXTENDED|REG_ICASE|REG_NOSUB`) und
  `regerror`-Texte. Kein `regex`-Crate, weil dessen Syntax und Fehlertexte
  abweichen.

## 9. Charset, IDN, Übersetzungen

- **Charset:** `recode.rs` kapselt `iconv_open(nl_langinfo(CODESET),
  server_charset)` und die exakte Fehlerbehandlung (EILSEQ/EINVAL: Byte
  unverändert durchreichen; E2BIG: Puffer verdoppeln). Ohne konfigurierten
  Server-Charset wird direkt geschrieben.
- **IDN:** Standard ist `libidn2` per FFI mit `idn2_lookup_ul(...,
  IDN2_NONTRANSITIONAL)`. Feature `pure-idn` ersetzt das durch das `idna`-Crate;
  das ist ein dokumentierter Fallback für Plattformen ohne libidn2, nicht der
  Debian-Default.
- **i18n:** `build.rs` parst `po/*.po` und erzeugt eingebettete Kataloge.
  `i18n.rs` implementiert `gettext`/`ngettext` mit derselben Sprachauswahl wie
  glibc (`LANGUAGE`, `LC_ALL`, `LC_MESSAGES`, `LANG`; `C`/`POSIX` → Englisch)
  und wertet die `Plural-Forms`-Ausdrücke der Kataloge aus. Die `.mo`-Dateien
  werden zusätzlich gebaut und nach `share/locale` installiert; das Binary
  nutzt die eingebetteten Kataloge, damit es auch ohne Installation korrekt
  übersetzt. Ausgabe-Bytes entsprechen dem Original (Kataloge sind UTF-8).

## 10. `mkpasswd`

- Methodentabelle spiegelt die `#ifdef`-Logik: auf libxcrypt `auto`,
  `yescrypt`, `scrypt`, `bcrypt`/`bcrypt_a`, `sha512crypt`, `sha256crypt`,
  `sunmd5`, `md5crypt`, Aliase `des`/`md5`/`sha-256`/`sha-512`, `descrypt`,
  `sm3crypt`, `sm3_yescrypt`, `gost_yescrypt`, `nt`; `bsdicrypt` nur wo
  verfügbar.
- Salt-/Rounds-Logik, Prefix-Erkennung (`$…$` als direkter Prefix),
  Längen- und Zeichenprüfung, `-S`, `-R`, `-P`, `-s`, `-5`, `-m`/`-H`,
  `--help`, `--version`, Methodenliste — inklusive der `ngettext`-Meldungen.
- Passwort: Argument, `-P`-FD (Zeile bis `\n`/`\r`), sonst `readpassphrase`
  bzw. `getpass` mit Prompt `Password: `.
- `crypt`/`crypt_gensalt` über libxcrypt-FFI. Kanonisch ist das
  Debian-Verhalten; auf macOS wird libxcrypt verwendet, wenn vorhanden
  (z. B. Homebrew). Fehlt es, implementieren Rust-Fallbacks dieselben
  Methoden, soweit möglich (`pwhash` deckt md5crypt, sha256/512crypt,
  bcrypt, bsdi und des ab; yescrypt/scrypt/sm3/nt fehlen dort). Die
  Methodenliste folgt weiterhin der libxcrypt-Liste, nicht implementierbare
  Methoden fehlen und werden dokumentiert. Der Default bleibt `auto`; ohne
  libxcrypt fällt `auto` auf `sha512crypt` zurück, weil `pwhash` kein
  yescrypt liefert. Das ist die einzige bewusste Plattformabweichung.
- Zufall für Salts aus `getrandom`/`/dev/urandom`; `crypt_gensalt` bekommt
  64 Byte Entropie wie im Original.

## 11. Installation

Makefile mit denselben Zielen und Variablen wie upstream (`PREFIX`,
`DESTDIR`, `LOCALEDIR`, `CONFIG_FILE`, `BASHCOMPDIR`):

- `install-whois`, `install-mkpasswd`, `install-pos`, `install-bashcomp`
- Binaries nach `$(PREFIX)/bin`, Manpages nach `share/man/man1|man5`,
  `.mo` nach `share/locale/<lang>/LC_MESSAGES/whois.mo`, Completions nach
  `$(BASHCOMPDIR)`.
- `CONFIG_FILE`/`LOCALEDIR` werden als `cargo:rustc-env` an den Build
  gereicht, damit ein Paketbau dieselben Pfade setzen kann.

## 12. Test- und Fidelity-Strategie

Das ist der Kern des Projekts: „1:1“ wird gemessen, nicht behauptet.

1. **Golden Harness** (`tests/fidelity`):
   - **Kanonische Referenz ist der Debian-Build**, nicht das nackte
     Makefile: `make CONFIG_FILE=<testpfad> HAVE_ICONV=1` und ein
     `DESTDIR`-Staging der `po/`-Kataloge, damit dieselben Features aktiv
     sind, die das Design portiert (Charset-Recode, `whois.conf`,
     Übersetzungen). `/etc/whois.conf` wird nie angefasst; der Test setzt
     einen kontrollierten Pfad.
   - Die byte-genauen Golden-Tests laufen in einem Debian-Container (glibc,
     libidn2, libxcrypt), weil nur dort die Referenz dieselben
     Plattformbausteine hat wie der Debian-Build. macOS baut die Referenz
     lokal mit angepassten Flags für eine Teilmenge; bekannte
     Plattformdifferenzen (libiconv, libc-getopt, kein ENABLE_NLS im
     C-macOS-Build) werden dort normalisiert bzw. übersprungen.
   - Lokaler Fake-Whois-Server (Rust, TCP) spielt vorbereitete Antworten ab:
     normale Records, Disclaimer-Blöcke, Referrals, sehr lange Zeilen,
     CRLF/LF, Nicht-UTF-8-Bytes, leere Antworten, Abbrüche.
   - Matrix aus Argumenten, Env (`WHOIS_OPTIONS`, `WHOIS_HIDE`,
     `WHOIS_SERVER`), Locales und Query-Typen.
   - Vergleich von stdout, stderr und Exit-Code byte-genau, inklusive
     lokalisierter getopt-Meldungen.
2. **Tabellen-Test:** `perl`-Generatoren auf denselben Listen laufen lassen
   und die erzeugten C-Header gegen die Rust-Tabellen vergleichen.
3. **Parser-/Mathe-Tests:** `is_asn`, `myinet_aton`, 6to4/Teredo/in-addr/
   ip6.arpa, `in_domain`, `split_server_port`, `normalize_domain` mit den
   Randfällen aus dem C-Code (z. B. `%x`-Scanning, `/`-Suffixe, `AS 123`).
4. **mkpasswd:** deterministische Vergleiche mit `-S` für alle auf beiden
   Seiten verfügbaren Methoden; Fehlerfälle (Salt-Länge, ungültige Zeichen,
   unbekannte Methode, FD-Fehler) inklusive Meldungen und Exit-Codes.
5. **i18n:** Für jede `po`-Sprache `LANG=…` setzen und Hilfe-/Fehlertexte
   gegen die C-Referenz vergleichen.
6. **CI:** `cargo fmt --check`, `clippy -D warnings`, `cargo test`; Linux-Job
   mit libidn2/libxcrypt, macOS-Job mit Fallbacks.

## 13. RDAP (zweiter Schritt)

Nicht in diesem Design. Der Port bekommt aber eine saubere Naht: Die
Query-Ausführung wird hinter einem `QueryMode`-Enum gekapselt
(`Whois` heute, `Rdap` später), und die CLI bleibt erweiterbar, ohne
bestehende Optionen zu verändern. RDAP erhält ein eigenes Design mit
HTTP-Client, JSON-Parsing, Bootstrap/Registry-Auswahl und Ausgabeformat.

## 14. Offene Punkte und Builder-Entscheidungen

- Kanonisch ist der Debian-Build mit `CONFIG_FILE`, `HAVE_ICONV` und
  gestagten `po/`-Katalogen; Golden-Tests laufen dafür im Debian-Container.
- macOS ist Entwicklungsplattform: es baut und läuft, mit libidn2/libxcrypt
  wenn vorhanden und Rust-Fallbacks sonst. Abweichungen werden dokumentiert,
  sind aber nicht die Messlatte.
- `pure-idn`/Rust-crypt-Fallbacks sind Komfort, nicht der Fidelity-Default.
- Debian-Paketierung ist ausgeklammert; falls gewünscht, später ergänzen.
- Ob `mkpasswd` auf macOS das libxcrypt-`auto`-Verhalten exakt nachbilden
  kann, hängt von libxcrypt ab; ohne es ist `sha512crypt` der
  `auto`-Fallback. Nicht unterstützte Methoden werden dort ehrlich nicht
  angeboten.
