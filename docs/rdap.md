# RDAP: TLD → Base-URL aus dem IANA-Bootstrap

Notiz für den RDAP-Schritt. Die IANA veröffentlicht die RDAP-Bootstrap-Registry
unter <https://data.iana.org/rdap/dns.json>. Das Format ist:

```json
{
  "services": [
    [["kg", "mg"], ["http://rdap.cctld.kg/"]],
    [["com", "net"], ["https://rdap.verisign.com/com/v1/"]]
  ]
}
```

`services[i][0]` ist die Liste der TLDs, `services[i][1]` die Liste der
Base-URLs. Daraus lässt sich die TLD→URL-Tabelle direkt erzeugen:

```sh
curl -s https://data.iana.org/rdap/dns.json |
  jq -r '.services[] as $s | $s[0][] as $tld | [$tld, ($s[1] | join(","))] | @tsv'
```

Als Skript im Repo: `scripts/rdap-tlds.sh`.

Beispielausgabe (Stand 2026-11-28, 1203 TLDs):

```
kg	http://rdap.cctld.kg/
mg	http://rdap.nic.mg/
xn--kpry57d	https://ccrdap.twnic.tw/taiwan/
tw	https://ccrdap.twnic.tw/tw/
samsung	https://nic.samsung/rdap/
xn--cg4bki	https://nic.samsung/rdap/
app	https://pubapi.registry.google/rdap/
```

Hinweise für die spätere Integration:

- Mehrere Base-URLs pro TLD werden mit `,` zusammengefasst; die Reihenfolge
  entspricht der Bootstrap-Datei.
- IDN-TLDs stehen dort bereits in Punycode (`xn--…`), passend zu
  `normalize_domain()`.
- Einige Einträge sind `http://`, nicht `https://`; Redirects und TLS sind
  bei der Auswahl zu berücksichtigen.
- Der Bootstrap ist keine WHOIS-Ersetzung: nicht jede TLD hat RDAP, und die
  Antwort ist JSON statt des historischen Textformats.
- Für einen kompilierten Default (analog zu `tld_serv_list`) würde eine
  kuratierte `data/rdap_defaults`-Liste reichen; der Bootstrap eignet sich
  als Quelle bzw. für einen Laufzeit-Update.

## Modus in dieser Implementierung

RDAP ist ein zusätzlicher Modus; das WHOIS-Verhalten bleibt der Default und
die byte-genauen Golden-Tests bleiben unverändert. Die neuen Optionen stehen
bewusst nicht in `--help`, weil dessen Ausgabe 1:1 dem C-Client entsprechen
soll; dokumentiert sind sie hier.

```sh
whois --rdap example.de          # RDAP erzwingen (Bootstrap/Default-Tabelle)
whois --rdap --json example.de   # Roh-JSON statt der whois-artigen Ausgabe
whois --rdap -h https://rdap.denic.de/ example.de
whois --whois example.de         # WHOIS erzwingen (auch wenn Default RDAP wäre)
```

- `-h` liefert im RDAP-Modus die Base-URL (Schema optional, Default `https`).
- `-p`, `-I`, RIPE-Flags und `whois.conf` erzwingen WHOIS, außer `--rdap`
  steht explizit davor.
- Standardausgabe ist eine WHOIS-artige `Key: value`-Darstellung aus dem
  RDAP-JSON, eingeleitet durch einen `%`-Hinweis, dass sie interpoliert wurde.
  Gemappt werden u. a. `ldhName`/`unicodeName`, `handle`, `port43`,
  Registrar- und Abuse-Entities inkl. Adresse, `publicIds`, Events, Status,
  Nameserver (inkl. Handle, Status, IPs), `secureDNS` mit DS-/DNSKEY-Daten,
  `links`, IDN-Varianten, `redacted`-Einträge sowie Notices/Remarks.
  `--json` liefert stattdessen den unveränderten JSON-Body (für Skripte).
  HTTP-Fehler gehen mit Status 1 auf stderr, Netzwerk-/TLS-Fehler mit Status 2.
- Es gibt keinen automatischen Fallback auf WHOIS.
- Jede RDAP-Anfrage sendet `Accept: application/rdap+json` und
  `User-Agent: whois-rmoriz/<version> (+https://github.com/rmoriz/whois)`.

### Per-TLD-Default

RDAP ist der Default, sobald ein Server bekannt ist: Zuerst wird
`data/rdap_defaults` geprüft, danach der eingebettete IANA-Bootstrap-Snapshot
`data/rdap_bootstrap.tsv`. Der Snapshot wird mit
`scripts/update-rdap-bootstrap.sh` aktualisiert. `--whois`, `-h`, `-p`, `-I`,
RIPE-Flags und `whois.conf` erzwingen weiterhin WHOIS.

TLDs, die im Bootstrap fehlen — aktuell z. B. `.de`, obwohl DENIC RDAP
betreibt — brauchen `-h` oder einen Eintrag in der Default-Tabelle, sonst
bleiben sie bei WHOIS.

`data/rdap_defaults` ist eine opt-in-Tabelle `tld<TAB>base-url`, die beim Build
zu einer Lookup-Tabelle kompiliert wird:

```
de	https://rdap.denic.de/
com	https://rdap.verisign.com/com/v1/
```

Nach dem Eintragen und `cargo build` geht `whois example.de` automatisch über
RDAP, sofern kein `-h`/`-p`/`-I`/RIPE-Flag/`whois.conf`-Treffer WHOIS erzwingt.
Die Tabelle ist standardmäßig leer und dient als Override für TLDs, die der
IANA-Bootstrap nicht kennt. IDN-TLDs werden als `xn--…` eingetragen.

Aktuell werden nur **Domain**-Queries unterstützt. IP- und ASN-Queries nutzen
weiterhin WHOIS; dafür bräuchte es die separaten Bootstrap-Registries
`ipv4.json`/`ipv6.json`/`asn.json`.
