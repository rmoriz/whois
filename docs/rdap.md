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
