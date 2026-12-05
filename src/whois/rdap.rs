// SPDX-License-Identifier: GPL-2.0-or-later
//! RDAP queries: TLD lookup and the small HTTPS client.

use crate::whois::target;
use crate::whois::text;
use std::fmt::Write as _;
use std::io::Write;

/// Returns the opt-in RDAP base URL for a normalized query.
pub fn base_for(query: &[u8]) -> Option<&'static str> {
    lookup_base_in(target::rdap_defaults(), query)
}

/// Returns the IANA bootstrap base URL for a normalized query.
pub fn bootstrap_for(query: &[u8]) -> Option<&'static str> {
    lookup_base_in(target::rdap_bootstrap(), query)
}

/// Returns the first base URL whose suffix matches `query`.
pub fn lookup_base_in<'a>(table: &'a [(&'a str, &'a str)], query: &[u8]) -> Option<&'a str> {
    lookup_in(table, query).map(first_url)
}

fn first_url(base: &str) -> &str {
    base.split(',').next().unwrap_or(base).trim()
}

/// Returns the base URL of the first entry whose TLD matches `query`.
pub fn lookup_in<'a>(table: &'a [(&'a str, &'a str)], query: &[u8]) -> Option<&'a str> {
    table
        .iter()
        .find(|(tld, _)| {
            !tld.is_empty()
                && (query.eq_ignore_ascii_case(tld.as_bytes()) || text::in_domain(query, tld))
        })
        .map(|(_, base)| *base)
}

/// Output and recursion options for one RDAP run.
#[derive(Debug, Clone, Copy)]
pub struct Options {
    /// Print the server, URL and referral notices.
    pub verbose: bool,
    /// Print the raw JSON body instead of the WHOIS-like view.
    pub raw_json: bool,
    /// Do not follow a `rel: related` referral.
    pub no_recursion: bool,
}

/// Queries `{base}/domain/{domain}` and writes a WHOIS-like rendering.
pub fn run(base: &str, domain: &[u8], options: Options) -> i32 {
    if domain.is_empty() || domain.contains(&b' ') {
        write_stderr(b"rdap: the query must be a single domain name\n");
        return 1;
    }

    let base = with_scheme(base);
    let url = object_url(&base, "domain", domain);
    if options.verbose {
        write_stdout(format!("Using RDAP server {base}.\n").as_bytes());
        write_stdout(format!("Query URL: {url}\n\n").as_bytes());
    }

    match fetch(&base, domain) {
        Ok(fetched) => {
            if options.verbose && fetched.retried {
                write_stdout(format!("Query URL: {}\n\n", fetched.url).as_bytes());
            }
            let status = fetched.response.status_code;
            let body = fetched.response.into_bytes();
            emit(status, &body, &fetched.url, options)
        }
        Err(error) => {
            write_stderr(format!("rdap: {error}\n").as_bytes());
            2
        }
    }
}

struct Fetched {
    url: String,
    response: minreq::Response,
    retried: bool,
}

/// Fetches a domain record and, when the registry has no such domain, retries
/// the same name as a nameserver object. WHOIS servers decide the object class
/// themselves, so names like `ns1.example.com` resolve to a host record; RDAP
/// needs the `/nameserver/` interface instead. Registries differ on rejecting a
/// multi-label domain path: Verisign says 404, PIR says 400.
fn fetch(base: &str, query: &[u8]) -> Result<Fetched, minreq::Error> {
    let domain_url = object_url(base, "domain", query);
    let response = request(&domain_url)?;
    if matches!(response.status_code, 400 | 404) {
        let nameserver_url = object_url(base, "nameserver", query);
        if let Ok(nameserver) = request(&nameserver_url) {
            if (200..300).contains(&nameserver.status_code) {
                return Ok(Fetched {
                    url: nameserver_url,
                    response: nameserver,
                    retried: true,
                });
            }
        }
    }
    Ok(Fetched {
        url: domain_url,
        response,
        retried: false,
    })
}

fn object_url(base: &str, class: &str, query: &[u8]) -> String {
    format!(
        "{}/{class}/{}",
        base.trim_end_matches('/'),
        percent_encode(query)
    )
}

fn request(url: &str) -> Result<minreq::Response, minreq::Error> {
    minreq::get(url)
        .with_header("Accept", "application/rdap+json")
        .with_header(
            "User-Agent",
            format!(
                "whois-rmoriz/{} (+https://github.com/rmoriz/whois)",
                env!("CARGO_PKG_VERSION")
            ),
        )
        .with_timeout(30)
        .with_max_redirects(5)
        .send()
}

fn with_scheme(base: &str) -> String {
    let base = base.trim();
    if base.starts_with("http://") || base.starts_with("https://") {
        base.to_string()
    } else {
        format!("https://{base}")
    }
}

fn emit(status: u16, body: &[u8], source: &str, options: Options) -> i32 {
    if !(200..300).contains(&status) {
        return emit_error(status, body, source, options);
    }
    if options.raw_json {
        write_stdout(body);
        return 0;
    }
    let value = match serde_json::from_slice::<serde_json::Value>(body) {
        Ok(value) => value,
        Err(error) => {
            write_stderr(format!("rdap: cannot interpolate response: {error}\n").as_bytes());
            write_stdout(body);
            return 1;
        }
    };
    let (value, contacts) = follow_referral(value, source, options);
    write_stdout(render(&value, source, contacts.as_deref()).as_bytes());
    0
}

/// Renders the response of a query that did not return an object.
///
/// "No such object" is a successful query: the WHOIS half prints the
/// registry's "No match" and exits 0, so a 404 must not turn into a failure
/// here either. Every other status is an error.
fn emit_error(status: u16, body: &[u8], source: &str, options: Options) -> i32 {
    if options.raw_json {
        write_stdout(body);
    } else {
        write_stdout(error_view(status, body, source).as_bytes());
    }
    i32::from(status != 404)
}

/// The registry's own wording, `%`-prefixed like the successful view. The
/// notice boilerplate is left out: on an error it only buries the message.
fn error_view(status: u16, body: &[u8], source: &str) -> String {
    use serde_json::Value;

    let mut out = String::new();
    out.push_str("% RDAP source: ");
    push_field_line(&mut out, source);

    let value = serde_json::from_slice::<Value>(body).ok();
    let title = value.as_ref().and_then(|value| text(value, "title"));
    let status_line = match title {
        Some(title) => format!("HTTP {status} {title}"),
        None => format!("HTTP {status}"),
    };
    comment(&mut out, &status_line);

    let mut described = false;
    if let Some(descriptions) = value
        .as_ref()
        .and_then(|value| value.get("description"))
        .and_then(Value::as_array)
    {
        for line in descriptions
            .iter()
            .filter_map(Value::as_str)
            .flat_map(str::lines)
        {
            comment(&mut out, line);
            described = true;
        }
    }
    if !described {
        comment(&mut out, "Run with --json to see the raw response.");
    }
    out
}

/// Merges registrant/technical contacts from one `rel: related` RDAP record
/// when the registry record has none. Raw JSON output is never modified.
fn follow_referral(
    mut value: serde_json::Value,
    source: &str,
    options: Options,
) -> (serde_json::Value, Option<String>) {
    if options.no_recursion || !collect_contacts(&value).is_empty() {
        return (value, None);
    }
    let Some(related) = related_url(&value, source) else {
        return (value, None);
    };
    if options.verbose {
        write_stdout(format!("Following RDAP referral to {}.\n", printable(&related)).as_bytes());
    }
    let next = match request(&related) {
        Ok(response) if (200..300).contains(&response.status_code) => {
            match serde_json::from_slice::<serde_json::Value>(&response.into_bytes()) {
                Ok(next) if next.get("objectClassName").is_some() => Some(next),
                _ => None,
            }
        }
        _ => None,
    };
    let Some(next) = next else {
        return (value, None);
    };
    let contacts = collect_contacts(&next);
    if contacts.is_empty() {
        return (value, None);
    }

    if let Some(entities) = value
        .get_mut("entities")
        .and_then(serde_json::Value::as_array_mut)
    {
        entities.extend(contacts);
    } else {
        value["entities"] = serde_json::Value::Array(contacts);
    }
    if let Some(redacted) = next
        .get("redacted")
        .and_then(serde_json::Value::as_array)
        .filter(|redacted| !redacted.is_empty())
    {
        if let Some(base) = value
            .get_mut("redacted")
            .and_then(serde_json::Value::as_array_mut)
        {
            base.extend(redacted.iter().cloned());
        } else {
            value["redacted"] = serde_json::Value::Array(redacted.clone());
        }
    }
    (value, Some(related))
}

/// Collects entities with a registrant or technical role, including nested
/// entities. The caller only uses this to decide whether to follow a referral
/// and to copy contacts into the registry record.
fn collect_contacts(value: &serde_json::Value) -> Vec<serde_json::Value> {
    fn is_contact(entity: &serde_json::Value) -> bool {
        entity
            .get("roles")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|roles| {
                roles
                    .iter()
                    .filter_map(serde_json::Value::as_str)
                    .any(|role| {
                        role.eq_ignore_ascii_case("registrant")
                            || role.eq_ignore_ascii_case("technical")
                    })
            })
    }

    fn walk(entity: &serde_json::Value, out: &mut Vec<serde_json::Value>) {
        if is_contact(entity) {
            out.push(entity.clone());
        } else if let Some(children) = entity.get("entities").and_then(serde_json::Value::as_array)
        {
            for child in children {
                walk(child, out);
            }
        }
    }

    let mut contacts = Vec::new();
    if let Some(entities) = value.get("entities").and_then(serde_json::Value::as_array) {
        for entity in entities {
            walk(entity, &mut contacts);
        }
    }
    contacts
}

fn printable(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect()
}

fn related_url(value: &serde_json::Value, source: &str) -> Option<String> {
    let links = value.get("links")?.as_array()?;
    links.iter().find_map(|link| {
        if !link
            .get("rel")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|rel| rel.eq_ignore_ascii_case("related"))
        {
            return None;
        }
        if !link
            .get("type")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|kind| kind.starts_with("application/rdap+json"))
        {
            return None;
        }
        let href = link.get("href").and_then(serde_json::Value::as_str)?;
        if !(href.starts_with("http://") || href.starts_with("https://")) || href == source {
            return None;
        }
        Some(href.to_string())
    })
}

/// Renders an RDAP domain object in the familiar `Key: value` WHOIS style.
pub fn render(value: &serde_json::Value, source: &str, contacts: Option<&str>) -> String {
    use serde_json::Value;

    let mut out = String::new();
    out.push_str(
        "% This response was interpolated from RDAP JSON, not retrieved from a WHOIS server.\n",
    );
    writeln!(out, "% RDAP source: {source}").expect("write to String");
    if let Some(contacts) = contacts {
        out.push_str("% RDAP contacts: ");
        push_field_line(&mut out, contacts);
    }
    if let Some(class) = text(value, "objectClassName") {
        out.push_str("% RDAP object: ");
        push_field_line(&mut out, &class);
    }
    if let Some(conformance) = value.get("rdapConformance").and_then(Value::as_array) {
        let names: Vec<&str> = conformance.iter().filter_map(Value::as_str).collect();
        if !names.is_empty() {
            out.push_str("% RDAP conformance: ");
            push_field_line(&mut out, &names.join(", "));
        }
    }
    render_redactions(&mut out, value);

    for key in ["notices", "remarks"] {
        if let Some(items) = value.get(key).and_then(Value::as_array) {
            for item in items {
                let title = item
                    .get("title")
                    .and_then(Value::as_str)
                    .unwrap_or("Notice");
                out.push_str("%\n");
                comment(&mut out, title);
                if let Some(descriptions) = item.get("description").and_then(Value::as_array) {
                    for description in descriptions.iter().filter_map(Value::as_str) {
                        for line in description.lines() {
                            comment(&mut out, line);
                        }
                    }
                }
                if let Some(links) = item.get("links").and_then(Value::as_array) {
                    for link in links {
                        let href = link.get("href").and_then(Value::as_str).unwrap_or("");
                        comment(&mut out, href);
                    }
                }
            }
        }
    }
    out.push('\n');

    if text(value, "objectClassName").as_deref() == Some("nameserver") {
        render_nameserver(&mut out, value);
        render_footer(&mut out, value);
        return out;
    }

    let ldh_name = text(value, "ldhName");
    let unicode_name = text(value, "unicodeName");
    field(&mut out, "Domain Name", ldh_name.clone());
    if unicode_name != ldh_name {
        field(&mut out, "Unicode Name", unicode_name);
    }
    field(&mut out, "Registry Domain ID", text(value, "handle"));
    field(&mut out, "WHOIS Server", text(value, "port43"));
    render_public_ids(&mut out, value, "Domain");

    if let Some(entities) = value.get("entities").and_then(Value::as_array) {
        for entity in entities {
            render_entity(&mut out, entity, None);
        }
    }

    render_events(&mut out, value);
    render_status(&mut out, value, "Domain Status");
    render_variants(&mut out, value);
    render_nameservers(&mut out, value);
    render_dnssec(&mut out, value);

    render_footer(&mut out, value);

    out
}

/// Renders the `events` array with the WHOIS date labels.
fn render_events(out: &mut String, value: &serde_json::Value) {
    use serde_json::Value;

    let events = value
        .get("events")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for (action, label) in [
        ("registration", "Creation Date"),
        ("last changed", "Updated Date"),
        ("expiration", "Registry Expiry Date"),
        ("transfer", "Transfer Date"),
        ("last update of RDAP database", "RDAP Last Update"),
    ] {
        if let Some(date) = event_date(&events, action) {
            field(out, label, Some(date.to_string()));
        }
    }
    for event in &events {
        let action = event
            .get("eventAction")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !matches!(
            action,
            "registration"
                | "last changed"
                | "expiration"
                | "transfer"
                | "last update of RDAP database"
        ) {
            let label = format!(
                "Event {}",
                if action.is_empty() { "unknown" } else { action }
            );
            field(
                out,
                &label,
                event
                    .get("eventDate")
                    .and_then(Value::as_str)
                    .map(str::to_string),
            );
        }
    }
}

/// Renders the `status` array under the given WHOIS label.
fn render_status(out: &mut String, value: &serde_json::Value, label: &str) {
    use serde_json::Value;

    if let Some(statuses) = value.get("status").and_then(Value::as_array) {
        for status in statuses.iter().filter_map(Value::as_str) {
            field(out, label, Some(status.to_string()));
        }
    }
}

/// Renders the IDN `variants` array.
fn render_variants(out: &mut String, value: &serde_json::Value) {
    use serde_json::Value;

    let Some(variants) = value.get("variants").and_then(Value::as_array) else {
        return;
    };
    for variant in variants {
        let Some(name) = variant.get("ldhName").and_then(Value::as_str) else {
            continue;
        };
        let relations = variant
            .get("relation")
            .and_then(Value::as_array)
            .map(|relations| {
                relations
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default();
        field(
            out,
            "IDN Variant",
            Some(if relations.is_empty() {
                name.to_string()
            } else {
                format!("{name} ({relations})")
            }),
        );
    }
}

/// Renders the `nameservers` array of a domain object.
fn render_nameservers(out: &mut String, value: &serde_json::Value) {
    use serde_json::Value;

    let Some(nameservers) = value.get("nameservers").and_then(Value::as_array) else {
        return;
    };
    for nameserver in nameservers {
        if let Some(name) = nameserver.get("ldhName").and_then(Value::as_str) {
            field(out, "Name Server", Some(name.to_string()));
        }
        if let Some(handle) = nameserver.get("handle").and_then(Value::as_str) {
            field(out, "Name Server Handle", Some(handle.to_string()));
        }
        if let Some(statuses) = nameserver.get("status").and_then(Value::as_array) {
            for status in statuses.iter().filter_map(Value::as_str) {
                field(out, "Name Server Status", Some(status.to_string()));
            }
        }
        if let Some(addresses) = nameserver.get("ipAddresses").and_then(Value::as_object) {
            for key in ["v4", "v6"] {
                if let Some(list) = addresses.get(key).and_then(Value::as_array) {
                    for address in list.iter().filter_map(Value::as_str) {
                        field(out, "Name Server IP", Some(address.to_string()));
                    }
                }
            }
        }
    }
}

/// Renders the `secureDNS` object.
fn render_dnssec(out: &mut String, value: &serde_json::Value) {
    use serde_json::Value;

    let Some(dnssec) = value.get("secureDNS") else {
        return;
    };
    let zone = dnssec
        .get("zoneSigned")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let delegation = dnssec
        .get("delegationSigned")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let state = if delegation {
        "signedDelegation"
    } else if zone {
        "signed"
    } else {
        "unsigned"
    };
    field(out, "DNSSEC", Some(state.to_string()));

    if let Some(ds_data) = dnssec.get("dsData").and_then(Value::as_array) {
        for ds in ds_data {
            let key_tag = ds.get("keyTag").and_then(Value::as_u64);
            let algorithm = ds.get("algorithm").and_then(Value::as_u64);
            let digest_type = ds.get("digestType").and_then(Value::as_u64);
            let digest = ds.get("digest").and_then(Value::as_str);
            if let (Some(key_tag), Some(algorithm), Some(digest_type), Some(digest)) =
                (key_tag, algorithm, digest_type, digest)
            {
                field(
                    out,
                    "DS Data",
                    Some(format!("{key_tag} {algorithm} {digest_type} {digest}")),
                );
            }
        }
    }
    if let Some(key_data) = dnssec.get("keyData").and_then(Value::as_array) {
        for key in key_data {
            let flags = key.get("flags").and_then(Value::as_u64);
            let protocol = key.get("protocol").and_then(Value::as_u64);
            let algorithm = key.get("algorithm").and_then(Value::as_u64);
            let public_key = key.get("publicKey").and_then(Value::as_str);
            if let (Some(flags), Some(protocol), Some(algorithm), Some(public_key)) =
                (flags, protocol, algorithm, public_key)
            {
                field(
                    out,
                    "DNSKEY Data",
                    Some(format!("{flags} {protocol} {algorithm} {public_key}")),
                );
            }
        }
    }
}

/// Renders a top-level RDAP nameserver object. WHOIS servers answer a host
/// query with `Server Name` and `IP Address` lines, so keep those labels.
fn render_nameserver(out: &mut String, value: &serde_json::Value) {
    use serde_json::Value;

    let ldh_name = text(value, "ldhName");
    let unicode_name = text(value, "unicodeName");
    field(out, "Server Name", ldh_name.clone());
    if unicode_name != ldh_name {
        field(out, "Unicode Name", unicode_name);
    }
    field(out, "Server Handle", text(value, "handle"));

    if let Some(addresses) = value.get("ipAddresses").and_then(Value::as_object) {
        for key in ["v4", "v6"] {
            if let Some(list) = addresses.get(key).and_then(Value::as_array) {
                for address in list.iter().filter_map(Value::as_str) {
                    field(out, "IP Address", Some(address.to_string()));
                }
            }
        }
    }

    if let Some(entities) = value.get("entities").and_then(Value::as_array) {
        for entity in entities {
            render_entity(out, entity, None);
        }
    }

    let events = value
        .get("events")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if let Some(date) = event_date(&events, "last update of RDAP database") {
        field(out, "RDAP Last Update", Some(date.to_string()));
    }
    for event in &events {
        let action = event
            .get("eventAction")
            .and_then(Value::as_str)
            .unwrap_or("");
        if action != "last update of RDAP database" {
            let label = format!(
                "Event {}",
                if action.is_empty() { "unknown" } else { action }
            );
            field(
                out,
                &label,
                event
                    .get("eventDate")
                    .and_then(Value::as_str)
                    .map(str::to_string),
            );
        }
    }

    if let Some(statuses) = value.get("status").and_then(Value::as_array) {
        for status in statuses.iter().filter_map(Value::as_str) {
            field(out, "Server Status", Some(status.to_string()));
        }
    }
}

fn render_footer(out: &mut String, value: &serde_json::Value) {
    use serde_json::Value;

    if let Some(links) = value.get("links").and_then(Value::as_array) {
        for link in links {
            let href = link.get("href").and_then(Value::as_str).unwrap_or("");
            let rel = link.get("rel").and_then(Value::as_str).unwrap_or("related");
            field(out, "RDAP Link", Some(format!("{rel} {href}")));
        }
    }
}

/// Lists the fields the registry withheld from the record. This is metadata,
/// so it belongs with the header instead of trailing the rendered object.
fn render_redactions(out: &mut String, value: &serde_json::Value) {
    use serde_json::Value;

    if let Some(redacted) = value.get("redacted").and_then(Value::as_array) {
        for item in redacted {
            comment(out, &format!("Registry redaction: {}", redacted_name(item)));
            if let Some(reason) = item.get("reason").and_then(Value::as_str) {
                comment(out, reason);
            }
            if let Some(path) = item.get("prePath").and_then(Value::as_str) {
                comment(out, &format!("Registry redaction path: {path}"));
            }
        }
    }
}

fn render_entity(out: &mut String, entity: &serde_json::Value, inherited: Option<&str>) {
    let roles = entity
        .get("roles")
        .and_then(serde_json::Value::as_array)
        .map(|roles| {
            roles
                .iter()
                .filter_map(serde_json::Value::as_str)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let is_registrar = roles.contains(&"registrar");
    let is_abuse = roles.contains(&"abuse");
    let label = if is_registrar {
        "Registrar".to_string()
    } else if is_abuse {
        match inherited {
            Some("Registrar") => "Registrar Abuse Contact".to_string(),
            _ => "Abuse Contact".to_string(),
        }
    } else if roles.contains(&"registrant") {
        "Registrant".to_string()
    } else if roles.contains(&"administrative") {
        "Admin".to_string()
    } else if roles.contains(&"technical") {
        "Tech".to_string()
    } else if roles.contains(&"billing") {
        "Billing".to_string()
    } else {
        "Entity".to_string()
    };

    if is_registrar {
        render_registrar(out, entity);
    } else if is_abuse {
        render_abuse(out, entity, &label);
    } else {
        render_contact(out, entity, &label);
    }

    if let Some(remarks) = entity.get("remarks").and_then(serde_json::Value::as_array) {
        for remark in remarks {
            let title = remark
                .get("title")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("Remark");
            comment(out, &format!("{label}: {title}"));
            if let Some(descriptions) = remark
                .get("description")
                .and_then(serde_json::Value::as_array)
            {
                for description in descriptions.iter().filter_map(serde_json::Value::as_str) {
                    for line in description.lines() {
                        comment(out, line);
                    }
                }
            }
        }
    }

    if let Some(children) = entity.get("entities").and_then(serde_json::Value::as_array) {
        let context = if is_registrar {
            Some("Registrar")
        } else {
            inherited
        };
        for child in children {
            render_entity(out, child, context);
        }
    }
}

/// Renders the fields specific to a registrar entity.
fn render_registrar(out: &mut String, entity: &serde_json::Value) {
    field(out, "Registrar", vcard(entity, "fn"));
    field(
        out,
        "Registrar Handle",
        entity
            .get("handle")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string),
    );
    render_public_ids(out, entity, "Registrar");
    for email in vcard_values(entity, "email") {
        field(out, "Registrar Email", Some(email));
    }
    if let Some(address) = vcard_joined(entity, "adr") {
        field(out, "Registrar Address", Some(address));
    }
    for phone in vcard_values(entity, "tel") {
        field(
            out,
            "Registrar Phone",
            Some(phone.trim_start_matches("tel:").to_string()),
        );
    }
    if let Some(statuses) = entity.get("status").and_then(serde_json::Value::as_array) {
        for status in statuses.iter().filter_map(serde_json::Value::as_str) {
            field(out, "Registrar Status", Some(status.to_string()));
        }
    }
}

/// Renders the contact details of an abuse entity.
fn render_abuse(out: &mut String, entity: &serde_json::Value, label: &str) {
    for email in vcard_values(entity, "email") {
        field(out, &format!("{label} Email"), Some(email));
    }
    for phone in vcard_values(entity, "tel") {
        field(
            out,
            &format!("{label} Phone"),
            Some(phone.trim_start_matches("tel:").to_string()),
        );
    }
}

/// Renders a registrant, admin, tech or generic contact entity.
fn render_contact(out: &mut String, entity: &serde_json::Value, label: &str) {
    field(out, &format!("{label} Name"), vcard(entity, "fn"));
    field(out, &format!("{label} Organization"), vcard(entity, "org"));
    for email in vcard_values(entity, "email") {
        field(out, &format!("{label} Email"), Some(email));
    }
    for phone in vcard_values(entity, "tel") {
        field(
            out,
            &format!("{label} Phone"),
            Some(phone.trim_start_matches("tel:").to_string()),
        );
    }
    if let Some(address) = vcard_joined(entity, "adr") {
        field(out, &format!("{label} Address"), Some(address));
    }
    for url in vcard_values(entity, "url") {
        field(out, &format!("{label} URL"), Some(url));
    }
}

fn render_public_ids(out: &mut String, value: &serde_json::Value, prefix: &str) {
    let Some(ids) = value.get("publicIds").and_then(serde_json::Value::as_array) else {
        return;
    };
    for id in ids {
        let kind = id
            .get("type")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("Public ID");
        let identifier = id
            .get("identifier")
            .and_then(serde_json::Value::as_str)
            .or_else(|| {
                id.get("identifier")
                    .and_then(serde_json::Value::as_u64)
                    .map(|_| "")
            })
            .unwrap_or("");
        let identifier = if identifier.is_empty() {
            id.get("identifier")
                .and_then(serde_json::Value::as_u64)
                .map(|value| value.to_string())
                .unwrap_or_default()
        } else {
            identifier.to_string()
        };
        if identifier.is_empty() {
            continue;
        }
        let label = if kind == "IANA Registrar ID" {
            "IANA ID".to_string()
        } else {
            kind.to_string()
        };
        field(out, &format!("{prefix} {label}"), Some(identifier));
    }
}

fn vcard_values(entity: &serde_json::Value, property: &str) -> Vec<String> {
    let Some(entries) = entity
        .get("vcardArray")
        .and_then(serde_json::Value::as_array)
        .and_then(|array| array.get(1))
        .and_then(serde_json::Value::as_array)
    else {
        return Vec::new();
    };
    let mut values = Vec::new();
    for entry in entries {
        let Some(parts) = entry.as_array() else {
            continue;
        };
        if parts.first().and_then(serde_json::Value::as_str) != Some(property) {
            continue;
        }
        let Some(value) = parts.get(3) else {
            continue;
        };
        values.extend(
            value_strings(value)
                .into_iter()
                .filter(|item| !item.is_empty()),
        );
    }
    values
}

fn value_strings(value: &serde_json::Value) -> Vec<String> {
    match value {
        serde_json::Value::String(text) => vec![text.clone()],
        serde_json::Value::Array(items) => items
            .iter()
            .flat_map(value_strings)
            .filter(|item| !item.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

fn text(value: &serde_json::Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(|value| value.as_str())
        .map(str::to_string)
}

fn field(out: &mut String, label: &str, value: Option<String>) {
    let Some(value) = value else {
        return;
    };
    for character in label.chars() {
        out.push(if character.is_control() {
            ' '
        } else {
            character
        });
    }
    out.push_str(": ");
    let mut lines = value.split('\n');
    push_field_line(out, lines.next().unwrap_or(""));
    for line in lines {
        out.push_str("  ");
        push_field_line(out, line);
    }
}

/// Writes one `Key: value` line, turning embedded line breaks into indented
/// continuation lines and neutralising control characters (ESC) that remote
/// RDAP data must not inject into the terminal.
fn push_field_line(out: &mut String, line: &str) {
    for character in line.trim_end_matches('\r').chars() {
        if character.is_control() && character != '\t' {
            out.push(' ');
        } else {
            out.push(character);
        }
    }
    out.push('\n');
}

fn comment(out: &mut String, line: &str) {
    if line.is_empty() {
        out.push_str("%\n");
        return;
    }
    for line in line.split('\n') {
        out.push_str("% ");
        push_field_line(out, line);
    }
}

fn event_date<'a>(events: &'a [serde_json::Value], action: &str) -> Option<&'a str> {
    events
        .iter()
        .find(|event| event.get("eventAction").and_then(|value| value.as_str()) == Some(action))
        .and_then(|event| event.get("eventDate"))
        .and_then(|value| value.as_str())
}

fn vcard(entity: &serde_json::Value, property: &str) -> Option<String> {
    vcard_values(entity, property).into_iter().next()
}

fn vcard_joined(entity: &serde_json::Value, property: &str) -> Option<String> {
    let values = vcard_values(entity, property);
    if values.is_empty() {
        None
    } else {
        Some(values.join(", "))
    }
}

fn redacted_name(item: &serde_json::Value) -> String {
    match item.get("name") {
        Some(serde_json::Value::String(name)) => name.clone(),
        Some(serde_json::Value::Object(object)) => object
            .get("type")
            .or_else(|| object.get("description"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("redacted field")
            .to_string(),
        _ => "redacted field".to_string(),
    }
}

fn write_stderr(body: &[u8]) {
    let stderr = std::io::stderr();
    let mut handle = stderr.lock();
    let _ = handle.write_all(body);
    let _ = handle.flush();
}

fn write_stdout(body: &[u8]) {
    let stdout = std::io::stdout();
    let mut handle = stdout.lock();
    let _ = handle.write_all(body);
    if !body.ends_with(b"\n") {
        let _ = handle.write_all(b"\n");
    }
    let _ = handle.flush();
}

fn percent_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len());
    for &byte in input {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            write!(out, "{byte:02X}").expect("write to String");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{fetch, lookup_in, render};

    const TABLE: &[(&str, &str)] = &[
        ("de", "https://rdap.denic.de/"),
        ("com", "https://rdap.verisign.com/com/v1/"),
        ("xn--p1ai", "https://rdap.tcinet.ru/"),
    ];

    #[test]
    fn matches_tld_suffix_and_exact_tld() {
        assert_eq!(
            lookup_in(TABLE, b"example.de"),
            Some("https://rdap.denic.de/")
        );
        assert_eq!(
            lookup_in(TABLE, b"example.com"),
            Some("https://rdap.verisign.com/com/v1/")
        );
        assert_eq!(lookup_in(TABLE, b"de"), Some("https://rdap.denic.de/"));
        assert_eq!(
            lookup_in(TABLE, b"example.xn--p1ai"),
            Some("https://rdap.tcinet.ru/")
        );
    }

    #[test]
    fn does_not_match_partial_labels() {
        assert_eq!(lookup_in(TABLE, b"notde"), None);
        assert_eq!(lookup_in(TABLE, b"example.org"), None);
    }

    #[test]
    fn shipped_defaults_only_hold_the_documented_override() {
        use super::base_for;

        assert_eq!(base_for(b"example.ws"), Some("https://rdap.website.ws/"));
        assert_eq!(base_for(b"ws"), Some("https://rdap.website.ws/"));
        // Dot boundary: `.aws` is not `.ws`, and no other override is shipped.
        assert_eq!(base_for(b"example.aws"), None);
        assert_eq!(base_for(b"example.de"), None);
    }

    #[test]
    fn falls_back_to_the_nameserver_endpoint_when_the_domain_is_missing() {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut paths = Vec::new();
            for index in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut request_line = String::new();
                reader.read_line(&mut request_line).unwrap();
                paths.push(request_line.trim_end().to_string());
                let (status, body) = if index == 0 {
                    ("404 Not Found", "")
                } else {
                    (
                        "200 OK",
                        r#"{"objectClassName":"nameserver","ldhName":"NS1.MORIZ.COM"}"#,
                    )
                };
                write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Type: application/rdap+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
            paths
        });

        let fetched = fetch(&format!("http://{address}"), b"ns1.moriz.com").unwrap();
        let paths = server.join().unwrap();

        assert_eq!(paths[0], "GET /domain/ns1.moriz.com HTTP/1.1");
        assert_eq!(paths[1], "GET /nameserver/ns1.moriz.com HTTP/1.1");
        assert_eq!(fetched.response.status_code, 200);
        assert_eq!(
            fetched.url,
            format!("http://{address}/nameserver/ns1.moriz.com")
        );
    }

    #[test]
    fn registry_redactions_precede_the_record_fields() {
        let value: serde_json::Value = serde_json::from_str(
            r#"{
                "objectClassName": "domain",
                "ldhName": "EXAMPLE.COM",
                "redacted": [{
                    "name": {"type": "Registrant Email"},
                    "prePath": "entities[0].vcardArray[1][2][3]"
                }]
            }"#,
        )
        .unwrap();

        let rendered = render(&value, "https://rdap.example/domain/example.com", None);
        let redaction = rendered
            .find("% Registry redaction: Registrant Email")
            .expect("redaction line");
        let domain = rendered.find("Domain Name:").expect("domain line");
        assert!(redaction < domain, "{rendered}");
    }

    #[test]
    fn renders_a_nameserver_object_instead_of_domain_fields() {
        let value: serde_json::Value = serde_json::from_str(
            r#"{
                "objectClassName": "nameserver",
                "ldhName": "NS1.MORIZ.COM",
                "ipAddresses": {
                    "v4": ["108.61.171.158"],
                    "v6": ["2001:19F0:6C01:C4:5400:FF:FE61:8DE3"]
                },
                "events": [{
                    "eventAction": "last update of RDAP database",
                    "eventDate": "2026-11-30T16:17:58Z"
                }]
            }"#,
        )
        .unwrap();

        let rendered = render(
            &value,
            "https://rdap.verisign.com/com/v1/nameserver/ns1.moriz.com",
            None,
        );

        assert!(rendered.contains("Server Name: NS1.MORIZ.COM\n"));
        assert!(rendered.contains("IP Address: 108.61.171.158\n"));
        assert!(rendered.contains("IP Address: 2001:19F0:6C01:C4:5400:FF:FE61:8DE3\n"));
        assert!(rendered.contains("RDAP Last Update: 2026-11-30T16:17:58Z\n"));
        assert!(!rendered.contains("Domain Name:"));
    }
}
