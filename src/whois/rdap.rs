// SPDX-License-Identifier: GPL-2.0-or-later
//! RDAP queries: TLD lookup and the small HTTPS client.

use crate::whois::target;
use crate::whois::text;
use std::io::Write;

/// Returns the opt-in RDAP base URL for a normalized query.
pub fn base_for(query: &[u8]) -> Option<&'static str> {
    lookup_base_in(target::rdap_defaults(), query)
}

/// Returns the IANA bootstrap base URL for a normalized query.
pub fn bootstrap_for(query: &[u8]) -> Option<&'static str> {
    lookup_base_in(target::rdap_bootstrap(), query)
}

pub fn lookup_base_in<'a>(table: &'a [(&'a str, &'a str)], query: &[u8]) -> Option<&'a str> {
    lookup_in(table, query).map(first_url)
}

fn first_url(base: &str) -> &str {
    base.split(',').next().unwrap_or(base).trim()
}

pub fn lookup_in<'a>(table: &'a [(&'a str, &'a str)], query: &[u8]) -> Option<&'a str> {
    table
        .iter()
        .find(|(tld, _)| {
            !tld.is_empty()
                && (query.eq_ignore_ascii_case(tld.as_bytes()) || text::in_domain(query, tld))
        })
        .map(|(_, base)| *base)
}

/// Queries `{base}/domain/{domain}` and writes a WHOIS-like rendering.
pub fn run(base: &str, domain: &[u8], verbose: bool, raw_json: bool) -> i32 {
    if domain.is_empty() || domain.contains(&b' ') {
        eprintln!("rdap: the query must be a single domain name");
        return 1;
    }

    let base = with_scheme(base);
    let url = format!(
        "{}/domain/{}",
        base.trim_end_matches('/'),
        percent_encode(domain)
    );
    if verbose {
        println!("Using RDAP server {base}.");
        println!("Query URL: {url}\n");
    }

    match minreq::get(&url)
        .with_timeout(30)
        .with_max_redirects(5)
        .send()
    {
        Ok(response) => emit(response, &url, raw_json),
        Err(error) => {
            eprintln!("rdap: {error}");
            2
        }
    }
}

fn with_scheme(base: &str) -> String {
    let base = base.trim();
    if base.starts_with("http://") || base.starts_with("https://") {
        base.to_string()
    } else {
        format!("https://{base}")
    }
}

fn emit(response: minreq::Response, source: &str, raw_json: bool) -> i32 {
    let status = response.status_code;
    let body = response.into_bytes();
    if !(200..300).contains(&status) {
        eprintln!("rdap: HTTP {status}");
        write_stderr(&body);
        return 1;
    }
    if raw_json {
        write_stdout(&body);
        return 0;
    }
    match serde_json::from_slice::<serde_json::Value>(&body) {
        Ok(value) => write_stdout(render(&value, source).as_bytes()),
        Err(error) => {
            eprintln!("rdap: cannot interpolate response: {error}");
            write_stdout(&body);
        }
    }
    0
}

/// Renders an RDAP domain object in the familiar `Key: value` WHOIS style.
pub fn render(value: &serde_json::Value, source: &str) -> String {
    use serde_json::Value;

    let mut out = String::new();
    out.push_str(
        "% This response was interpolated from RDAP JSON, not retrieved from a WHOIS server.\n",
    );
    out.push_str(&format!("% RDAP source: {source}\n\n"));

    field(&mut out, "Domain Name", text(value, "ldhName"));
    field(&mut out, "Unicode Name", text(value, "unicodeName"));
    field(&mut out, "Registry Domain ID", text(value, "handle"));

    if let Some(entities) = value.get("entities").and_then(Value::as_array) {
        for entity in entities {
            let roles = entity
                .get("roles")
                .and_then(Value::as_array)
                .map(|roles| roles.iter().filter_map(Value::as_str).collect::<Vec<_>>())
                .unwrap_or_default();
            if roles.contains(&"registrar") {
                field(&mut out, "Registrar", vcard(entity, "fn"));
                field(
                    &mut out,
                    "Registrar Abuse Contact Email",
                    vcard(entity, "email"),
                );
                field(
                    &mut out,
                    "Registrar Abuse Contact Phone",
                    vcard(entity, "tel").map(|tel| tel.trim_start_matches("tel:").to_string()),
                );
            }
            if roles.contains(&"abuse") {
                field(&mut out, "Abuse Contact Email", vcard(entity, "email"));
                field(
                    &mut out,
                    "Abuse Contact Phone",
                    vcard(entity, "tel").map(|tel| tel.trim_start_matches("tel:").to_string()),
                );
            }
        }
    }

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
    ] {
        if let Some(date) = event_date(&events, action) {
            field(&mut out, label, Some(date.to_string()));
        }
    }
    for event in &events {
        let action = event
            .get("eventAction")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !matches!(
            action,
            "registration" | "last changed" | "expiration" | "transfer"
        ) {
            let label = format!(
                "Event {}",
                if action.is_empty() { "unknown" } else { action }
            );
            field(
                &mut out,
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
            field(&mut out, "Domain Status", Some(status.to_string()));
        }
    }

    if let Some(nameservers) = value.get("nameservers").and_then(Value::as_array) {
        for nameserver in nameservers {
            if let Some(name) = nameserver.get("ldhName").and_then(Value::as_str) {
                field(&mut out, "Name Server", Some(name.to_string()));
            }
        }
    }

    if let Some(dnssec) = value.get("secureDNS") {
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
        field(&mut out, "DNSSEC", Some(state.to_string()));
    }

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
            }
        }
    }

    out
}

fn text(value: &serde_json::Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(|value| value.as_str())
        .map(str::to_string)
}

fn field(out: &mut String, label: &str, value: Option<String>) {
    if let Some(value) = value {
        out.push_str(label);
        out.push_str(": ");
        out.push_str(&value);
        out.push('\n');
    }
}

fn comment(out: &mut String, line: &str) {
    if line.is_empty() {
        out.push_str("%\n");
    } else {
        out.push_str("% ");
        out.push_str(line);
        out.push('\n');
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
    let entries = entity.get("vcardArray")?.as_array()?.get(1)?.as_array()?;
    for entry in entries {
        let parts = entry.as_array()?;
        if parts.first().and_then(|value| value.as_str()) == Some(property) {
            return parts
                .get(3)
                .and_then(|value| value.as_str())
                .map(str::to_string);
        }
    }
    None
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

fn write_stderr(body: &[u8]) {
    if body.is_empty() {
        return;
    }
    let stderr = std::io::stderr();
    let mut handle = stderr.lock();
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
            out.push(byte as char);
        } else {
            out.push('%');
            out.push_str(&format!("{byte:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::lookup_in;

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
}
