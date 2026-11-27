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

/// Queries `{base}/domain/{domain}` and writes the raw JSON response.
pub fn run(base: &str, domain: &[u8], verbose: bool) -> i32 {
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
        Ok(response) => emit(response),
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

fn emit(response: minreq::Response) -> i32 {
    let status = response.status_code;
    let body = response.into_bytes();
    if !(200..300).contains(&status) {
        eprintln!("rdap: HTTP {status}");
        write_stderr(&body);
        return 1;
    }
    write_stdout(&body);
    0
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
