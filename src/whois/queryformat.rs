// SPDX-License-Identifier: GPL-2.0-or-later
//! Port of `queryformat()`.

use crate::whois::guess;
use crate::whois::ipmath;
use crate::whois::target::{self, CharsetSpec};
use crate::whois::text;

const RIPE_SERVERS: &[&str] = &[
    "whois.ripe.net",
    "whois.apnic.net",
    "whois.afrinic.net",
    "rr.arin.net",
    "rr.level3.net",
    "rr.ntt.net",
    "whois.tcinet.ru",
    "whois.ripn.net",
    "whois.register.si",
    "whois.nic.ir",
];

/// A query string after `queryformat()` has adjusted it for a server.
#[derive(Debug, Clone)]
pub struct PreparedQuery {
    /// Bytes to write to the server.
    pub bytes: Vec<u8>,
    /// Charset conversion the server needs, if any.
    pub charset: Option<CharsetSpec>,
    /// RIPE flags were used with a traditional server (warn the user).
    pub warning: bool,
}

/// Ports `queryformat()`: server-specific flags, charsets and prefixes.
pub fn queryformat(server: &[u8], flags: &[u8], query: &[u8], client_tag: &[u8]) -> PreparedQuery {
    let mut out = Vec::new();
    let mut is_ripe = false;

    if RIPE_SERVERS.iter().any(|ripe| server == ripe.as_bytes()) {
        out.extend_from_slice(b"-V ");
        out.extend_from_slice(client_tag);
        out.push(b' ');
        is_ripe = true;
    }

    let mut warning = false;
    if !flags.is_empty() {
        if !is_ripe {
            warning = true;
        }
        out.extend_from_slice(flags);
    }

    let mut charset = None;
    if let Some(spec) = target::servers_charset()
        .iter()
        .find(|spec| spec.name.as_bytes() == server)
    {
        charset = Some(*spec);
        if let Some(options) = spec.options {
            out.extend_from_slice(options.as_bytes());
            out.push(b' ');
        }
    } else if !query.contains(&b' ') && guess::is_new_gtld(query).is_some() {
        charset = Some(target::UTF8_CHARSET);
    }

    let has_space = query.contains(&b' ');

    if !is_ripe && !has_space && flags.is_empty() {
        if server == b"whois.denic.de" && text::in_domain(query, "de") {
            out.extend_from_slice(b"-T dn,ace ");
        } else if (server == b"whois.punktum.dk" || server == b"whois.dk-hostmaster.dk")
            && text::in_domain(query, "dk")
        {
            out.extend_from_slice(b"--show-handles ");
        }
    }

    if !is_ripe && server == b"whois.nic.ad.jp" && text::is_asn_spaced(query, None) {
        out.extend_from_slice(b"AS ");
        out.extend_from_slice(&query[2..]);
    } else if !is_ripe && server == b"whois.arin.net" && !query.contains(&b' ') {
        if text::is_asn(query, None) {
            out.extend_from_slice(b"a ");
            out.extend_from_slice(&query[2..]);
        } else if ipmath::myinet_aton(query) != 0 || query.contains(&b':') {
            if query.contains(&b'/') {
                out.extend_from_slice(b"r + = ");
            } else {
                out.extend_from_slice(b"n + ");
            }
            out.extend_from_slice(query);
        } else {
            out.extend_from_slice(query);
        }
    } else {
        out.extend_from_slice(query);
    }

    if !is_ripe && (server == b"whois.nic.ad.jp" || server == b"whois.jprs.jp") && japanese_locale()
    {
        let end = out.len();
        if end < 2 || &out[end - 2..] != b"/e" {
            out.extend_from_slice(b"/e");
        }
    }

    PreparedQuery {
        bytes: out,
        charset,
        warning,
    }
}

fn japanese_locale() -> bool {
    if let Ok(lang) = std::env::var("LC_MESSAGES") {
        return !lang.starts_with("ja");
    }
    if let Ok(lang) = std::env::var("LANG") {
        return !lang.starts_with("ja");
    }
    true
}
