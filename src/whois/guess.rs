// SPDX-License-Identifier: GPL-2.0-or-later
//! Port of `guess_server()` and the ASN lookup.

use crate::whois::ipmath;
use crate::whois::target::{self, ServerTarget};
use crate::whois::text;

/// Port of the `atol(s + 2)` / `strtol(..., 16)` prefix parsing used by the C
/// client: skip whitespace, accept a sign, then consume digits.
fn integer_prefix(mut s: &[u8], base: u32) -> u64 {
    while let Some((&first, rest)) = s.split_first() {
        if first.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    let mut negative = false;
    if let Some((&first, rest)) = s.split_first() {
        if first == b'+' {
            s = rest;
        } else if first == b'-' {
            negative = true;
            s = rest;
        }
    }
    if base == 16 && (s.starts_with(b"0x") || s.starts_with(b"0X")) {
        s = &s[2..];
    }

    let mut value: u64 = 0;
    for &byte in s {
        let digit = match byte {
            b'0'..=b'9' => u32::from(byte - b'0'),
            b'a'..=b'f' => u32::from(byte - b'a' + 10),
            b'A'..=b'F' => u32::from(byte - b'A' + 10),
            _ => break,
        };
        if digit >= base {
            break;
        }
        value = value
            .saturating_mul(u64::from(base))
            .saturating_add(u64::from(digit));
    }
    if negative {
        value = 0u64.wrapping_sub(value);
    }
    value
}

/// Truncates a parsed number to 32 bits, as the C `(unsigned int)` cast does.
fn truncate_u32(value: u64) -> u32 {
    u32::try_from(value & u64::from(u32::MAX)).expect("masked to 32 bits")
}

/// Returns the server responsible for an AS number.
pub fn whereas(asn: u32) -> ServerTarget {
    for (first, last, target) in target::asn_assign() {
        if asn >= first && asn <= last {
            return target;
        }
    }
    ServerTarget::UnknownAllocation
}

/// Returns the new gTLD that `s` belongs to, if any.
pub fn is_new_gtld(s: &[u8]) -> Option<&'static str> {
    target::new_gtlds()
        .iter()
        .copied()
        .find(|tld| text::in_domain(s, tld))
}

/// Picks the server for a query, mirroring `guess_server()`.
pub fn guess_server(s: &[u8]) -> ServerTarget {
    // IPv6 address or RPSL hierarchical object.
    if let Some(colon) = s.iter().position(|&byte| byte == b':') {
        if text::is_asn(s, Some(b":")) {
            return whereas(truncate_u32(integer_prefix(&s[2..], 10)));
        }

        let prefix = truncate_u32(integer_prefix(&s[..colon], 16));
        if prefix == 0 {
            return ServerTarget::UnknownObject;
        }
        let network = prefix
            .wrapping_shl(16)
            .wrapping_add(truncate_u32(integer_prefix(&s[colon + 1..], 16)));

        for (net, masklen, target) in target::ipv6_assign() {
            let mask = target::prefix_mask(masklen);
            if network & mask == net {
                return target;
            }
        }
        return ServerTarget::UnknownAllocation;
    }

    if s.contains(&b'@') {
        return ServerTarget::UnknownObject;
    }

    if !s.contains(&b'.') {
        for (tld, _) in target::tld_serv() {
            if s.eq_ignore_ascii_case(tld.as_bytes()) {
                return ServerTarget::Iana;
            }
        }
        for tld in target::new_gtlds() {
            if s.eq_ignore_ascii_case(tld.as_bytes()) {
                return ServerTarget::Iana;
            }
        }
    }

    // No dot and no hyphen: a NIC handle or an ASN.
    if !s.iter().any(|&byte| byte == b'.' || byte == b'-') {
        if text::is_asn_spaced(s, None) {
            return whereas(truncate_u32(integer_prefix(&s[2..], 10)));
        }
        if s.first() == Some(&b'!') {
            return ServerTarget::Host("whois.networksolutions.com");
        }
        return ServerTarget::UnknownObject;
    }

    let address = ipmath::myinet_aton(s);
    if address != 0 {
        for (net, prefix, target) in target::ipv4_assign() {
            if address & target::prefix_mask(prefix) == net {
                return target;
            }
        }
        return ServerTarget::UnknownObject;
    }

    for (tld, target) in target::tld_serv() {
        if text::in_domain(s, tld) {
            return *target;
        }
    }

    if let Some(tld) = is_new_gtld(s) {
        if let Some(host) = target::new_gtld_host(tld) {
            return ServerTarget::Host(host);
        }
    }

    // No dot, but a hyphen: NIC handle prefixes/suffixes, then a network name.
    if !s.contains(&b'.') {
        for (prefix, server) in target::nic_handles_pre() {
            if s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
            {
                return ServerTarget::Host(server);
            }
        }
        for (suffix, server) in target::nic_handles_post() {
            if text::endstrcaseeq(s, suffix) {
                return ServerTarget::Host(server);
            }
        }
        return ServerTarget::Default;
    }

    ServerTarget::UnknownObject
}
