// SPDX-License-Identifier: GPL-2.0-or-later
//! Byte-oriented string predicates from the original client.

/// `AS123` or `AS123:`.
pub fn is_asn(s: &[u8], suffix_separators: Option<&[u8]>) -> bool {
    asn_from(s, 2, suffix_separators)
}

/// `AS 123` with an optional space before the number.
pub fn is_asn_spaced(s: &[u8], suffix_separators: Option<&[u8]>) -> bool {
    let start = if s.get(2) == Some(&b' ') { 3 } else { 2 };
    asn_from(s, start, suffix_separators)
}

fn asn_from(s: &[u8], start: usize, suffix_separators: Option<&[u8]>) -> bool {
    if s.len() < 2 || !s[..2].eq_ignore_ascii_case(b"as") {
        return false;
    }
    let mut pos = start;

    let mut seen_number = false;
    let mut remaining = 6i32;
    while let Some(&byte) = s.get(pos) {
        if !byte.is_ascii_digit() {
            if !seen_number {
                return false;
            }
            if let Some(separators) = suffix_separators {
                return separators.contains(&byte);
            }
            return false;
        }
        seen_number = true;
        if remaining == 0 {
            return false;
        }
        remaining -= 1;
        pos += 1;
    }
    seen_number
}

/// `dom` ends with `.tld` (case-insensitively) and is longer than that.
pub fn in_domain(dom: &[u8], tld: &str) -> bool {
    let tld = tld.as_bytes();
    if dom.is_empty() || tld.is_empty() || tld.len() >= dom.len().saturating_sub(1) {
        return false;
    }
    let start = dom.len() - tld.len();
    if dom[start - 1] != b'.' {
        return false;
    }
    dom[start..].eq_ignore_ascii_case(tld)
}

/// `dom` ends with `tld` (case-insensitively).
pub fn endstrcaseeq(dom: &[u8], tld: &str) -> bool {
    let tld = tld.as_bytes();
    if dom.is_empty() || tld.is_empty() || tld.len() > dom.len() {
        return false;
    }
    let start = dom.len() - tld.len();
    dom[start..].eq_ignore_ascii_case(tld)
}
