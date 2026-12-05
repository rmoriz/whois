// SPDX-License-Identifier: GPL-2.0-or-later
//! IPv4/IPv6 parsing and conversion with the same `sscanf`/`strtol` quirks as
//! the original C client.

use crate::whois::text::in_domain;

struct Scan<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Scan<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn skip_ws(&mut self) {
        while self
            .bytes
            .get(self.pos)
            .is_some_and(u8::is_ascii_whitespace)
        {
            self.pos += 1;
        }
    }

    fn literal(&mut self, literal: &[u8]) -> bool {
        if self.bytes[self.pos..].starts_with(literal) {
            self.pos += literal.len();
            true
        } else {
            false
        }
    }

    fn decimal(&mut self) -> Option<i64> {
        self.skip_ws();
        let mut sign = 1i64;
        match self.bytes.get(self.pos) {
            Some(b'+') => self.pos += 1,
            Some(b'-') => {
                sign = -1;
                self.pos += 1;
            }
            _ => {}
        }
        let start = self.pos;
        let mut value: i64 = 0;
        while let Some(&byte) = self.bytes.get(self.pos) {
            if !byte.is_ascii_digit() {
                break;
            }
            value = value
                .saturating_mul(10)
                .saturating_add(i64::from(byte - b'0'));
            self.pos += 1;
        }
        if self.pos == start {
            None
        } else {
            Some(value.saturating_mul(sign))
        }
    }

    fn hex(&mut self) -> Option<u32> {
        self.skip_ws();
        let negative = match self.bytes.get(self.pos) {
            Some(b'-') => {
                self.pos += 1;
                true
            }
            Some(b'+') => {
                self.pos += 1;
                false
            }
            _ => false,
        };
        if self.bytes[self.pos..].starts_with(b"0x") || self.bytes[self.pos..].starts_with(b"0X") {
            self.pos += 2;
        }
        let start = self.pos;
        let mut value: u32 = 0;
        while let Some(&byte) = self.bytes.get(self.pos) {
            let digit = match byte {
                b'0'..=b'9' => u32::from(byte - b'0'),
                b'a'..=b'f' => u32::from(byte - b'a' + 10),
                b'A'..=b'F' => u32::from(byte - b'A' + 10),
                _ => break,
            };
            value = value.wrapping_mul(16).wrapping_add(digit);
            self.pos += 1;
        }
        if self.pos == start {
            None
        } else if negative {
            Some(value.wrapping_neg())
        } else {
            Some(value)
        }
    }

    fn next_byte(&mut self) -> Option<u8> {
        let byte = self.bytes.get(self.pos).copied();
        if byte.is_some() {
            self.pos += 1;
        }
        byte
    }

    /// Consumes at least one non-colon byte (`%[^:]`).
    fn non_colon(&mut self) -> bool {
        let start = self.pos;
        while let Some(&byte) = self.bytes.get(self.pos) {
            if byte == b':' {
                break;
            }
            self.pos += 1;
        }
        self.pos > start
    }
}

/// Emulates `sscanf(s, "%lu.%lu.%lu.%lu%c")`, returning 0 for invalid input.
pub fn myinet_aton(s: &[u8]) -> u32 {
    let mut scan = Scan::new(s);
    let mut parts = [0i64; 4];
    for (index, part) in parts.iter_mut().enumerate() {
        let Some(value) = scan.decimal() else {
            return 0;
        };
        *part = value;
        if index < 3 && !scan.literal(b".") {
            return 0;
        }
    }

    let trailing = scan.next_byte();
    let valid_trailing = trailing.is_none() || trailing == Some(b'/');
    if !valid_trailing {
        return 0;
    }
    if parts.iter().any(|&part| !(0..=255).contains(&part)) {
        return 0;
    }

    (octet(parts[0]) << 24) + (octet(parts[1]) << 16) + (octet(parts[2]) << 8) + octet(parts[3])
}

/// Converts a validated `sscanf` octet to `u32`.
fn octet(part: i64) -> u32 {
    u32::try_from(part).expect("octet was validated to 0..=255")
}

fn dotted(a: u32, b: u32) -> Vec<u8> {
    format!("{}.{}.{}.{}", a >> 8, a & 0xff, b >> 8, b & 0xff).into_bytes()
}

/// `sscanf(s, "2002:%x:%x%c")` with the same fallback scan as the C code.
pub fn convert_6to4(s: &[u8]) -> Vec<u8> {
    let zero = b"0.0.0.0".to_vec();

    let mut scan = Scan::new(s);
    if !scan.literal(b"2002:") {
        return zero;
    }
    let Some(a) = scan.hex() else {
        return zero;
    };
    if scan.literal(b":") {
        if let Some(b) = scan.hex() {
            return if scan.next_byte() == Some(b':') {
                dotted(a, b)
            } else {
                zero
            };
        }
    }

    // The original retries with "2002:%x:%c" when the second %x failed.
    let mut retry = Scan::new(s);
    if !retry.literal(b"2002:") {
        return zero;
    }
    if retry.hex() != Some(a) || !retry.literal(b":") || retry.next_byte() != Some(b':') {
        return zero;
    }
    dotted(a, 0)
}

/// `sscanf(s, "2001:%*[^:]:...:%x:%x")`.
pub fn convert_teredo(s: &[u8]) -> Vec<u8> {
    let mut scan = Scan::new(s);
    if !scan.literal(b"2001:") {
        return b"0.0.0.0".to_vec();
    }
    for _ in 0..5 {
        if !scan.non_colon() || !scan.literal(b":") {
            return b"0.0.0.0".to_vec();
        }
    }
    let Some(a) = scan.hex() else {
        return b"0.0.0.0".to_vec();
    };
    if !scan.literal(b":") {
        return b"0.0.0.0".to_vec();
    }
    let Some(b) = scan.hex() else {
        return b"0.0.0.0".to_vec();
    };
    dotted(a ^ 0xffff, b ^ 0xffff)
}

fn leading_long(s: &[u8]) -> Option<(i64, usize)> {
    let mut scan = Scan::new(s);
    let value = scan.decimal()?;
    Some((value, scan.pos))
}

/// Port of `convert_inaddr()`, including its rejection of four-octet names.
pub fn convert_inaddr(s: &[u8]) -> Vec<u8> {
    let zero = b"0.0.0.0".to_vec();
    let Some((a, pos)) = leading_long(s) else {
        return zero;
    };
    if !(0..=255).contains(&a) || s.get(pos) != Some(&b'.') {
        return zero;
    }

    let rest = &s[pos + 1..];
    let mut a = a;
    let mut b = 0;
    let c;
    if in_domain(rest, "in-addr.arpa") {
        let Some((value, pos)) = leading_long(rest) else {
            return zero;
        };
        if !(0..=255).contains(&value) || rest.get(pos) != Some(&b'.') {
            return zero;
        }
        b = value;
        let rest2 = &rest[pos + 1..];
        if in_domain(rest2, "in-addr.arpa") {
            let Some((value, pos)) = leading_long(rest2) else {
                return zero;
            };
            if !(0..=255).contains(&value) || rest2.get(pos) != Some(&b'.') {
                return zero;
            }
            c = value;
            if in_domain(&rest2[pos + 1..], "in-addr.arpa") {
                return zero;
            }
        } else {
            c = b;
            b = a;
            a = 0;
        }
    } else {
        c = a;
        a = 0;
    }

    format!("{c}.{b}.{a}.0").into_bytes()
}

fn is_hex(byte: u8) -> bool {
    byte.is_ascii_hexdigit()
}

/// Port of `convert_in6arpa()`.
pub fn convert_in6arpa(s: &[u8]) -> Vec<u8> {
    let Some(mut pos) = find_subslice(s, b".ip6.arpa") else {
        return Vec::new();
    };
    if pos == 0 {
        return Vec::new();
    }
    pos -= 1;

    let mut out = Vec::with_capacity(40);
    let mut digits = 1usize;
    loop {
        if !is_hex(s[pos]) {
            break;
        }
        out.push(s[pos]);
        if pos == 0 || out.len() == 39 {
            break;
        }
        if digits % 4 == 0 {
            out.push(b':');
        }
        digits += 1;
        pos -= 1;
        if s[pos] != b'.' {
            break;
        }
        if pos == 0 {
            break;
        }
        pos -= 1;
    }
    out
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::{convert_6to4, convert_teredo};

    #[test]
    fn negative_hex_fields_are_negated_like_sscanf() {
        // C: %x accepts a sign and negates the value modulo 2^32.
        assert_eq!(convert_6to4(b"2002:-1:2:"), b"16777215.255.0.2".to_vec());
        assert_eq!(
            convert_teredo(b"2001:0000:4136:e378:8000:63bf:3fff:-1"),
            b"192.0.16776960.0".to_vec()
        );
    }
}
