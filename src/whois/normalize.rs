// SPDX-License-Identifier: GPL-2.0-or-later
//! Query normalization and server/port splitting.

use crate::idn;

/// Whether labels IDNA rejects may fall back to Punycode compatibility emoji.
#[expect(
    clippy::exhaustive_enums,
    reason = "the two modes are complete and are constructed at the CLI boundary and in tests"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmojiFallback {
    /// Strict IDNA only, the default.
    Off,
    /// Punycode compatibility emoji, enabled by `--emoji`.
    On,
}

/// Removes trailing dots/blanks and converts the last token to punycode.
pub fn normalize_domain(domain: &[u8]) -> Vec<u8> {
    normalize_domain_with(domain, EmojiFallback::Off)
}

/// Like [`normalize_domain`], optionally enabling the emoji fallback.
pub fn normalize_domain_with(domain: &[u8], emoji: EmojiFallback) -> Vec<u8> {
    let mut result = domain.to_vec();
    while result.len() > 1 && matches!(result.last(), Some(b'.' | b' ' | b'\t')) {
        result.pop();
    }

    if result.first() == Some(&b'!') {
        return result;
    }

    if let Some(space) = result.iter().rposition(|&byte| byte == b' ') {
        let (prefix, last) = result.split_at(space + 1);
        if let Some(ascii) = convert(last, emoji) {
            let mut combined = prefix.to_vec();
            combined.extend(ascii);
            return combined;
        }
        return result;
    }

    convert(&result, emoji).unwrap_or(result)
}

fn convert(domain: &[u8], emoji: EmojiFallback) -> Option<Vec<u8>> {
    match emoji {
        EmojiFallback::On => idn::to_ascii_emoji(domain),
        EmojiFallback::Off => idn::to_ascii(domain),
    }
}

/// Splits `host`, `host:port`, `[v6]:port` and bare IPv6 literals.
pub fn split_server_port(input: &[u8]) -> (Vec<u8>, Option<Vec<u8>>) {
    let mut server;
    let mut port = None;

    if input.first() == Some(&b'[') {
        if let Some(close) = input.iter().position(|&byte| byte == b']') {
            server = input[1..close].to_vec();
            if let Some(colon) = input[close..].iter().position(|&byte| byte == b':') {
                let colon = close + colon;
                if colon + 1 < input.len() {
                    port = Some(input[colon + 1..].to_vec());
                }
            }
        } else {
            server = input.to_vec();
        }
    } else if let Some(first) = input.iter().position(|&byte| byte == b':') {
        if input[first + 1..].contains(&b':') {
            server = input.to_vec();
        } else {
            server = input[..first].to_vec();
            if first + 1 < input.len() {
                port = Some(input[first + 1..].to_vec());
            }
        }
    } else {
        server = input.to_vec();
    }

    server.make_ascii_lowercase();
    (server, port)
}
