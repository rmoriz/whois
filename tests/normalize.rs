// SPDX-License-Identifier: GPL-2.0-or-later
//! Tests for query normalization.
use whois::whois::normalize::*;

#[test]
fn trims_trailing_dots_and_blanks() {
    assert_eq!(normalize_domain(b"example.de. \t"), b"example.de".to_vec());
}

#[test]
fn idn_on_last_token_only() {
    whois::i18n::set_locale();
    if !whois::i18n::codeset().eq_ignore_ascii_case("utf-8") {
        return; // C uses idn2_lookup_ul: no conversion without a UTF-8 locale
    }
    assert_eq!(
        normalize_domain("domain münchen.de".as_bytes()),
        b"domain xn--mnchen-3ya.de".to_vec()
    );
}

#[test]
fn leading_bang_skips_idn() {
    assert_eq!(normalize_domain("!AS-FOO".as_bytes()), b"!AS-FOO".to_vec());
}

#[test]
fn invalid_utf8_is_preserved() {
    whois::i18n::set_locale();
    if !whois::i18n::codeset().eq_ignore_ascii_case("utf-8") {
        return; // in Latin-1 locales these bytes are valid and get converted
    }
    assert_eq!(
        normalize_domain(b"m\xfcnchen.de"),
        b"m\xfcnchen.de".to_vec()
    );
}

#[test]
fn server_port_split() {
    assert_eq!(
        split_server_port(b"[::1]:43"),
        (b"::1".to_vec(), Some(b"43".to_vec()))
    );
    assert_eq!(split_server_port(b"::1"), (b"::1".to_vec(), None));
    assert_eq!(
        split_server_port(b"WHOIS.Example:43"),
        (b"whois.example".to_vec(), Some(b"43".to_vec()))
    );
}
