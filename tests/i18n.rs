// SPDX-License-Identifier: GPL-2.0-or-later
//! Tests for gettext lookup, plurals and printf formatting.
use whois::printf::{format, Arg};

#[test]
fn version_from_changelog() {
    assert_eq!(whois::BASE_VERSION, "5.6.6");
    assert_eq!(whois::IDSTRING, "rmoriz/0.3.1");
}

#[test]
fn german_catalog_lookup() {
    assert_eq!(
        whois::i18n::gettext_for("de", "Using server %s.\n"),
        "Server %s wird benutzt.\n"
    );
}

#[test]
fn plural_german() {
    let s = whois::i18n::ngettext_for(
        "de",
        "Wrong salt length: %d byte when %d expected.\n",
        "Wrong salt length: %d bytes when %d expected.\n",
        2,
    );
    assert!(s.starts_with("Falsche Salt-Länge"));
}

#[test]
fn c_locale_is_english() {
    assert_eq!(
        whois::i18n::gettext_for("C", "Using server %s.\n"),
        "Using server %s.\n"
    );
}

#[test]
fn printf_subset() {
    assert_eq!(
        format(
            "%s: %d (%c) %%",
            &[Arg::Str("x"), Arg::Int(-2), Arg::Char('z')]
        ),
        "x: -2 (z) %"
    );
}

#[test]
fn language_is_ignored_for_c_locale() {
    assert_eq!(
        whois::i18n::gettext_with_language(Some("de"), "C", "Using server %s.\n"),
        "Using server %s.\n"
    );
}

#[test]
fn language_list_falls_through_missing_catalogs() {
    assert_eq!(
        whois::i18n::gettext_with_language(Some("xx:de"), "de_DE.UTF-8", "Using server %s.\n"),
        "Server %s wird benutzt.\n"
    );
}

#[test]
fn format_bytes_preserves_raw_bytes() {
    use whois::printf::{format_bytes, Arg};
    assert_eq!(
        format_bytes("%s", &[Arg::Bytes(b"caf\xe9")]),
        b"caf\xe9".to_vec()
    );
}
