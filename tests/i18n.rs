// SPDX-License-Identifier: GPL-2.0-or-later
use whois::printf::{format, Arg};

#[test]
fn version_from_changelog() {
    assert_eq!(whois::VERSION, "5.6.6");
    assert_eq!(whois::IDSTRING, "Md5.6.6");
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
