// SPDX-License-Identifier: GPL-2.0-or-later
//! Tests for the `getopt_long` wrapper.
use std::ffi::{OsStr, OsString};
use whois::getopt::*;

/// Converts a short-option byte to the i32 code `getopt_long` returns.
#[expect(
    clippy::as_conversions,
    reason = "u8 to i32 is infallible, but From is not const-callable on the 1.85 MSRV"
)]
const fn opt_code(code: u8) -> i32 {
    code as i32
}

const LONG: &[OptDef] = &[
    OptDef {
        name: "verbose",
        has_arg: HasArg::No,
        val: 2,
    },
    OptDef {
        name: "server",
        has_arg: HasArg::Required,
        val: opt_code(b'h'),
    },
    OptDef {
        name: "version",
        has_arg: HasArg::No,
        val: 1,
    },
];

fn os(v: &[&str]) -> Vec<OsString> {
    v.iter().map(OsString::from).collect()
}

#[test]
fn short_and_long_with_argument() {
    let (opts, rest) = parse(
        &os(&["whois", "-h", "example.net", "--verbose", "foo"]),
        "h:v",
        LONG,
    );
    assert_eq!(opts[0].code, opt_code(b'h'));
    assert_eq!(opts[1].code, 2);
    assert_eq!(rest, os(&["foo"]));
}

#[test]
fn long_equals_and_abbreviation() {
    let (opts, _) = parse(
        &os(&["whois", "--server=whois.example", "--verb"]),
        "h:v",
        LONG,
    );
    assert_eq!(opts[0].arg.as_ref().unwrap(), "whois.example");
    assert_eq!(opts[1].long_name, Some("verbose"));
}

#[test]
fn permutation_and_double_dash() {
    let (opts, rest) = parse(&os(&["whois", "foo", "--", "--verbose"]), "h:v", LONG);
    assert!(opts.is_empty());
    assert_eq!(rest, os(&["foo", "--verbose"]));
}

#[test]
fn env_is_split_on_spaces_only() {
    let merged = merge_args(Some(OsStr::new(" -H  --verbose ")), os(&["whois", "x"]));
    assert_eq!(merged, os(&["whois", "-H", "--verbose", "x"]));
}
