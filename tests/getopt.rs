// SPDX-License-Identifier: GPL-2.0-or-later
use std::ffi::{OsStr, OsString};
use whois::getopt::*;

const LONG: &[OptDef] = &[
    OptDef {
        name: "verbose",
        has_arg: HasArg::No,
        val: 2,
    },
    OptDef {
        name: "server",
        has_arg: HasArg::Required,
        val: 'h' as i32,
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
        os(&["whois", "-h", "example.net", "--verbose", "foo"]),
        "h:v",
        LONG,
    );
    assert_eq!(opts[0].code, 'h' as i32);
    assert_eq!(opts[1].code, 2);
    assert_eq!(rest, os(&["foo"]));
}

#[test]
fn long_equals_and_abbreviation() {
    let (opts, _) = parse(
        os(&["whois", "--server=whois.example", "--verb"]),
        "h:v",
        LONG,
    );
    assert_eq!(opts[0].arg.as_ref().unwrap(), "whois.example");
    assert_eq!(opts[1].long_name, Some("verbose"));
}

#[test]
fn permutation_and_double_dash() {
    let (opts, rest) = parse(os(&["whois", "foo", "--", "--verbose"]), "h:v", LONG);
    assert!(opts.is_empty());
    assert_eq!(rest, os(&["foo", "--verbose"]));
}

#[test]
fn env_is_split_on_spaces_only() {
    let merged = merge_args(Some(OsStr::new(" -H  --verbose ")), os(&["whois", "x"]));
    assert_eq!(merged, os(&["whois", "-H", "--verbose", "x"]));
}
