// SPDX-License-Identifier: GPL-2.0-or-later
//! Tests for the text predicates and IP math helpers.
use whois::whois::{
    ipmath::*,
    text::{endstrcaseeq, in_domain, is_asn, is_asn_spaced},
};

#[test]
fn asn_forms() {
    assert!(is_asn_spaced(b"AS123", None));
    assert!(is_asn_spaced(b"as 123", None));
    assert!(is_asn(b"AS1:", Some(&b":"[..])));
    assert!(!is_asn_spaced(b"AS", None));
    assert!(!is_asn_spaced(b"AS1234567", None));
}

#[test]
fn domain_suffixes() {
    assert!(in_domain(b"example.de", "de"));
    assert!(!in_domain(b".de", "de"));
    assert!(!in_domain(b"de", "de"));
    assert!(endstrcaseeq(b"Example.DE", "de"));
}

#[test]
fn ipv4_scanning_matches_sscanf() {
    assert_eq!(myinet_aton(b"1.2.3.4"), 0x0102_0304);
    assert_eq!(myinet_aton(b"1.2.3.4/24"), 0x0102_0304);
    assert_eq!(myinet_aton(b"1.2.3.4x"), 0);
    assert_eq!(myinet_aton(b"0.0.0.0"), 0);
    assert_eq!(myinet_aton(b"256.1.1.1"), 0);
}

#[test]
fn ipv6_conversions() {
    assert_eq!(convert_6to4(b"2002:0102:0304::1"), b"1.2.3.4".to_vec());
    assert_eq!(convert_6to4(b"2002:102:304::"), b"1.2.3.4".to_vec());
    assert_eq!(convert_6to4(b"2002:zz"), b"0.0.0.0".to_vec());
    assert_eq!(
        convert_teredo(b"2001:0:4136:e378:8000:63bf:3fff:fdd2"),
        b"192.0.2.45".to_vec()
    );
    assert_eq!(convert_inaddr(b"1.2.3.in-addr.arpa"), b"3.2.1.0".to_vec());
    assert_eq!(
        convert_in6arpa(
            b"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"
        ),
        b"2001:0db8:0000:0000:0000:0000:0000:0001".to_vec()
    );
}
