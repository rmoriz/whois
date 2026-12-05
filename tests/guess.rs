// SPDX-License-Identifier: GPL-2.0-or-later
//! Tests for server guessing.
use whois::whois::{guess::*, target::ServerTarget};

#[test]
fn domains_use_tld_table() {
    assert_eq!(
        guess_server(b"example.de"),
        ServerTarget::Host("whois.denic.de")
    );
    assert!(matches!(
        guess_server(b"example.com"),
        ServerTarget::Verisign(_)
    ));
}

#[test]
fn tld_alone_asks_iana() {
    assert_eq!(guess_server(b"xyz"), ServerTarget::Iana); // new gTLD without a dot
    assert_eq!(guess_server(b"de"), ServerTarget::Iana); // dotless TLD table entry
}

#[test]
fn ipv4_asn_email() {
    assert_eq!(
        guess_server(b"1.2.3.4"),
        ServerTarget::Host("whois.apnic.net")
    );
    assert_eq!(guess_server(b"AS248"), ServerTarget::Host("whois.ripe.net"));
    assert_eq!(
        guess_server(b"foo@example.net"),
        ServerTarget::UnknownObject
    );
}

#[test]
fn rpsl_ipv6_and_unknown() {
    assert_eq!(guess_server(b"AS1:"), ServerTarget::Host("whois.arin.net"));
    assert_eq!(guess_server(b"AS0:"), ServerTarget::UnknownAllocation);
    assert_eq!(
        guess_server(b"2001:600::1"),
        ServerTarget::Host("whois.ripe.net")
    );
    assert_eq!(guess_server(b"unknown-object"), ServerTarget::Default);
}

#[test]
fn new_gtld_uses_nic_host() {
    assert_eq!(
        guess_server(b"example.xyz"),
        ServerTarget::Host("whois.nic.xyz")
    );
}

#[test]
fn ipv6_uses_iana_and_overrides() {
    assert_eq!(
        guess_server(b"2001:5000::1"),
        ServerTarget::Host("whois.ripe.net")
    );
    assert_eq!(
        guess_server(b"2610:100::1"),
        ServerTarget::Host("whois.arin.net")
    );
    assert_eq!(
        guess_server(b"2400:0100::1"),
        ServerTarget::Host("whois.nic.or.kr")
    );
    assert_eq!(guess_server(b"2002:c000:0201::1"), ServerTarget::SixToFour);
    assert_eq!(guess_server(b"2001:0::1"), ServerTarget::Teredo);
}

#[test]
fn ipv4_uses_iana_rir_and_recovered_data() {
    assert_eq!(
        guess_server(b"8.8.8.8"),
        ServerTarget::Host("whois.arin.net")
    );
    assert_eq!(
        guess_server(b"1.1.1.1"),
        ServerTarget::Host("whois.apnic.net")
    );
    assert_eq!(
        guess_server(b"45.4.0.1"),
        ServerTarget::Host("whois.lacnic.net")
    );
    // Private and loopback space goes to ARIN for its explanation.
    assert_eq!(
        guess_server(b"10.0.0.1"),
        ServerTarget::Host("whois.arin.net")
    );
    assert_eq!(
        guess_server(b"127.0.0.1"),
        ServerTarget::Host("whois.arin.net")
    );
    // Multicast and future-use space has no useful whois answer.
    assert_eq!(guess_server(b"224.0.0.1"), ServerTarget::UnknownObject);
}
