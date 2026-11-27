// SPDX-License-Identifier: GPL-2.0-or-later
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
