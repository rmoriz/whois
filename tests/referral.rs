// SPDX-License-Identifier: GPL-2.0-or-later
//! Tests for referral detection.
use whois::whois::referral::*;

#[test]
fn arin_last_referral_wins() {
    let mut t = ReferralTracker::new();
    let mut s = t.scan(Some(HandlerKind::Arin));
    s.feed(b"ReferralServer: whois://whois.ripe.net");
    s.feed(b"ReferralServer: rwhois://rwhois.example:4321/");
    assert_eq!(s.finish(b"whois.arin.net").unwrap(), b"rwhois.example:4321");
}

#[test]
fn iana_first_refer_wins() {
    let mut t = ReferralTracker::new();
    let mut s = t.scan(Some(HandlerKind::Iana));
    s.feed(b"refer:        whois.apnic.net");
    s.feed(b"refer:        whois.ripe.net");
    assert_eq!(s.finish(b"whois.iana.org").unwrap(), b"whois.apnic.net");
}

#[test]
fn recursive_ignores_first_domain_name_block() {
    let mut t = ReferralTracker::new();
    let mut s = t.scan(Some(HandlerKind::Recursive));
    s.feed(b"Domain Name: EXAMPLE.COM");
    s.feed(b"Registrar WHOIS Server: whois.example-registrar.com");
    assert_eq!(
        s.finish(b"whois.verisign-grs.com").unwrap(),
        b"whois.example-registrar.com"
    );
}

#[test]
fn self_referral_is_suppressed() {
    let mut t = ReferralTracker::new();
    let mut s = t.scan(Some(HandlerKind::Iana));
    s.feed(b"refer: whois.iana.org");
    assert!(s.finish(b"whois.iana.org").is_none());
}
