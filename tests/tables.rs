// SPDX-License-Identifier: GPL-2.0-or-later
use whois::whois::target::*;

#[test]
fn tld_order_and_specials() {
    let t = tld_serv();
    assert_eq!(t.len(), 403);
    assert_eq!(t[0].0, ".br.com");
    assert!(matches!(
        t.iter().find(|(d, _)| *d == ".com").unwrap().1,
        ServerTarget::Verisign(_)
    ));
    assert!(matches!(
        t.iter().find(|(d, _)| *d == ".az").unwrap().1,
        ServerTarget::Web(_)
    ));
}

#[test]
fn ipv4_and_asn_entries() {
    let zero = ipv4_assign()
        .iter()
        .find(|(n, m, _)| *n == 0 && *m == 0xFF00_0000)
        .unwrap();
    assert!(matches!(zero.2, ServerTarget::UnknownObject));
    assert!(ipv4_assign().first().unwrap().0 > 0); // recovered networks come first
    assert!(asn_assign().windows(2).all(|w| w[0].1 <= w[1].1));
}

#[test]
fn generated_lists_are_complete() {
    assert_eq!(new_gtlds().len(), 1104);
    assert_eq!(servers_charset().len(), 74);
    assert_eq!(nic_handles_pre().len(), 11);
    assert_eq!(nic_handles_post().len(), 25);
}
