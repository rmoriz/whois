// SPDX-License-Identifier: GPL-2.0-or-later
//! Tests for the generated lookup tables.
use whois::whois::target::*;

#[test]
fn tld_order_and_specials() {
    let t = tld_serv();
    assert_eq!(t.len(), 403);
    assert_eq!(t[0].0, "br.com");
    assert!(matches!(
        t.iter().find(|(d, _)| *d == "com").unwrap().1,
        ServerTarget::Verisign(_)
    ));
    assert!(matches!(
        t.iter().find(|(d, _)| *d == "az").unwrap().1,
        ServerTarget::Web(_)
    ));
}

#[test]
fn ipv4_and_asn_entries() {
    let zero = ipv4_assign()
        .find(|(n, prefix, _)| *n == 0 && prefix_mask(*prefix) == 0xFF00_0000)
        .unwrap();
    assert!(matches!(zero.2, ServerTarget::UnknownObject));
    assert!(ipv4_assign().next().unwrap().0 > 0); // recovered networks come first
    let asn: Vec<_> = asn_assign().collect();
    assert!(asn.windows(2).all(|w| w[0].1 <= w[1].1));
}

#[test]
fn prefix_masks_match_the_data_lists() {
    assert_eq!(prefix_mask(0), 0);
    assert_eq!(prefix_mask(8), 0xFF00_0000);
    assert_eq!(prefix_mask(24), 0xFFFF_FF00);
    assert_eq!(prefix_mask(32), 0xFFFF_FFFF);
}

#[test]
fn generated_lists_are_complete() {
    assert_eq!(new_gtlds().len(), 1104);
    assert_eq!(servers_charset().len(), 74);
    assert_eq!(nic_handles_pre().len(), 11);
    assert_eq!(nic_handles_post().len(), 25);
}

fn data_lines(name: &str) -> Option<Vec<String>> {
    let path = std::path::Path::new("data").join(name);
    let text = std::fs::read_to_string(path).ok()?;
    Some(
        text.lines()
            .filter_map(|line| {
                let line = line.split('#').next().unwrap_or("").trim();
                (!line.is_empty()).then(|| line.to_string())
            })
            .collect(),
    )
}

fn target_matches(target: ServerTarget, token: &str) -> bool {
    match target {
        ServerTarget::UnknownObject => token == "UNKNOWN",
        ServerTarget::UnknownAllocation => token == "UNALLOCATED",
        ServerTarget::SixToFour => token == "6to4",
        ServerTarget::Teredo => token == "teredo",
        ServerTarget::Host(host) if token.contains('.') => host == token,
        ServerTarget::Host(host) => host == format!("whois.{token}.net"),
        _ => false,
    }
}

#[test]
fn generated_tables_match_data_lists() {
    let domains: Vec<String> = data_lines("tld_serv_list")
        .unwrap()
        .iter()
        .map(|line| {
            line.split_whitespace()
                .next()
                .unwrap()
                .trim_start_matches('.')
                .to_string()
        })
        .collect();
    assert_eq!(domains.len(), tld_serv().len());
    for (expected, (actual, _)) in domains.iter().zip(tld_serv()) {
        assert_eq!(expected, actual);
    }

    // The client stops at the first match, so a packed table must keep the
    // upstream order exactly; reordering would silently reroute queries.
    let recovered: Vec<String> = data_lines("ip_del_recovered.h")
        .unwrap()
        .into_iter()
        .filter(|line| line.contains('{'))
        .collect();
    let ipv4_lines = data_lines("ip_del_list").unwrap();
    let ipv4: Vec<_> = ipv4_assign().collect();
    assert_eq!(recovered.len() + ipv4_lines.len(), ipv4.len());
    for (line, (net, prefix, target)) in recovered.iter().zip(&ipv4) {
        let inside = &line[line.find('{').unwrap() + 1..line.find('}').unwrap()];
        let fields: Vec<&str> = inside.split(',').map(str::trim).collect();
        let expected_net = fields[0].trim_end_matches("UL").parse::<u32>().unwrap();
        let mask = fields[1].trim_end_matches("UL").parse::<u32>().unwrap();
        assert_eq!(*net, expected_net);
        assert_eq!(prefix_mask(*prefix), mask);
        assert!(target_matches(*target, fields[2].trim_matches('"')));
    }
    for (line, (net, prefix, target)) in ipv4_lines.iter().zip(&ipv4[recovered.len()..]) {
        let (network, server) = line.split_once(char::is_whitespace).unwrap();
        let (address, expected_prefix) = network.split_once('/').unwrap();
        let octets: Vec<u32> = address.split('.').map(|p| p.parse().unwrap()).collect();
        let expected_net = (octets[0] << 24) + (octets[1] << 16) + (octets[2] << 8) + octets[3];
        assert_eq!(*net, expected_net);
        assert_eq!(
            usize::from(*prefix),
            expected_prefix.parse::<usize>().unwrap()
        );
        assert!(target_matches(*target, server.trim()));
    }

    let ipv6_lines = data_lines("ip6_del_list").unwrap();
    let ipv6: Vec<_> = ipv6_assign().collect();
    assert_eq!(ipv6_lines.len(), ipv6.len());
    for (line, (net, prefix, target)) in ipv6_lines.iter().zip(&ipv6) {
        let (network, server) = line.split_once(char::is_whitespace).unwrap();
        let (address, expected_prefix) = network.split_once("::/").unwrap();
        let (high, low) = address.split_once(':').unwrap();
        let expected_net =
            (u32::from_str_radix(high, 16).unwrap() << 16) + u32::from_str_radix(low, 16).unwrap();
        assert_eq!(*net, expected_net);
        assert_eq!(
            usize::from(*prefix),
            expected_prefix.parse::<usize>().unwrap()
        );
        assert!(target_matches(*target, server.trim()));
    }

    let asn_lines = data_lines("as_del_list").unwrap();
    let asn: Vec<_> = asn_assign().collect();
    assert_eq!(asn_lines.len(), asn.len());
    let number = |token: &str| -> u32 {
        match token.split_once('.') {
            Some((high, low)) => (high.parse::<u32>().unwrap() << 16) + low.parse::<u32>().unwrap(),
            None => token.parse().unwrap(),
        }
    };
    for (line, (first, last, target)) in asn_lines.iter().zip(&asn) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        assert_eq!(*first, number(fields[0]));
        assert_eq!(*last, number(fields[1]));
        assert!(target_matches(*target, fields[2]));
    }

    assert_eq!(
        data_lines("new_gtlds_list").unwrap().len(),
        new_gtlds().len()
    );
    assert_eq!(
        data_lines("nic_handles_list").unwrap().len(),
        nic_handles_post().len()
    );
    assert_eq!(
        data_lines("servers_charset_list").unwrap().len(),
        servers_charset().len()
    );
}
