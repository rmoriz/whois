// SPDX-License-Identifier: GPL-2.0-or-later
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

fn reference_lines(name: &str) -> Option<Vec<String>> {
    let path = std::path::Path::new("reference").join(name);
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

#[test]
fn generated_tables_match_reference_lists() {
    if !std::path::Path::new("reference/tld_serv_list").exists() {
        return;
    }

    let domains: Vec<String> = reference_lines("tld_serv_list")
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

    let ipv4_lines = reference_lines("ip_del_list").unwrap();
    let recovered: Vec<String> = reference_lines("ip_del_recovered.h")
        .unwrap()
        .into_iter()
        .filter(|line| line.contains('{'))
        .collect();
    let expected_ipv4 = recovered.len() + ipv4_lines.len();
    assert_eq!(expected_ipv4, ipv4_assign().len());
    for line in &ipv4_lines {
        let (network, _) = line.split_once(char::is_whitespace).unwrap();
        let (address, prefix) = network.split_once('/').unwrap();
        let octets: Vec<u32> = address.split('.').map(|p| p.parse().unwrap()).collect();
        let net = (octets[0] << 24) + (octets[1] << 16) + (octets[2] << 8) + octets[3];
        let prefix: u32 = prefix.parse().unwrap();
        let mask = if prefix == 0 {
            0
        } else {
            !(0xffff_ffffu32 >> prefix)
        };
        assert!(ipv4_assign()
            .iter()
            .any(|(n, m, _)| *n == net && *m == mask));
    }

    let ipv6_lines = reference_lines("ip6_del_list").unwrap();
    assert_eq!(ipv6_lines.len(), ipv6_assign().len());

    let asn_lines = reference_lines("as_del_list").unwrap();
    assert_eq!(asn_lines.len(), asn_assign().len());
    for line in &asn_lines {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let number = |token: &str| -> u32 {
            match token.split_once('.') {
                Some((high, low)) => {
                    (high.parse::<u32>().unwrap() << 16) + low.parse::<u32>().unwrap()
                }
                None => token.parse().unwrap(),
            }
        };
        let first = number(fields[0]);
        let last = number(fields[1]);
        assert!(asn_assign()
            .iter()
            .any(|(f, l, _)| *f == first && *l == last));
    }

    assert_eq!(
        reference_lines("new_gtlds_list").unwrap().len(),
        new_gtlds().len()
    );
    assert_eq!(
        reference_lines("nic_handles_list").unwrap().len(),
        nic_handles_post().len()
    );
    assert_eq!(
        reference_lines("servers_charset_list").unwrap().len(),
        servers_charset().len()
    );
}
