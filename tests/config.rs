// SPDX-License-Identifier: GPL-2.0-or-later
use whois::whois::config::match_query_in;

#[test]
fn matches_case_insensitive_ere() {
    let dir = std::env::temp_dir().join("whois-conf-test");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("whois.conf");
    std::fs::write(&path, "# comment\n\\.example\\.net$ whois.example.net\n").unwrap();
    assert_eq!(
        match_query_in(&path, b"host.example.net").unwrap().unwrap(),
        b"whois.example.net".to_vec()
    );
    assert!(match_query_in(&path, b"example.org").unwrap().is_none());
}

#[test]
fn rejects_three_tokens() {
    let dir = std::env::temp_dir().join("whois-conf-test2");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("whois.conf");
    std::fs::write(&path, "\\.x$ host extra\n").unwrap();
    assert!(match_query_in(&path, b"a.x").is_err());
}
