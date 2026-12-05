// SPDX-License-Identifier: GPL-2.0-or-later
//! Tests for whois.conf matching.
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

#[test]
fn rule_crossing_the_read_boundary_is_not_split() {
    let dir = std::env::temp_dir().join("whois-conf-test-boundary");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("whois.conf");
    // A 500-byte comment plus newline puts the rule at offset 501, so the
    // server token straddles the 512-byte read boundary.
    let mut content = vec![b'#'; 500];
    content.push(b'\n');
    content.extend_from_slice(b"\\.example\\.net$ whois.example.net\n");
    std::fs::write(&path, &content).unwrap();
    assert_eq!(
        match_query_in(&path, b"host.example.net").unwrap().unwrap(),
        b"whois.example.net".to_vec()
    );
}

#[test]
fn two_token_fragment_does_not_truncate_the_server() {
    let dir = std::env::temp_dir().join("whois-conf-test-boundary-two");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("whois.conf");
    // The rule starts at offset 491, so the first 512-byte read ends inside
    // the server name. The fragment has two tokens and must not be matched.
    let mut content = vec![b'#'; 490];
    content.push(b'\n');
    content.extend_from_slice(b"\\.example\\.net$ whois.example.net\n");
    std::fs::write(&path, &content).unwrap();
    assert_eq!(
        match_query_in(&path, b"host.example.net").unwrap().unwrap(),
        b"whois.example.net".to_vec()
    );
}

#[test]
fn io_errors_use_strerror_text() {
    let dir = std::env::temp_dir().join("whois-conf-test-dir");
    std::fs::create_dir_all(&dir).unwrap();
    let error = match_query_in(&dir, b"example.net").unwrap_err();
    assert!(error.starts_with("Cannot read "), "{error}");
    assert!(!error.contains("(os error"), "{error}");
}
