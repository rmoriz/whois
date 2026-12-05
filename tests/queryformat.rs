// SPDX-License-Identifier: GPL-2.0-or-later
//! Tests for per-server query formatting.
use whois::whois::queryformat::*;

#[test]
fn ripe_server_gets_the_project_client_tag() {
    let q = queryformat(b"whois.ripe.net", b"", b"AS3333", b"rmoriz/0.3.0");
    assert_eq!(q.bytes, b"-V rmoriz/0.3.0 --charset UTF-8 AS3333".to_vec());
}

#[test]
fn ripe_server_gets_client_tag() {
    let q = queryformat(b"whois.ripe.net", b"", b"AS248", b"Md5.6.6");
    assert_eq!(q.bytes, b"-V Md5.6.6 --charset UTF-8 AS248".to_vec());
}

#[test]
fn traditional_server_warns_and_keeps_flags() {
    let q = queryformat(b"whois.denic.de", b"-T dn ", b"example.de", b"Md5.6.6");
    assert_eq!(q.bytes, b"-T dn example.de".to_vec());
}

#[test]
fn arin_mangles_query() {
    assert_eq!(
        queryformat(b"whois.arin.net", b"", b"AS248", b"Md5.6.6").bytes,
        b"a 248".to_vec()
    );
    assert_eq!(
        queryformat(b"whois.arin.net", b"", b"1.2.3.0/24", b"Md5.6.6").bytes,
        b"r + = 1.2.3.0/24".to_vec()
    );
    assert_eq!(
        queryformat(b"whois.arin.net", b"", b"1.2.3.4", b"Md5.6.6").bytes,
        b"n + 1.2.3.4".to_vec()
    );
}

#[test]
fn charset_options_and_new_gtld_default() {
    let q = queryformat(b"whois.ripe.net", b"", b"example.net", b"Md5.6.6");
    assert_eq!(q.charset.unwrap().charset, "utf-8");
    assert_eq!(q.bytes, b"-V Md5.6.6 --charset UTF-8 example.net".to_vec());
    assert_eq!(
        queryformat(b"whois.nic.xyz", b"", b"example.xyz", b"Md5.6.6")
            .charset
            .unwrap()
            .charset,
        "utf-8"
    );
}

#[test]
fn denic_default_flags() {
    // Upstream builds "-T dn" + ",ace" with no space between them. A space
    // makes DENIC answer "55000000007 Request not clearly specified".
    assert_eq!(
        queryformat(b"whois.denic.de", b"", b"example.de", b"Md5.6.6").bytes,
        b"-T dn,ace example.de".to_vec()
    );
}

#[test]
fn denic_query_has_no_space_before_ace() {
    let query = queryformat(b"whois.denic.de", b"", b"moriz.de", b"Md5.6.6");
    assert!(!query
        .bytes
        .windows(b"dn ,ace".len())
        .any(|w| w == b"dn ,ace"));
}

#[test]
fn recodes_latin1_to_utf8() {
    let mut r = whois::whois::recode::Recoder::open("UTF-8", "iso-8859-1").unwrap();
    assert_eq!(r.recode(b"caf\xe9"), "café".as_bytes().to_vec());
}
