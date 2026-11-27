// SPDX-License-Identifier: GPL-2.0-or-later
use std::ffi::OsString;
use whois::whois::cli::parse_from;

fn os(v: &[&str]) -> Vec<OsString> {
    v.iter().map(OsString::from).collect()
}

#[test]
fn ripe_flags_keep_order() {
    let c = parse_from(os(&["whois", "-B", "-i", "mnt-by", "AS248"]));
    assert_eq!(c.flags, b"-B -i mnt-by ".to_vec());
    assert_eq!(c.query, b"as248".to_vec()); // idn2 lookup lowercases ASCII
}

#[test]
fn dns_flags_go_to_fstring() {
    let c = parse_from(os(&["whois", "-T", "dn", "--show-tag-info", "example.de"]));
    assert_eq!(c.flags, b"-T dn --show-tag-info ".to_vec());
}

#[test]
fn i_sets_iana_target_and_H_hides() {
    let c = parse_from(os(&["whois", "-I", "-H", "example.de"]));
    assert_eq!(c.server.unwrap(), b"\x0e".to_vec());
    assert!(c.hide_discl);
}

#[test]
fn queries_local_server() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::process::Command;

    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut request = [0u8; 64];
        let read = socket.read(&mut request).unwrap();
        assert_eq!(&request[..read], b"example.net\r\n");
        socket.write_all(b"Name: Example\r\n\r\n").unwrap();
    });

    let output = Command::new(env!("CARGO_BIN_EXE_whois"))
        .args(["-h", "127.0.0.1", "-p", &port, "example.net"])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"Name: Example\n\n");
}
