// SPDX-License-Identifier: GPL-2.0-or-later
//! Tests for the socket read path.
use std::io::Write;
use std::net::TcpListener;
use whois::whois::net::Connection;

#[test]
fn reads_in_1999_byte_chunks_without_newline() {
    let l = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut c = l.accept().unwrap().0;
        c.write_all(&vec![b'x'; 4500]).unwrap();
    });
    let port = addr.port().to_string();
    let mut c = Connection::open(b"127.0.0.1", Some(port.as_bytes())).unwrap();
    let mut line = Vec::new();
    assert!(c.read_line(&mut line).unwrap());
    assert_eq!(line.len(), 1999);
    line.clear();
    assert!(c.read_line(&mut line).unwrap());
    assert_eq!(line.len(), 1999);
    line.clear();
    assert!(c.read_line(&mut line).unwrap());
    assert_eq!(line.len(), 502);
}

#[test]
fn reads_until_newline_and_keeps_it() {
    let l = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut c = l.accept().unwrap().0;
        c.write_all(b"hello\r\nrest").unwrap();
    });
    let port = addr.port().to_string();
    let mut c = Connection::open(b"127.0.0.1", Some(port.as_bytes())).unwrap();
    let mut line = Vec::new();
    assert!(c.read_line(&mut line).unwrap());
    assert_eq!(line, b"hello\r\n");
}
