// SPDX-License-Identifier: GPL-2.0-or-later
//! Tests for the whois command line.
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
fn long_flag_argument_starting_with_dashes_keeps_its_own_name() {
    // getopt_long consumes `--diff-versions` as the argument of
    // `--show-version`; the flag string must still name the matched option.
    let c = parse_from(os(&[
        "whois",
        "--show-version",
        "--diff-versions",
        "example.de",
    ]));
    assert_eq!(c.flags, b"--show-version --diff-versions ".to_vec());
}

#[test]
fn closed_stdout_pipe_terminates_by_sigpipe() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::os::unix::process::ExitStatusExt;
    use std::process::{Command, Stdio};

    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let _ = socket.read(&mut [0u8; 64]);
        let line = [b'x'; 1024];
        for _ in 0..4096 {
            if socket.write_all(&line).is_err() {
                break;
            }
        }
    });

    let mut child = Command::new(env!("CARGO_BIN_EXE_whois"))
        .args(["-h", "127.0.0.1", "-p", &port, "example.net"])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    // Close the read end before the child can finish writing.
    drop(child.stdout.take());
    let status = child.wait().unwrap();

    assert_eq!(
        status.signal(),
        Some(13),
        "expected death by SIGPIPE, got {status:?}"
    );
}

#[test]
fn i_sets_iana_target_and_h_hides() {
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

#[test]
fn port_applies_without_host() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::process::Command;

    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut request = [0u8; 64];
        let _ = socket.read(&mut request).unwrap();
        socket.write_all(b"Name: Example\r\n").unwrap();
    });

    let output = Command::new(env!("CARGO_BIN_EXE_whois"))
        .args(["-p", &port, "foobar-baz"])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("WHOIS_SERVER", "127.0.0.1")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"Name: Example\n");
}

#[test]
fn non_utf8_query_survives_verbose() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::os::unix::ffi::OsStringExt;
    use std::process::Command;
    use std::sync::mpsc;

    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut request = Vec::new();
        let mut buffer = [0u8; 64];
        while !request.ends_with(b"\r\n") {
            let read = socket.read(&mut buffer).unwrap();
            if read == 0 {
                break;
            }
            request.extend_from_slice(&buffer[..read]);
        }
        sender.send(request).unwrap();
        socket.write_all(b"Name: X\r\n").unwrap();
    });

    let output = Command::new(env!("CARGO_BIN_EXE_whois"))
        .args(["-h", "127.0.0.1", "-p", &port, "--verbose"])
        .arg(OsString::from_vec(b"caf\xe9.net".to_vec()))
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .output()
        .unwrap();
    assert_eq!(receiver.recv().unwrap(), b"caf\xe9.net\r\n");
    assert!(output
        .stdout
        .windows(b"Query string: \"caf\xe9.net\"\n\n".len())
        .any(|window| window == b"Query string: \"caf\xe9.net\"\n\n"));
}

#[test]
fn sends_the_project_client_tag_to_ripe_servers() {
    let cli = parse_from(os(&["whois", "AS3333"]));
    assert_eq!(cli.client_tag, b"rmoriz/0.3.1".to_vec());
    let cli = parse_from(os(&["whois", "-V", "custom/1.2", "AS3333"]));
    assert_eq!(cli.client_tag, b"custom/1.2".to_vec());
}

#[test]
fn version_names_project_upstream_and_license() {
    use std::process::Command;
    let output = Command::new(env!("CARGO_BIN_EXE_whois"))
        .arg("--version")
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "whois/rmoriz 0.3.1\n\nBased on whois 5.6.6 by Marco d'Itri.\n\nCopyright (C) 2026 Roland Moriz\nhttps://github.com/rmoriz/whois\n\nLicense GPL-2.0-or-later.\n"
    );
}

#[test]
fn emoji_mode_sends_punycode_to_the_server() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::process::Command;
    use std::sync::mpsc;

    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut request = Vec::new();
        let mut buffer = [0u8; 64];
        while !request.ends_with(b"\r\n") {
            let read = socket.read(&mut buffer).unwrap();
            if read == 0 {
                break;
            }
            request.extend_from_slice(&buffer[..read]);
        }
        sender.send(request).unwrap();
        socket.write_all(b"Name: X\r\n").unwrap();
    });

    let output = Command::new(env!("CARGO_BIN_EXE_whois"))
        .args(["--emoji", "-h", "127.0.0.1", "-p", &port])
        .arg("🍕.ws")
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(receiver.recv().unwrap(), b"xn--vi8h.ws\r\n");
}
