// SPDX-License-Identifier: GPL-2.0-or-later
use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::mpsc;

fn server(response: Vec<u8>) -> (String, mpsc::Receiver<Vec<u8>>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut request = Vec::new();
        let mut buffer = [0u8; 512];
        while !request.windows(4).any(|w| w == b"\r\n\r\n") {
            let read = socket.read(&mut buffer).unwrap();
            if read == 0 {
                break;
            }
            request.extend_from_slice(&buffer[..read]);
        }
        sender.send(request).unwrap();
        socket.write_all(&response).unwrap();
    });
    (format!("http://127.0.0.1:{port}"), receiver)
}

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_whois"))
}

#[test]
fn rdap_queries_domain_and_prints_json() {
    let body = br#"{"objectClassName":"domain","ldhName":"example.de"}"#;
    let response = [
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/rdap+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes(),
        body.to_vec(),
    ]
    .concat();
    let (base, requests) = server(response);

    let output = bin()
        .args(["--rdap", "-h", &base, "example.de"])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, [body.as_slice(), b"\n"].concat());

    let request = requests.recv().unwrap();
    let request = String::from_utf8_lossy(&request);
    assert!(
        request.starts_with("GET /domain/example.de HTTP/1.1"),
        "unexpected request: {request}"
    );
}

#[test]
fn rdap_uses_punycode_for_idn_queries() {
    let body = b"{}";
    let response = [
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes(),
        body.to_vec(),
    ]
    .concat();
    let (base, requests) = server(response);

    let output = bin()
        .args(["--rdap", "-h", &base, "münchen.de"])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));

    let request = String::from_utf8_lossy(&requests.recv().unwrap()).to_string();
    assert!(
        request.starts_with("GET /domain/xn--mnchen-3ya.de HTTP/1.1"),
        "unexpected request: {request}"
    );
}

#[test]
fn rdap_http_error_is_reported() {
    let body = br#"{"errorCode":404,"title":"Not Found"}"#;
    let response = [
        format!(
            "HTTP/1.1 404 Not Found\r\nContent-Type: application/rdap+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes(),
        body.to_vec(),
    ]
    .concat();
    let (base, _requests) = server(response);

    let output = bin()
        .args(["--rdap", "-h", &base, "missing.example"])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("404"), "stderr: {stderr}");
}

#[test]
fn rdap_without_known_server_fails() {
    let output = bin()
        .args(["--rdap", "example.zzz"])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("no RDAP server"),
        "stderr: {:?}",
        output.stderr
    );
}
