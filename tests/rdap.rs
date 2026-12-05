// SPDX-License-Identifier: GPL-2.0-or-later
//! Tests for RDAP lookup and rendering.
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

/// Accepts `responses.len()` connections and answers them in order.
fn server_sequence(responses: Vec<Vec<u8>>) -> (String, mpsc::Receiver<Vec<Vec<u8>>>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let mut requests = Vec::new();
        for response in responses {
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
            requests.push(request);
            socket.write_all(&response).unwrap();
        }
        sender.send(requests).unwrap();
    });
    (format!("http://127.0.0.1:{port}"), receiver)
}

fn rdap_response(body: &[u8]) -> Vec<u8> {
    rdap_status_response("200 OK", body)
}

fn rdap_status_response(status: &str, body: &[u8]) -> Vec<u8> {
    [
        format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes(),
        body.to_vec(),
    ]
    .concat()
}

#[test]
fn rdap_follows_a_related_registrar_link() {
    let registrar_body = br#"{
        "objectClassName": "domain",
        "ldhName": "example.test",
        "events": [{"eventAction": "registration", "eventDate": "2099-01-01T00:00:00Z"}],
        "entities": [
            {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Registrant Person"]]]},
            {"roles": ["technical"], "vcardArray": ["vcard", [["fn", {}, "text", "Tech Person"]]]}
        ],
        "redacted": [{"name": {"type": "Registrant Email"}}]
    }"#;
    let (registrar, _registrar_requests) = server(rdap_response(registrar_body));

    let registry_body = format!(
        r#"{{
            "objectClassName": "domain",
            "ldhName": "example.test",
            "events": [{{"eventAction": "registration", "eventDate": "2000-01-01T00:00:00Z"}}],
            "entities": [{{
                "roles": ["registrar"],
                "vcardArray": ["vcard", [["fn", {{}}, "text", "Example Registrar"]]]
            }}],
            "links": [{{
                "rel": "related",
                "type": "application/rdap+json",
                "href": "{registrar}/v1/domain/example.test"
            }}]
        }}"#
    );
    let (base, _registry_requests) = server(rdap_response(registry_body.as_bytes()));

    let output = bin()
        .args(["--rdap", "-h", &base, "example.test"])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("Registrant Name: Registrant Person"),
        "{stdout}"
    );
    assert!(stdout.contains("Tech Name: Tech Person"), "{stdout}");
    assert!(
        stdout.contains("Creation Date: 2000-01-01T00:00:00Z"),
        "the registry record must be kept:\n{stdout}"
    );
    assert!(
        !stdout.contains("2099-01-01"),
        "the registrar record must not replace the registry:\n{stdout}"
    );
    assert!(
        stdout.contains("% Registry redaction: Registrant Email"),
        "{stdout}"
    );
    assert!(
        stdout.contains(&format!("% RDAP source: {base}/domain/example.test")),
        "{stdout}"
    );
    assert!(
        stdout.contains(&format!(
            "% RDAP contacts: {registrar}/v1/domain/example.test"
        )),
        "{stdout}"
    );
}

#[test]
fn rdap_no_recursion_does_not_follow_referrals() {
    let related_body = br#"{
        "objectClassName": "domain",
        "ldhName": "example.test",
        "entities": [
            {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Related Registrant"]]]}
        ]
    }"#;
    let (related, related_requests) = server(rdap_response(related_body));

    let registry_body = format!(
        r#"{{
            "objectClassName": "domain",
            "ldhName": "example.test",
            "entities": [{{
                "roles": ["registrar"],
                "vcardArray": ["vcard", [["fn", {{}}, "text", "Example Registrar"]]]
            }}],
            "links": [{{
                "rel": "related",
                "type": "application/rdap+json",
                "href": "{related}/v1/domain/example.test"
            }}]
        }}"#
    );
    let (base, _requests) = server(rdap_response(registry_body.as_bytes()));

    let output = bin()
        .args(["--rdap", "--no-recursion", "-h", &base, "example.test"])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Registrar: Example Registrar"), "{stdout}");
    assert!(!stdout.contains("Related Registrant"), "{stdout}");
    assert!(!stdout.contains("% RDAP contacts:"), "{stdout}");
    assert!(
        related_requests.try_recv().is_err(),
        "--no-recursion must not contact the related server"
    );
}

#[test]
fn rdap_keeps_registry_contacts_without_following() {
    let related_body = br#"{
        "objectClassName": "domain",
        "ldhName": "related.test",
        "entities": [
            {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Related Registrant"]]]}
        ]
    }"#;
    let (related, related_requests) = server(rdap_response(related_body));

    let registry_body = format!(
        r#"{{
            "objectClassName": "domain",
            "ldhName": "example.test",
            "entities": [{{
                "roles": ["registrant"],
                "vcardArray": ["vcard", [["fn", {{}}, "text", "Registry Registrant"]]]
            }}],
            "links": [{{
                "rel": "related",
                "type": "application/rdap+json",
                "href": "{related}/v1/domain/example.test"
            }}]
        }}"#
    );
    let (base, _requests) = server(rdap_response(registry_body.as_bytes()));

    let output = bin()
        .args(["--rdap", "-h", &base, "example.test"])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("Registrant Name: Registry Registrant"),
        "{stdout}"
    );
    assert!(!stdout.contains("Related Registrant"), "{stdout}");
    assert!(
        related_requests.try_recv().is_err(),
        "a record with contacts must not fetch the related server"
    );
}

#[test]
fn rdap_json_does_not_follow_referrals() {
    let related_body = br#"{"objectClassName":"domain","ldhName":"related.test"}"#;
    let (related, related_requests) = server(rdap_response(related_body));
    let registry_body = format!(
        r#"{{
            "objectClassName": "domain",
            "ldhName": "example.test",
            "links": [{{"rel": "related", "type": "application/rdap+json", "href": "{related}/v1/domain/example.test"}}]
        }}"#
    );
    let (base, _requests) = server(rdap_response(registry_body.as_bytes()));

    let output = bin()
        .args(["--rdap", "--json", "-h", &base, "example.test"])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("\"example.test\""), "{stdout}");
    assert!(!stdout.contains("\"related.test\""), "{stdout}");
    assert!(
        related_requests.try_recv().is_err(),
        "--json must not contact the related RDAP server"
    );
}

#[test]
fn rdap_referral_failure_falls_back_to_the_registry() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let dead = listener.local_addr().unwrap().port();
    drop(listener);

    let registry_body = format!(
        r#"{{
            "objectClassName": "domain",
            "ldhName": "example.test",
            "entities": [{{
                "roles": ["registrar"],
                "vcardArray": ["vcard", [["fn", {{}}, "text", "Example Registrar"]]]
            }}],
            "links": [{{
                "rel": "related",
                "type": "application/rdap+json",
                "href": "http://127.0.0.1:{dead}/v1/domain/example.test"
            }}]
        }}"#
    );
    let (base, _requests) = server(rdap_response(registry_body.as_bytes()));

    let output = bin()
        .args(["--rdap", "-h", &base, "example.test"])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Registrar: Example Registrar"), "{stdout}");
}

#[test]
fn rdap_falls_back_to_the_nameserver_endpoint_for_a_host_query() {
    let nameserver_body = br#"{
        "objectClassName": "nameserver",
        "ldhName": "NS1.MORIZ.COM",
        "ipAddresses": {
            "v4": ["108.61.171.158"],
            "v6": ["2001:19F0:6C01:C4:5400:FF:FE61:8DE3"]
        },
        "events": [{"eventAction": "last update of RDAP database", "eventDate": "2026-11-30T16:17:58Z"}]
    }"#;
    let (base, requests) = server_sequence(vec![
        rdap_status_response("404 Not Found", b"{}"),
        rdap_response(nameserver_body),
    ]);

    let output = bin()
        .args(["--rdap", "-h", &base, "ns1.moriz.com"])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Server Name: NS1.MORIZ.COM"), "{stdout}");
    assert!(stdout.contains("IP Address: 108.61.171.158"), "{stdout}");
    assert!(
        stdout.contains("IP Address: 2001:19F0:6C01:C4:5400:FF:FE61:8DE3"),
        "{stdout}"
    );
    assert!(
        stdout.contains(&format!("% RDAP source: {base}/nameserver/ns1.moriz.com")),
        "{stdout}"
    );
    assert!(!stdout.contains("Domain Name:"), "{stdout}");

    let requests = requests.recv().unwrap();
    let paths: Vec<String> = requests
        .iter()
        .map(|request| {
            String::from_utf8_lossy(request)
                .lines()
                .next()
                .unwrap_or("")
                .to_string()
        })
        .collect();
    assert_eq!(
        paths,
        [
            "GET /domain/ns1.moriz.com HTTP/1.1",
            "GET /nameserver/ns1.moriz.com HTTP/1.1"
        ]
    );
}

#[test]
fn rdap_falls_back_to_the_nameserver_endpoint_when_a_domain_query_is_rejected() {
    // PIR answers a multi-label `/domain/` path with 400 instead of 404,
    // though the same name is a valid nameserver.
    let nameserver_body = br#"{
        "objectClassName": "nameserver",
        "ldhName": "NS2.MORIZ.ORG",
        "ipAddresses": {"v4": ["108.61.171.158"]}
    }"#;
    let (base, requests) = server_sequence(vec![
        rdap_status_response("400 Bad Request", b"{}"),
        rdap_response(nameserver_body),
    ]);

    let output = bin()
        .args(["--rdap", "-h", &base, "ns2.moriz.org"])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Server Name: NS2.MORIZ.ORG"), "{stdout}");
    assert!(stdout.contains("IP Address: 108.61.171.158"), "{stdout}");
    assert!(
        stdout.contains(&format!("% RDAP source: {base}/nameserver/ns2.moriz.org")),
        "{stdout}"
    );

    let requests = requests.recv().unwrap();
    let first_line = |request: &Vec<u8>| {
        String::from_utf8_lossy(request)
            .lines()
            .next()
            .unwrap_or("")
            .to_string()
    };
    assert_eq!(
        requests.iter().map(first_line).collect::<Vec<_>>(),
        [
            "GET /domain/ns2.moriz.org HTTP/1.1",
            "GET /nameserver/ns2.moriz.org HTTP/1.1"
        ]
    );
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
        .args(["--rdap", "--json", "-h", &base, "example.de"])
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
    assert!(
        request.contains("Accept: application/rdap+json"),
        "missing Accept header: {request}"
    );
    assert!(
        request.contains(&format!(
            "User-Agent: whois-rmoriz/{} (+https://github.com/rmoriz/whois)",
            env!("CARGO_PKG_VERSION")
        )),
        "missing User-Agent: {request}"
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
        .args(["--rdap", "--json", "-h", &base, "münchen.de"])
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
fn rdap_json_is_rendered_like_whois() {
    let body = br#"{
        "objectClassName": "domain",
        "ldhName": "EXAMPLE.COM",
        "handle": "2336799_DOMAIN_COM-VRSN",
        "status": ["clientDeleteProhibited", "clientTransferProhibited"],
        "events": [
            {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
            {"eventAction": "last changed", "eventDate": "2024-08-14T07:01:39Z"},
            {"eventAction": "expiration", "eventDate": "2025-08-13T04:00:00Z"}
        ],
        "nameservers": [
            {"ldhName": "A.IANA-SERVERS.NET"},
            {"ldhName": "B.IANA-SERVERS.NET"}
        ],
        "secureDNS": {"zoneSigned": true, "delegationSigned": true},
        "entities": [{
            "objectClassName": "entity",
            "roles": ["registrar"],
            "vcardArray": ["vcard", [
                ["version", {}, "text", "4.0"],
                ["fn", {}, "text", "Example Registrar, Inc."],
                ["email", {}, "text", "abuse@example.test"]
            ]]
        }],
        "notices": [{"title": "Terms of Use", "description": ["Use is subject to terms."]}]
    }"#;
    let response = [
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes(),
        body.to_vec(),
    ]
    .concat();
    let (base, _requests) = server(response);

    let output = bin()
        .args(["--rdap", "-h", &base, "example.com"])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));

    let expected = format!(
        "% This response was interpolated from RDAP JSON, not retrieved from a WHOIS server.\n\
% RDAP source: {base}/domain/example.com\n\
% RDAP object: domain\n\
%\n\
% Terms of Use\n\
% Use is subject to terms.\n\
\n\
Domain Name: EXAMPLE.COM\n\
Registry Domain ID: 2336799_DOMAIN_COM-VRSN\n\
Registrar: Example Registrar, Inc.\n\
Registrar Email: abuse@example.test\n\
Creation Date: 1995-08-14T04:00:00Z\n\
Updated Date: 2024-08-14T07:01:39Z\n\
Registry Expiry Date: 2025-08-13T04:00:00Z\n\
Domain Status: clientDeleteProhibited\n\
Domain Status: clientTransferProhibited\n\
Name Server: A.IANA-SERVERS.NET\n\
Name Server: B.IANA-SERVERS.NET\n\
DNSSEC: signedDelegation\n"
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), expected);
}

#[test]
fn rdap_renders_extended_fields() {
    let body = r#"{
        "objectClassName": "domain",
        "ldhName": "xn--mnchen-3ya.de",
        "unicodeName": "münchen.de",
        "handle": "D123",
        "port43": "whois.example",
        "publicIds": [{"type": "IANA Registrar ID", "identifier": "376"}],
        "entities": [{
            "roles": ["registrar"],
            "handle": "376",
            "publicIds": [{"type": "IANA Registrar ID", "identifier": "376"}],
            "vcardArray": ["vcard", [
                ["fn", {}, "text", "Example Registrar"],
                ["adr", {}, "text", ["Main Street 1", "Berlin", "10115", "DE"]]
            ]],
            "entities": [{
                "roles": ["abuse"],
                "vcardArray": ["vcard", [
                    ["email", {}, "text", "abuse@example.test"],
                    ["tel", {}, "text", "tel:+49.30.123"]
                ]]
            }]
        }],
        "nameservers": [{
            "ldhName": "ns1.example",
            "handle": "NS1",
            "status": ["associated"],
            "ipAddresses": {"v4": ["192.0.2.1"], "v6": ["2001:db8::1"]}
        }],
        "secureDNS": {
            "delegationSigned": true,
            "dsData": [{"keyTag": 2371, "algorithm": 13, "digestType": 2, "digest": "ABCD"}]
        },
        "links": [{"rel": "self", "href": "https://rdap.example/domain/xn--mnchen-3ya.de"}],
        "variants": [{"ldhName": "xn--mnchen-3ya.de", "relation": ["registered"]}],
        "redacted": [{"name": {"type": "Registrant Contact"}, "prePath": "$.entities[0]"}]
    }"#
    .as_bytes();
    let response = [
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes(),
        body.to_vec(),
    ]
    .concat();
    let (base, _requests) = server(response);

    let output = bin()
        .args(["--rdap", "-h", &base, "münchen.de"])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);

    for expected in [
        "Unicode Name: münchen.de",
        "WHOIS Server: whois.example",
        "Domain IANA ID: 376",
        "Registrar IANA ID: 376",
        "Registrar Address: Main Street 1, Berlin, 10115, DE",
        "Registrar Abuse Contact Email: abuse@example.test",
        "Registrar Abuse Contact Phone: +49.30.123",
        "Name Server Handle: NS1",
        "Name Server Status: associated",
        "Name Server IP: 192.0.2.1",
        "Name Server IP: 2001:db8::1",
        "DS Data: 2371 13 2 ABCD",
        "RDAP Link: self https://rdap.example/domain/xn--mnchen-3ya.de",
        "IDN Variant: xn--mnchen-3ya.de (registered)",
        "% Registry redaction: Registrant Contact",
        "% Registry redaction path: $.entities[0]",
    ] {
        assert!(
            stdout.contains(expected),
            "missing {expected:?} in:\n{stdout}"
        );
    }
}

#[test]
fn rdap_not_found_renders_a_short_view_and_succeeds() {
    // A registry saying "no such object" is a successful query: WHOIS reports
    // "No match" and exits 0, so RDAP must not turn it into a failure.
    let body = br#"{
        "errorCode": 404,
        "title": "Not Found",
        "description": ["net.google not found"],
        "notices": [{"title": "RDAP Terms of Service", "description": ["long boilerplate"]}]
    }"#;
    let (base, _requests) = server(rdap_status_response("404 Not Found", body));

    let output = bin()
        .args(["--rdap", "-h", &base, "net.google"])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("% HTTP 404 Not Found"), "stdout: {stdout}");
    assert!(
        stdout.contains("% net.google not found"),
        "stdout: {stdout}"
    );
    assert!(stdout.contains("% RDAP source: "), "stdout: {stdout}");
    // The raw error object and the notice boilerplate stay out of the view.
    assert!(!stdout.contains("errorCode"), "stdout: {stdout}");
    assert!(!stdout.contains("long boilerplate"), "stdout: {stdout}");
    assert!(output.stderr.is_empty(), "stderr: {:?}", output.stderr);
}

#[test]
fn rdap_server_error_keeps_the_view_but_fails() {
    let body = br#"{"errorCode": 503, "title": "Service Unavailable", "description": ["try again later"]}"#;
    let (base, _requests) = server(rdap_status_response("503 Service Unavailable", body));

    let output = bin()
        .args(["--rdap", "-h", &base, "missing.example"])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("% HTTP 503 Service Unavailable"),
        "stdout: {stdout}"
    );
    assert!(stdout.contains("% try again later"), "stdout: {stdout}");
}

#[test]
fn rdap_json_prints_the_raw_error_body() {
    let body = br#"{"errorCode": 404, "title": "Not Found", "description": ["missing.example not found"]}"#;
    let (base, _requests) = server(rdap_status_response("404 Not Found", body));

    let output = bin()
        .args(["--rdap", "--json", "-h", &base, "missing.example"])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, [body.as_slice(), b"\n"].concat());
}

#[test]
fn rdap_error_without_a_json_body_points_at_json() {
    // An HTML error page must not be dumped into the terminal.
    let body = b"<html><body><h1>502 Bad Gateway</h1></body></html>";
    let (base, _requests) = server(rdap_status_response("502 Bad Gateway", body));

    let output = bin()
        .args(["--rdap", "-h", &base, "missing.example"])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("% HTTP 502"), "stdout: {stdout}");
    assert!(stdout.contains("--json"), "stdout: {stdout}");
    assert!(!stdout.contains("<html>"), "stdout: {stdout}");
}

#[test]
fn rdap_error_view_cannot_inject_lines() {
    let body = br#"{
        "errorCode": 404,
        "title": "Not Found\u001b[31m",
        "description": ["first\nforged line\u001b[0m"]
    }"#;
    let (base, _requests) = server(rdap_status_response("404 Not Found", body));

    let output = bin()
        .args(["--rdap", "-h", &base, "missing.example"])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        assert!(line.starts_with('%'), "unprefixed line: {line:?}");
    }
    assert!(!stdout.contains('\u{1b}'), "stdout: {stdout:?}");
}

#[test]
fn rdap_http_error_is_reported() {
    let body = b"{\"errorCode\":404,\"title\":\"Not Found\"}";
    let (base, _requests) = server(rdap_status_response("404 Not Found", body));

    let output = bin()
        .args(["--rdap", "-h", &base, "missing.example"])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("404"), "stdout: {stdout}");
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
    assert_eq!(output.stdout, b"");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("no RDAP server"),
        "stderr: {:?}",
        output.stderr
    );
}

#[test]
fn rdap_prints_every_vcard_contact_value() {
    let body = br#"{
        "objectClassName": "domain",
        "ldhName": "example.test",
        "entities": [{
            "roles": ["registrar"],
            "vcardArray": ["vcard", [
                ["fn", {}, "text", "Example Registrar"],
                ["email", {}, "text", "support@example.test"],
                ["email", {}, "text", "abuse@example.test"],
                ["tel", {}, "text", "tel:+1.555.0100"],
                ["tel", {}, "text", "tel:+1.555.0199"]
            ]]
        }]
    }"#;
    let response = [
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes(),
        body.to_vec(),
    ]
    .concat();
    let (base, _requests) = server(response);

    let output = bin()
        .args(["--rdap", "-h", &base, "example.test"])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));

    let stdout = String::from_utf8_lossy(&output.stdout);
    for expected in [
        "Registrar Email: support@example.test\n",
        "Registrar Email: abuse@example.test\n",
        "Registrar Phone: +1.555.0100\n",
        "Registrar Phone: +1.555.0199\n",
    ] {
        assert!(
            stdout.contains(expected),
            "missing {expected:?} in:\n{stdout}"
        );
    }
}

#[test]
fn rdap_field_values_cannot_inject_lines_or_escapes() {
    let body = br#"{
        "objectClassName": "domain",
        "ldhName": "example.test",
        "entities": [{
            "roles": ["registrar"],
            "vcardArray": ["vcard", [
                ["fn", {}, "text", "Evil\nRegistrar: forged\n\u001b[31mred"]
            ]]
        }]
    }"#;
    let response = [
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes(),
        body.to_vec(),
    ]
    .concat();
    let (base, _requests) = server(response);

    let output = bin()
        .args(["--rdap", "-h", &base, "example.test"])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("Registrar: Evil\n  Registrar: forged\n"),
        "continuation lines must stay indented:\n{stdout}"
    );
    assert!(
        !stdout.lines().any(|line| line == "Registrar: forged"),
        "forged field line:\n{stdout}"
    );
    assert!(
        !stdout.contains('\u{1b}'),
        "escape sequence reached the terminal:\n{stdout}"
    );
}

#[test]
fn rdap_non_json_body_exits_nonzero() {
    let body = b"<html>bad gateway</html>";
    let response = [
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes(),
        body.to_vec(),
    ]
    .concat();
    let (base, _requests) = server(response);

    let output = bin()
        .args(["--rdap", "-h", &base, "example.test"])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, [body.as_slice(), b"\n"].concat());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("cannot interpolate"),
        "stderr: {:?}",
        output.stderr
    );
}

#[test]
fn rdap_comments_cannot_inject_lines_or_escapes() {
    let body = br#"{
        "objectClassName": "domain",
        "ldhName": "example.test",
        "notices": [{
            "title": "Evil\u001b[31m\nforged",
            "description": ["Use is subject to terms."]
        }]
    }"#;
    let response = [
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes(),
        body.to_vec(),
    ]
    .concat();
    let (base, _requests) = server(response);

    let output = bin()
        .args(["--rdap", "-h", &base, "example.test"])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("% Evil [31m\n"), "{stdout}");
    assert!(stdout.contains("% forged\n"), "{stdout}");
    assert!(
        !stdout.contains('\u{1b}'),
        "escape reached the terminal:\n{stdout}"
    );
    assert!(
        !stdout.lines().any(|line| line == "forged"),
        "unprefixed line:\n{stdout}"
    );
}

#[test]
fn rdap_meta_lines_cannot_inject_lines_or_escapes() {
    let body = br#"{
        "objectClassName": "domain\u001b[31m\nforged",
        "rdapConformance": ["rdap_level_0\u001b[31m\rforged"],
        "ldhName": "example.test"
    }"#;
    let response = [
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes(),
        body.to_vec(),
    ]
    .concat();
    let (base, _requests) = server(response);

    let output = bin()
        .args(["--rdap", "-h", &base, "example.test"])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("% RDAP object: domain [31m forged\n"),
        "{stdout}"
    );
    assert!(
        stdout.contains("% RDAP conformance: rdap_level_0 [31m forged\n"),
        "{stdout}"
    );
    assert!(
        !stdout.contains('\u{1b}'),
        "escape reached the terminal:\n{stdout}"
    );
    assert!(
        !stdout.lines().any(|line| line == "forged"),
        "unprefixed line:\n{stdout}"
    );
}

#[test]
fn rdap_remote_labels_cannot_inject_lines_or_escapes() {
    let body = br#"{
        "objectClassName": "domain",
        "ldhName": "example.test",
        "events": [{
            "eventAction": "Evil\u001b[31m\nforged",
            "eventDate": "2020-01-01T00:00:00Z"
        }],
        "publicIds": [{
            "type": "IANA\u001b[31m\nforged",
            "identifier": "1"
        }]
    }"#;
    let response = [
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes(),
        body.to_vec(),
    ]
    .concat();
    let (base, _requests) = server(response);

    let output = bin()
        .args(["--rdap", "-h", &base, "example.test"])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Event Evil [31m forged: "), "{stdout}");
    assert!(stdout.contains("Domain IANA [31m forged: 1\n"), "{stdout}");
    assert!(
        !stdout.contains('\u{1b}'),
        "escape reached the terminal:\n{stdout}"
    );
    assert!(
        !stdout.lines().any(|line| line == "forged"),
        "unprefixed line:\n{stdout}"
    );
}
