// SPDX-License-Identifier: GPL-2.0-or-later
//! Golden tests against the C reference build. Skipped unless `WHOIS_REF_DIR`
//! points at a directory containing `whois` and `mkpasswd`.

mod support;

use std::ffi::OsString;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use support::FakeWhois;

fn reference_dir() -> Option<PathBuf> {
    std::env::var_os("WHOIS_REF_DIR").map(PathBuf::from)
}

fn run(binary: &Path, args: &[OsString], lang: &str) -> Output {
    let mut command = Command::new(binary);
    command
        .args(args)
        .arg0(binary.file_name().unwrap_or_default())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("LC_ALL", lang)
        .env("LANG", lang);
    command.output().unwrap()
}

fn compare(reference: &Path, candidate: &Path, args: &[OsString], lang: &str) {
    let expected = run(reference, args, lang);
    let actual = run(candidate, args, lang);
    assert_eq!(
        actual.stdout, expected.stdout,
        "stdout differs for {args:?}"
    );
    assert_eq!(
        actual.stderr, expected.stderr,
        "stderr differs for {args:?}"
    );
    assert_eq!(
        actual.status.code(),
        expected.status.code(),
        "status for {args:?}"
    );
}

fn os(values: &[&str]) -> Vec<OsString> {
    values.iter().map(OsString::from).collect()
}

#[test]
fn golden_help_version_and_cli_errors() {
    let Some(dir) = reference_dir() else { return };
    let reference = dir.join("whois");
    if !reference.exists() {
        return;
    }
    for args in [
        &["--version"][..],
        &["--help"][..],
        &["--bogus"][..],
        &["-Z"][..],
    ] {
        compare(
            &reference,
            Path::new(env!("CARGO_BIN_EXE_whois")),
            &os(args),
            "C",
        );
    }
}

#[test]
fn golden_query_with_disclaimer() {
    let Some(dir) = reference_dir() else { return };
    let reference = dir.join("whois");
    if !reference.exists() {
        return;
    }

    let response = b"# Welcome to the OVH WHOIS Server\r\nhidden line\r\n\r\nDomain Name: EXAMPLE.NET\r\nName: Example\r\n".to_vec();

    let first = FakeWhois::start(vec![response.clone()]);
    let port = first.addr.port().to_string();
    let args = os(&["-h", "127.0.0.1", "-p", &port, "-H", "example.net"]);
    let expected = run(&reference, &args, "C");

    let second = FakeWhois::start(vec![response]);
    let port = second.addr.port().to_string();
    let args = os(&["-h", "127.0.0.1", "-p", &port, "-H", "example.net"]);
    let actual = run(Path::new(env!("CARGO_BIN_EXE_whois")), &args, "C");

    assert_eq!(actual.status.code(), expected.status.code());
    assert_eq!(
        String::from_utf8_lossy(&actual.stdout),
        String::from_utf8_lossy(&expected.stdout)
    );
}

#[test]
fn golden_long_line_chunking() {
    let Some(dir) = reference_dir() else { return };
    let reference = dir.join("whois");
    if !reference.exists() {
        return;
    }

    let mut response = vec![b'x'; 4500];
    response.extend_from_slice(b"\r\n");
    let first = FakeWhois::start(vec![response.clone()]);
    let port = first.addr.port().to_string();
    let args = os(&["-h", "127.0.0.1", "-p", &port, "example.net"]);
    let expected = run(&reference, &args, "C");

    let second = FakeWhois::start(vec![response]);
    let port = second.addr.port().to_string();
    let args = os(&["-h", "127.0.0.1", "-p", &port, "example.net"]);
    let actual = run(Path::new(env!("CARGO_BIN_EXE_whois")), &args, "C");

    assert_eq!(actual.stdout, expected.stdout);
}

#[test]
fn golden_locales() {
    let Some(dir) = reference_dir() else { return };
    let reference = dir.join("whois");
    if !reference.exists() {
        return;
    }
    // The local macOS reference is built without NLS; detect that instead of
    // requiring an extra environment variable.
    let probe = run(&reference, &os(&["--help"]), "de_DE.UTF-8");
    if !String::from_utf8_lossy(&probe.stdout).contains("Aufruf:") {
        return;
    }
    for lang in ["de_DE.UTF-8", "fr_FR.UTF-8"] {
        compare(
            &reference,
            Path::new(env!("CARGO_BIN_EXE_whois")),
            &os(&["--help"]),
            lang,
        );
        compare(
            &reference,
            Path::new(env!("CARGO_BIN_EXE_whois")),
            &os(&["--version"]),
            lang,
        );
    }
}

#[test]
fn golden_mkpasswd_deterministic() {
    if std::env::var_os("WHOIS_REF_MKPASSWD").is_none() {
        return;
    }
    let Some(dir) = reference_dir() else { return };
    let reference = dir.join("mkpasswd");
    if !reference.exists() {
        return;
    }
    for args in [
        &["-m", "descrypt", "-S", "ab", "secret"][..],
        &["-m", "md5crypt", "-S", "abcdefgh", "secret"][..],
        &["-m", "sha512crypt", "-S", "abcdefgh", "secret"][..],
    ] {
        compare(
            &reference,
            Path::new(env!("CARGO_BIN_EXE_mkpasswd")),
            &os(args),
            "C",
        );
    }
}

fn compare_with_server(responses: Vec<Vec<u8>>, args_for_port: impl Fn(&str) -> Vec<OsString>) {
    let Some(dir) = reference_dir() else { return };
    let reference = dir.join("whois");
    if !reference.exists() {
        return;
    }

    let first = FakeWhois::start(responses.clone());
    let port = first.addr.port().to_string();
    let args = args_for_port(&port);
    let expected = run(&reference, &args, "C");

    let second = FakeWhois::start(responses);
    let port = second.addr.port().to_string();
    let args = args_for_port(&port);
    let actual = run(Path::new(env!("CARGO_BIN_EXE_whois")), &args, "C");

    assert_eq!(actual.stdout, expected.stdout);
    assert_eq!(actual.stderr, expected.stderr);
    assert_eq!(actual.status.code(), expected.status.code());
}

#[test]
fn golden_line_endings_and_raw_bytes() {
    for response in [b"A\rB\r\n".to_vec(), b"caf\xe9\r\n".to_vec(), Vec::new()] {
        compare_with_server(vec![response], |port| {
            os(&["-h", "127.0.0.1", "-p", port, "example.net"])
        });
    }
}

#[test]
fn golden_connection_error() {
    use std::net::TcpListener;
    let Some(dir) = reference_dir() else { return };
    let reference = dir.join("whois");
    if !reference.exists() {
        return;
    }
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    drop(listener);
    let args = os(&["-h", "127.0.0.1", "-p", &port, "example.net"]);
    compare(
        &reference,
        Path::new(env!("CARGO_BIN_EXE_whois")),
        &args,
        "C",
    );
}
