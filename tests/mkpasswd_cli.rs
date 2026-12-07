// SPDX-License-Identifier: GPL-2.0-or-later
//! Tests for the mkpasswd command line.
use std::io::Write;
use std::process::{Command, Stdio};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_mkpasswd"))
}

#[test]
fn deterministic_md5crypt() {
    let out = bin()
        .args(["-m", "md5crypt", "-S", "abcdefgh", "secret"])
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "$1$abcdefgh$cHJi5PXp/ki/ktXzqlk6I1\n".to_string()
    );
}

#[test]
fn five_is_md5crypt() {
    let a = bin()
        .args(["-5", "-S", "abcdefgh", "secret"])
        .output()
        .unwrap();
    let b = bin()
        .args(["-m", "md5crypt", "-S", "abcdefgh", "secret"])
        .output()
        .unwrap();
    assert_eq!(a.stdout, b.stdout);
}

#[test]
fn invalid_method_exits_1() {
    let out = bin().args(["-m", "nope", "x"]).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("Invalid method"));
}

#[test]
fn illegal_salt_byte_is_echoed_raw() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let out = bin()
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("LC_ALL", "C")
        .args(["-m", "descrypt", "secret"])
        .arg(OsStr::from_bytes(b"\xe9\xe9"))
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        out.stderr,
        b"Illegal salt character '\xe9'.\n".to_vec(),
        "stderr={:?}",
        out.stderr
    );
}

#[test]
fn stdin_password_fd() {
    use std::io::Write;
    let mut child = bin()
        .args(["-s", "-m", "md5crypt", "-S", "abcdefgh"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"secret\n")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        String::from_utf8_lossy(&out.stdout).starts_with("$1$abcdefgh$"),
        "stdout={:?} stderr={:?} status={:?}",
        out.stdout,
        out.stderr,
        out.status
    );
}

#[test]
fn invalid_method_stderr_is_exact() {
    let out = bin().args(["-m", "nope", "x"]).output().unwrap();
    assert_eq!(out.stderr, b"Invalid method 'nope'.\n");
}

#[test]
fn empty_password_fd_is_zero() {
    use std::io::Write;
    let mut child = bin()
        .args(["--password-fd=", "-m", "md5crypt", "-S", "abcdefgh"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"secret\n")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("$1$abcdefgh$"));
}

#[test]
fn version_names_project_upstream_and_license() {
    let output = bin().arg("--version").output().unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "mkpasswd/rmoriz 0.3.1\n\nBased on mkpasswd from whois 5.6.6 by Marco d'Itri.\n\nCopyright (C) 2026 Roland Moriz\nhttps://github.com/rmoriz/whois\n\nLicense GPL-2.0-or-later.\n"
    );
}

#[test]
fn nul_in_password_is_ignored_like_crypt() {
    let mut child = bin()
        .args(["-m", "md5crypt", "-S", "abcdefgh", "-s"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"secret\0junk\n")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.stdout, b"$1$abcdefgh$cHJi5PXp/ki/ktXzqlk6I1\n");
}
