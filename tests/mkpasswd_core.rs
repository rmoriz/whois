// SPDX-License-Identifier: GPL-2.0-or-later
//! Tests for the mkpasswd method table and salt construction.
use whois::mkpasswd::methods::*;

#[test]
fn known_prefixes_and_defaults() {
    assert_eq!(find(b"md5crypt").unwrap().prefix, Some("$1$"));
    assert_eq!(find(b"sha512crypt").unwrap().prefix, Some("$6$"));
    assert_eq!(find(b"BCRYPT").unwrap().prefix, Some("$2b$"));
    assert!(find(b"nope").is_none());
}

#[test]
fn rounds_metadata() {
    let sha = find(b"sha512crypt").unwrap();
    assert_eq!(
        build_salt(sha, None, 5000, Some(&b"abcdefgh"[..]), None).unwrap(),
        "$6$rounds=5000$abcdefgh"
    );
    let bc = find(b"bcrypt").unwrap();
    assert_eq!(
        build_salt(bc, None, 3, Some(&[b'a'; 22][..]), None).unwrap(),
        "$2b$05$aaaaaaaaaaaaaaaaaaaaaa"
    );
}

#[test]
fn salt_validation() {
    assert!(matches!(
        build_salt(
            find(b"md5crypt").unwrap(),
            None,
            0,
            Some(&b"short"[..]),
            None
        ),
        Err(SaltError::Length { actual: 5, .. })
    ));
    assert!(matches!(
        build_salt(
            find(b"md5crypt").unwrap(),
            None,
            0,
            Some(&b"bad*char"[..]),
            None
        ),
        Err(SaltError::IllegalChar(b'*'))
    ));
}

#[test]
fn direct_prefix_passthrough() {
    let sha = find(b"sha512crypt").unwrap();
    assert_eq!(
        build_salt(sha, Some("$6$"), 0, Some(&b"$6$abcdefgh"[..]), None).unwrap(),
        "$6$abcdefgh"
    );
}

#[cfg(not(libxcrypt_sm3))]
#[test]
fn sm3_is_absent_without_new_libxcrypt() {
    assert!(find(b"sm3crypt").is_none());
    assert!(find(b"sm3_yescrypt").is_none());
}

#[test]
fn random_salts_only_use_valid_characters() {
    let salt = build_salt(find(b"md5crypt").unwrap(), None, 0, None, None).unwrap();
    assert_eq!(salt.len(), "$1$".len() + 8);
    assert!(salt["$1$".len()..]
        .bytes()
        .all(|b| VALID_SALTS.contains(&b)));
}
