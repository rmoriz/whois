// SPDX-License-Identifier: GPL-2.0-or-later
//! IDN behaviour: umlauts, CJK, Arabic, Greek, Cyrillic and invalid input.

use whois::idn;
use whois::whois::guess::guess_server;
use whois::whois::normalize::normalize_domain;
use whois::whois::target::ServerTarget;

/// IDN conversion depends on a UTF-8 locale and an IDN backend (libidn2 or
/// the `pure-idn` feature). Skip instead of failing on minimal builds.
fn idn_ready() -> bool {
    whois::i18n::set_locale();
    whois::i18n::codeset().eq_ignore_ascii_case("utf-8")
        && idn::to_ascii("münchen.de".as_bytes()).is_some()
}

fn converts(input: &str, expected: &str) {
    assert_eq!(
        idn::to_ascii(input.as_bytes()).as_deref(),
        Some(expected.as_bytes()),
        "idn2 conversion for {input}"
    );
    assert_eq!(
        normalize_domain(input.as_bytes()),
        expected.as_bytes().to_vec(),
        "normalize_domain for {input}"
    );
}

#[test]
fn umlauts_and_case_folding() {
    if !idn_ready() {
        return;
    }
    converts("münchen.de", "xn--mnchen-3ya.de");
    converts("MÜNCHEN.DE", "xn--mnchen-3ya.de");
    converts("bücher.example", "xn--bcher-kva.example");
    converts("www.münchen.de", "www.xn--mnchen-3ya.de");
    converts("İstanbul.tr", "xn--istanbul-o0e.tr");
}

#[test]
fn decomposed_and_composed_forms_agree() {
    if !idn_ready() {
        return;
    }
    // u + combining diaeresis vs. precomposed ü (NFC/NFD).
    let decomposed = "mu\u{0308}nchen.de";
    assert_eq!(
        normalize_domain(decomposed.as_bytes()),
        b"xn--mnchen-3ya.de".to_vec()
    );
}

#[test]
fn japanese_kanji_hiragana_katakana() {
    if !idn_ready() {
        return;
    }
    converts("日本語.jp", "xn--wgv71a119e.jp");
    converts("例え.テスト", "xn--r8jz45g.xn--zckzah");
    converts("日本.日本", "xn--wgv71a.xn--wgv71a");
}

#[test]
fn arabic_domains() {
    if !idn_ready() {
        return;
    }
    converts("مثال.إختبار", "xn--mgbh0fb.xn--kgbechtv");
    converts("مثال.مصر", "xn--mgbh0fb.xn--wgbh1c");
    converts(
        "موقع.وزارة-الاتصالات.مصر",
        "xn--4gbrim.xn----ymcbaaajlc6dj7bxne2c.xn--wgbh1c",
    );
}

#[test]
fn greek_and_cyrillic_domains() {
    if !idn_ready() {
        return;
    }
    converts("παράδειγμα.δοκιμή", "xn--hxajbheg2az3al.xn--jxalpdlp");
    converts("пример.рф", "xn--e1afmkfd.xn--p1ai");
}

#[test]
fn idn_cctlds_select_the_right_server() {
    if !idn_ready() {
        return;
    }
    for (domain, server) in [
        ("example.中国", "whois.cnnic.cn"),
        ("example.рф", "whois.tcinet.ru"),
        ("example.مصر", "whois.dotmasr.eg"),
        ("example.한국", "whois.kr"),
        ("مثال.مصر", "whois.dotmasr.eg"),
    ] {
        let normalized = normalize_domain(domain.as_bytes());
        assert_eq!(
            guess_server(&normalized),
            ServerTarget::Host(server),
            "{domain}"
        );
    }
}

#[test]
fn bare_idn_tld_is_normalized_then_asks_iana() {
    if !idn_ready() {
        return;
    }
    assert_eq!(normalize_domain("рф".as_bytes()), b"xn--p1ai".to_vec());
    assert_eq!(normalize_domain("中国".as_bytes()), b"xn--fiqs8s".to_vec());
    assert_eq!(guess_server(b"xn--p1ai"), ServerTarget::Iana);
}

#[test]
fn query_parameters_keep_the_idn_token() {
    if !idn_ready() {
        return;
    }
    assert_eq!(
        normalize_domain("domain 日本語.jp".as_bytes()),
        b"domain xn--wgv71a119e.jp".to_vec()
    );
    assert_eq!(
        normalize_domain("domain مثال.مصر.".as_bytes()),
        b"domain xn--mgbh0fb.xn--wgbh1c".to_vec()
    );
}

#[test]
fn already_punycode_is_unchanged() {
    if !idn_ready() {
        return;
    }
    assert_eq!(
        normalize_domain(b"xn--mnchen-3ya.de"),
        b"xn--mnchen-3ya.de".to_vec()
    );
    converts("xn--mnchen-3ya.de", "xn--mnchen-3ya.de");
}

#[test]
fn invalid_idn_is_preserved() {
    if !idn_ready() {
        return;
    }
    for domain in [
        "💩.la",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.de",
    ] {
        assert_eq!(
            normalize_domain(domain.as_bytes()),
            domain.as_bytes().to_vec(),
            "invalid IDN must pass through unchanged: {domain}"
        );
    }
}

#[test]
fn idn_works_in_c_locale() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::process::Command;

    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut request = [0u8; 64];
        let _ = socket.read(&mut request).unwrap();
        socket.write_all(b"Name: X\r\n").unwrap();
    });

    let output = Command::new(env!("CARGO_BIN_EXE_whois"))
        .args(["-h", "127.0.0.1", "-p", &port, "--verbose"])
        .arg("münchen.de")
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("LANG", "C")
        .env("LC_ALL", "C")
        .output()
        .unwrap();

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("Query string: \"xn--mnchen-3ya.de\""),
        "IDN must be converted even under LANG=C, got: {stdout}"
    );
}

#[test]
fn emoji_mode_converts_rejected_emoji() {
    use whois::whois::normalize::{normalize_domain_with, EmojiFallback};

    assert_eq!(
        normalize_domain_with("🍕.ws".as_bytes(), EmojiFallback::On),
        b"xn--vi8h.ws".to_vec()
    );
    assert_eq!(
        normalize_domain_with("💩.la".as_bytes(), EmojiFallback::On),
        b"xn--ls8h.la".to_vec()
    );
    assert_eq!(
        normalize_domain_with("☕.ws".as_bytes(), EmojiFallback::On),
        b"xn--53h.ws".to_vec()
    );
    assert_eq!(
        normalize_domain_with("❤.ws".as_bytes(), EmojiFallback::On),
        b"xn--qei.ws".to_vec()
    );
}

#[test]
fn emoji_mode_preserves_variation_selectors() {
    use whois::whois::normalize::{normalize_domain_with, EmojiFallback};

    // The emoji presentation selector is part of the queried code points.
    assert_eq!(
        normalize_domain_with("❤️.ws".as_bytes(), EmojiFallback::On),
        b"xn--qei9934e.ws".to_vec()
    );
}

#[test]
fn emoji_mode_uses_idna_for_non_punycode_emoji() {
    use whois::whois::normalize::{normalize_domain_with, EmojiFallback};

    // These compatibility emoji map to text and must not become xn-- names.
    assert_eq!(
        normalize_domain_with("Ⓜ️icrosoft.com".as_bytes(), EmojiFallback::On),
        b"microsoft.com".to_vec()
    );
    assert_eq!(
        normalize_domain_with("ℹ️nstagram.com".as_bytes(), EmojiFallback::On),
        b"instagram.com".to_vec()
    );
    assert_eq!(
        normalize_domain_with("™️z.com".as_bytes(), EmojiFallback::On),
        b"tmz.com".to_vec()
    );
    assert_eq!(
        normalize_domain_with("🈁.jp".as_bytes(), EmojiFallback::On),
        b"xn--tcka.jp".to_vec()
    );
    assert_eq!(
        normalize_domain_with("㊗️.jp".as_bytes(), EmojiFallback::On),
        b"xn--bjz.jp".to_vec()
    );
}

#[test]
fn emoji_mode_leaves_normal_idn_and_invalid_text_alone() {
    use whois::whois::normalize::{normalize_domain_with, EmojiFallback};

    assert_eq!(
        normalize_domain_with("münchen.de".as_bytes(), EmojiFallback::On),
        b"xn--mnchen-3ya.de".to_vec()
    );
    assert_eq!(
        normalize_domain_with("🍕.ws".as_bytes(), EmojiFallback::Off),
        "🍕.ws".as_bytes().to_vec()
    );
    // U+2180 is not an emoji and IDNA rejects it.
    assert_eq!(
        normalize_domain_with("ↀ.example".as_bytes(), EmojiFallback::On),
        "ↀ.example".as_bytes().to_vec()
    );
}

#[test]
fn emoji_labels_are_lowercased_before_punycode() {
    use whois::whois::normalize::{normalize_domain_with, EmojiFallback};

    assert_eq!(
        normalize_domain_with("🍕ABC.ws".as_bytes(), EmojiFallback::On),
        normalize_domain_with("🍕abc.ws".as_bytes(), EmojiFallback::On)
    );
}

#[test]
fn overlong_labels_are_rejected() {
    assert!(whois::idn::to_ascii(&[b'a'; 64]).is_none());
}

#[test]
fn emoji_mode_rejects_overlong_assembled_names() {
    use whois::whois::normalize::{normalize_domain_with, EmojiFallback};

    // The whole-domain IDNA pass fails, so the emoji splitter must still
    // enforce the label limit for ASCII labels it passes through.
    let label = format!("🍕.{}.ws", "a".repeat(64));
    assert_eq!(
        normalize_domain_with(label.as_bytes(), EmojiFallback::On),
        label.as_bytes().to_vec()
    );

    let domain = format!("🍕.{}", vec!["a".repeat(62); 4].join("."));
    assert!(domain.len() > 253);
    assert_eq!(
        normalize_domain_with(domain.as_bytes(), EmojiFallback::On),
        domain.as_bytes().to_vec()
    );
}
