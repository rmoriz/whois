// SPDX-License-Identifier: GPL-2.0-or-later
//! IDN to ASCII conversion. `libidn2` is used when available so that the
//! behaviour matches the Debian build; otherwise the pure-Rust `idna` crate
//! provides the fallback.

#[cfg(have_libidn2)]
/// Converts `domain` to its ASCII (Punycode) form via libidn2.
pub fn to_ascii(domain: &[u8]) -> Option<Vec<u8>> {
    use std::ffi::{CStr, CString};
    use std::os::raw::{c_char, c_int, c_void};

    extern "C" {
        fn idn2_lookup_ul(src: *const c_char, lookupname: *mut *mut c_char, flags: c_int) -> c_int;
        fn idn2_lookup_u8(src: *const u8, lookupname: *mut *mut c_char, flags: c_int) -> c_int;
        fn idn2_free(ptr: *mut c_void);
    }

    const IDN2_OK: c_int = 0;
    const IDN2_NONTRANSITIONAL: c_int = 8;
    let mut output: *mut c_char = std::ptr::null_mut();
    // Valid UTF-8 is converted independently of the process locale. Under
    // LANG=C, idn2_lookup_ul treats the bytes as ASCII and fails, which would
    // leave "münchen.de" unchanged and make DENIC reject the query.
    // Both libidn2 entry points expect a NUL-terminated string.
    let input = CString::new(domain).ok()?;
    let result = if std::str::from_utf8(domain).is_ok() {
        // SAFETY: `input` is a live NUL-terminated CString, `output` is a valid
        // out pointer initialized to NULL, and the flag is the documented
        // constant. libidn2 allocates the result, freed below.
        unsafe { idn2_lookup_u8(input.as_ptr().cast(), &raw mut output, IDN2_NONTRANSITIONAL) }
    } else {
        // SAFETY: as above; the locale-aware entry point is safe to call with
        // the same buffers.
        unsafe { idn2_lookup_ul(input.as_ptr(), &raw mut output, IDN2_NONTRANSITIONAL) }
    };
    if result != IDN2_OK || output.is_null() {
        return None;
    }
    // SAFETY: a successful libidn2 call returns a non-NULL NUL-terminated
    // string owned by libidn2.
    let bytes = unsafe { CStr::from_ptr(output) }.to_bytes().to_vec();
    // SAFETY: `output` came from libidn2 and is freed exactly once.
    unsafe { idn2_free(output.cast::<c_void>()) };
    Some(bytes)
}

#[cfg(all(not(have_libidn2), feature = "pure-idn"))]
/// Converts `domain` to its ASCII form with the pure-Rust `idna` crate.
pub fn to_ascii(domain: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(domain).ok()?;
    idna::Config::default()
        .verify_dns_length(true)
        .to_ascii(text)
        .ok()
        .map(String::into_bytes)
}

#[cfg(all(not(have_libidn2), not(feature = "pure-idn")))]
/// Passes `domain` through when no IDN backend is compiled in.
pub fn to_ascii(_domain: &[u8]) -> Option<Vec<u8>> {
    // No IDN backend available; the C client also passes the name through
    // unchanged when libidn is not compiled in.
    None
}

/// Emoji-aware conversion: IDNA first, then raw Punycode for labels that
/// IDNA rejects but that contain emoji code points.
///
/// The IDNA pass is essential: some emoji are compatibility characters that
/// map to ASCII or Japanese text (e.g. Ⓜ️ -> m, ℹ️ -> i, ™️ -> tm, 🈁 -> ココ)
/// and must not be punycoded. Variation selectors and ZWJ sequences are kept
/// verbatim; registries may use a different sequence.
pub fn to_ascii_emoji(domain: &[u8]) -> Option<Vec<u8>> {
    if let Some(ascii) = to_ascii(domain) {
        return Some(ascii);
    }

    let text = std::str::from_utf8(domain).ok()?;
    let mut labels = Vec::new();
    for label in text.split('.') {
        if label.is_ascii() {
            labels.push(label.to_ascii_lowercase());
            continue;
        }
        if let Some(ascii) = to_ascii(label.as_bytes()) {
            labels.push(String::from_utf8_lossy(&ascii).into_owned());
            continue;
        }
        if !label.chars().any(is_emoji_char) {
            return None;
        }
        let normalized: String = {
            use unicode_normalization::UnicodeNormalization;
            label.nfc().collect::<String>().to_lowercase()
        };
        let encoded = punycode::encode(&normalized).ok()?;
        let candidate = format!("xn--{encoded}");
        if candidate.len() > 63 {
            return None;
        }
        labels.push(candidate);
    }
    let joined = labels.join(".");
    if joined.len() > 253 || labels.iter().any(|label| label.len() > 63) {
        return None;
    }
    Some(joined.into_bytes())
}

fn is_emoji_char(character: char) -> bool {
    matches!(
        u32::from(character),
        0x00A9 | 0x00AE
            | 0x203C
            | 0x2049
            | 0x20E3
            | 0x2122
            | 0x2139
            | 0x2190..=0x21FF
            | 0x24C2
            | 0x2600..=0x27BF
            | 0x2900..=0x297F
            | 0x2B00..=0x2BFF
            | 0x3030
            | 0x303D
            | 0x3297
            | 0x3299
            | 0x1F000..=0x1FAFF
            | 0xFE0E
            | 0xFE0F
    )
}
