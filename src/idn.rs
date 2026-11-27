// SPDX-License-Identifier: GPL-2.0-or-later
//! IDN to ASCII conversion. `libidn2` is used when available so that the
//! behaviour matches the Debian build; otherwise the pure-Rust `idna` crate
//! provides the fallback.

#[cfg(have_libidn2)]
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
    let result = unsafe {
        if std::str::from_utf8(domain).is_ok() {
            idn2_lookup_u8(input.as_ptr().cast(), &mut output, IDN2_NONTRANSITIONAL)
        } else {
            idn2_lookup_ul(input.as_ptr(), &mut output, IDN2_NONTRANSITIONAL)
        }
    };
    if result != IDN2_OK || output.is_null() {
        return None;
    }
    let bytes = unsafe { CStr::from_ptr(output) }.to_bytes().to_vec();
    unsafe { idn2_free(output as *mut c_void) };
    Some(bytes)
}

#[cfg(all(not(have_libidn2), feature = "pure-idn"))]
pub fn to_ascii(domain: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(domain).ok()?;
    idna::domain_to_ascii(text).ok().map(String::into_bytes)
}

#[cfg(all(not(have_libidn2), not(feature = "pure-idn")))]
pub fn to_ascii(_domain: &[u8]) -> Option<Vec<u8>> {
    // No IDN backend available; the C client also passes the name through
    // unchanged when libidn is not compiled in.
    None
}
