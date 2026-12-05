// SPDX-License-Identifier: GPL-2.0-or-later
//! `crypt(3)` backends: libxcrypt when available, `pwhash` otherwise.

#[cfg(have_libxcrypt)]
mod backend {
    use std::ffi::{CStr, CString};
    use std::os::raw::{c_char, c_int, c_ulong};

    extern "C" {
        #[link_name = "crypt"]
        fn libc_crypt(key: *const c_char, salt: *const c_char) -> *mut c_char;
        #[link_name = "crypt_gensalt"]
        fn libc_crypt_gensalt(
            prefix: *const c_char,
            count: c_ulong,
            rbytes: *const c_char,
            nrbytes: c_int,
        ) -> *mut c_char;
    }

    /// Hashes `password` with `salt`, returning `None` when crypt fails.
    pub(crate) fn crypt(password: &[u8], salt: &str) -> Option<String> {
        let password = CString::new(password).ok()?;
        let salt = CString::new(salt).ok()?;
        // SAFETY: both pointers come from live CString values.
        let result = unsafe { libc_crypt(password.as_ptr(), salt.as_ptr()) };
        if result.is_null() {
            return None;
        }
        // SAFETY: crypt returns a non-NULL NUL-terminated static buffer that
        // stays valid until the next crypt call, which this function does not
        // make.
        let bytes = unsafe { CStr::from_ptr(result) }.to_bytes();
        if bytes.first() == Some(&b'*') {
            return None;
        }
        Some(String::from_utf8_lossy(bytes).into_owned())
    }

    /// Builds a salt for `prefix` with libxcrypt's `crypt_gensalt`.
    ///
    /// # Panics
    ///
    /// Panics when the entropy buffer is longer than `c_int::MAX`; the fixed
    /// `[u8; 64]` callers cannot reach that.
    pub fn gensalt(prefix: Option<&str>, rounds: u32, entropy: &[u8; 64]) -> Option<String> {
        let prefix = match prefix {
            Some(prefix) => Some(CString::new(prefix).ok()?),
            None => None,
        };
        // SAFETY: the prefix pointer is NULL or points at a live CString, the
        // entropy buffer is live, and the count/length match the C signature.
        let result = unsafe {
            libc_crypt_gensalt(
                prefix
                    .as_ref()
                    .map_or(std::ptr::null(), |value| value.as_ptr()),
                c_ulong::from(rounds),
                entropy.as_ptr().cast::<c_char>(),
                c_int::try_from(entropy.len()).expect("entropy length fits c_int"),
            )
        };
        if result.is_null() {
            return None;
        }
        // SAFETY: crypt_gensalt returns a non-NULL NUL-terminated static
        // buffer that libxcrypt overwrites on the next call; it must not be
        // freed.
        let bytes = unsafe { CStr::from_ptr(result) }.to_bytes().to_vec();
        Some(String::from_utf8_lossy(&bytes).into_owned())
    }
}

#[cfg(not(have_libxcrypt))]
mod backend {
    /// Hashes `password` with the pure-Rust `pwhash` backend.
    pub(crate) fn crypt(password: &[u8], salt: &str) -> Option<String> {
        pwhash::unix::crypt(password, salt).ok()
    }

    /// The fallback backend cannot generate salts.
    pub fn gensalt(_prefix: Option<&str>, _rounds: u32, _entropy: &[u8; 64]) -> Option<String> {
        None
    }
}

pub use backend::gensalt;

/// `crypt(3)` stops at the first NUL; do the same before either backend.
pub fn crypt(password: &[u8], salt: &str) -> Option<String> {
    let end = password
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(password.len());
    backend::crypt(&password[..end], salt)
}

#[cfg(all(test, have_libxcrypt))]
mod tests {
    #[test]
    fn gensalt_returns_a_usable_salt() {
        let salt = super::gensalt(Some("$1$"), 0, &[7u8; 64]).expect("crypt_gensalt");
        assert!(salt.starts_with("$1$"), "{salt}");
    }
}
