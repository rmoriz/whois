// SPDX-License-Identifier: GPL-2.0-or-later
//! The `mkpasswd` method table and salt construction.

/// Characters `mkpasswd` accepts in a salt.
pub const VALID_SALTS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789./";

/// How a method interprets the `-R` value.
#[expect(
    clippy::exhaustive_enums,
    reason = "mirrors the C method table; the set is stable and matched by the CLI"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoundsKind {
    /// The method takes no rounds parameter.
    None,
    /// The value is a plain iteration count.
    Count,
    /// The value is the log2 of the iteration count.
    Log2,
}

/// One entry of the `mkpasswd --method` table.
#[derive(Debug, Clone, Copy)]
pub struct CryptMethod {
    /// Method name as used on the command line.
    pub name: &'static str,
    /// Salt prefix, or `None` for the "auto" method.
    pub prefix: Option<&'static str>,
    /// Shortest accepted salt.
    pub minlen: u32,
    /// Longest accepted salt.
    pub maxlen: u32,
    /// How `-R` is interpreted.
    pub rounds: RoundsKind,
    /// Human-readable algorithm name for the method listing.
    pub desc: Option<&'static str>,
}

/// Why a user-supplied salt was rejected.
#[expect(
    clippy::exhaustive_enums,
    reason = "the two failure modes are complete and the CLI matches them exhaustively"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaltError {
    /// The salt length is outside the method's range.
    Length {
        /// Length the user supplied.
        actual: usize,
        /// Shortest accepted length.
        min: u32,
        /// Longest accepted length.
        max: u32,
    },
    /// The salt contains a byte outside [`VALID_SALTS`].
    IllegalChar(u8),
}

const fn method(
    name: &'static str,
    prefix: Option<&'static str>,
    minlen: u32,
    maxlen: u32,
    rounds: RoundsKind,
    desc: Option<&'static str>,
) -> CryptMethod {
    CryptMethod {
        name,
        prefix,
        minlen,
        maxlen,
        rounds,
        desc,
    }
}

#[cfg(have_libxcrypt)]
fn libxcrypt_methods() -> Vec<CryptMethod> {
    let methods = vec![
        method("auto", None, 0, 0, RoundsKind::None, None),
        method("des", Some(""), 2, 2, RoundsKind::None, None),
        method("md5", Some("$1$"), 8, 8, RoundsKind::None, None),
        method(
            "yescrypt",
            Some("$y$"),
            0,
            0,
            RoundsKind::Count,
            Some("Yescrypt"),
        ),
        method(
            "scrypt",
            Some("$7$"),
            0,
            0,
            RoundsKind::Count,
            Some("scrypt"),
        ),
        method(
            "bcrypt",
            Some("$2b$"),
            22,
            22,
            RoundsKind::Log2,
            Some("bcrypt"),
        ),
        method(
            "bcrypt_a",
            Some("$2a$"),
            22,
            22,
            RoundsKind::Log2,
            Some("bcrypt (obsolete $2a$ version)"),
        ),
        method(
            "sha512crypt",
            Some("$6$"),
            8,
            16,
            RoundsKind::Count,
            Some("SHA-512"),
        ),
        method(
            "sha256crypt",
            Some("$5$"),
            8,
            16,
            RoundsKind::Count,
            Some("SHA-256"),
        ),
        method("sha-256", Some("$5$"), 8, 16, RoundsKind::Count, None),
        method("sha-512", Some("$6$"), 8, 16, RoundsKind::Count, None),
        method(
            "sunmd5",
            Some("$md5$"),
            8,
            8,
            RoundsKind::Count,
            Some("SunMD5"),
        ),
        method("md5crypt", Some("$1$"), 8, 8, RoundsKind::None, Some("MD5")),
        method(
            "bsdicrypt",
            Some("_"),
            0,
            0,
            RoundsKind::None,
            Some("BSDI extended DES-based crypt(3)"),
        ),
        method(
            "descrypt",
            Some(""),
            2,
            2,
            RoundsKind::None,
            Some("standard 56 bit DES-based crypt(3)"),
        ),
    ];

    methods
}

#[cfg(not(have_libxcrypt))]
fn portable_methods() -> Vec<CryptMethod> {
    let methods = vec![
        // Without libxcrypt the pure-Rust backend cannot do yescrypt; auto maps
        // to a conservative SHA-512 password hash.
        method("auto", Some("$6$"), 8, 16, RoundsKind::Count, None),
        method("des", Some(""), 2, 2, RoundsKind::None, None),
        method("md5", Some("$1$"), 8, 8, RoundsKind::None, None),
        method(
            "bcrypt",
            Some("$2b$"),
            22,
            22,
            RoundsKind::Log2,
            Some("bcrypt"),
        ),
        method(
            "bcrypt_a",
            Some("$2a$"),
            22,
            22,
            RoundsKind::Log2,
            Some("bcrypt (obsolete $2a$ version)"),
        ),
        method(
            "sha512crypt",
            Some("$6$"),
            8,
            16,
            RoundsKind::Count,
            Some("SHA-512"),
        ),
        method(
            "sha256crypt",
            Some("$5$"),
            8,
            16,
            RoundsKind::Count,
            Some("SHA-256"),
        ),
        method("sha-256", Some("$5$"), 8, 16, RoundsKind::Count, None),
        method("sha-512", Some("$6$"), 8, 16, RoundsKind::Count, None),
        method("md5crypt", Some("$1$"), 8, 8, RoundsKind::None, Some("MD5")),
        method(
            "bsdicrypt",
            Some("_"),
            0,
            0,
            RoundsKind::None,
            Some("BSDI extended DES-based crypt(3)"),
        ),
        method(
            "descrypt",
            Some(""),
            2,
            2,
            RoundsKind::None,
            Some("standard 56 bit DES-based crypt(3)"),
        ),
    ];

    methods
}

fn build_methods() -> Vec<CryptMethod> {
    #[cfg(have_libxcrypt)]
    let mut methods = libxcrypt_methods();
    #[cfg(not(have_libxcrypt))]
    let methods = portable_methods();

    #[cfg(all(have_libxcrypt, libxcrypt_sm3))]
    {
        methods.push(method(
            "sm3crypt",
            Some("$sm3$"),
            0,
            0,
            RoundsKind::Count,
            Some("ShangMi 3"),
        ));
        methods.push(method(
            "sm3_yescrypt",
            Some("$sm3y$"),
            0,
            0,
            RoundsKind::Count,
            Some("ShangMi 3 Yescrypt"),
        ));
    }
    #[cfg(all(have_libxcrypt, libxcrypt_gost))]
    {
        methods.push(method(
            "gost_yescrypt",
            Some("$gy$"),
            0,
            0,
            RoundsKind::Count,
            Some("GOST Yescrypt"),
        ));
    }
    #[cfg(all(have_libxcrypt, not(libxcrypt_sm3)))]
    methods.retain(|m| !m.name.starts_with("sm3"));
    #[cfg(have_libxcrypt)]
    methods.push(method(
        "nt",
        Some("$3$"),
        0,
        0,
        RoundsKind::None,
        Some("NT-Hash"),
    ));

    methods
}

static METHODS: std::sync::OnceLock<Vec<CryptMethod>> = std::sync::OnceLock::new();

/// The method table for this build, built once.
pub fn all() -> &'static [CryptMethod] {
    METHODS.get_or_init(build_methods)
}

/// Finds a method by its ASCII case-insensitive name.
pub fn find(name: &[u8]) -> Option<&'static CryptMethod> {
    all()
        .iter()
        .find(|method| method.name.as_bytes().eq_ignore_ascii_case(name))
}

/// Builds the salt (and prefix) for `method`.
///
/// # Errors
///
/// Returns [`SaltError`] when a user-supplied salt has the wrong length or
/// contains a character outside [`VALID_SALTS`].
///
/// # Panics
///
/// Panics when the salt length does not fit in `u32`, which cannot happen for a
/// salt the caller could supply or generate.
pub fn build_salt(
    method: &CryptMethod,
    prefix_override: Option<&str>,
    rounds: u32,
    salt_arg: Option<&[u8]>,
    generated: Option<&[u8]>,
) -> Result<String, SaltError> {
    let prefix = prefix_override.or(method.prefix);

    let rounds_str = if prefix_override.is_some() {
        String::new()
    } else {
        match (method.rounds, prefix) {
            (RoundsKind::Log2, Some(_)) => format!("{:02}$", rounds.max(5)),
            (RoundsKind::Count, Some(_)) if rounds > 0 => format!("rounds={rounds}$"),
            _ => String::new(),
        }
    };

    if let Some(argument) = salt_arg {
        if argument.first() == Some(&b'$') {
            // The salt already contains the method prefix.
            return Ok(String::from_utf8_lossy(argument).into_owned());
        }
        if argument.contains(&b'$') {
            if let Some(prefix) = prefix {
                let mut salt = String::new();
                salt.push_str(prefix);
                salt.push_str(&rounds_str);
                salt.push_str(&String::from_utf8_lossy(argument));
                return Ok(salt);
            }
        }
        if !argument.is_empty() {
            let length = u32::try_from(argument.len()).expect("salt length fits u32");
            if length < method.minlen || length > method.maxlen {
                return Err(SaltError::Length {
                    actual: argument.len(),
                    min: method.minlen,
                    max: method.maxlen,
                });
            }
            for &byte in argument.iter().rev() {
                if !VALID_SALTS.contains(&byte) {
                    return Err(SaltError::IllegalChar(byte));
                }
            }
            let mut salt = String::new();
            salt.push_str(prefix.unwrap_or(""));
            salt.push_str(&rounds_str);
            salt.push_str(&String::from_utf8_lossy(argument));
            return Ok(salt);
        }
    }

    let salt_len = if method.minlen == method.maxlen {
        method.maxlen
    } else {
        random_length(method.minlen, method.maxlen)
    };
    let bytes = match generated {
        Some(bytes) => bytes.to_vec(),
        None => random_salt(usize::try_from(salt_len).expect("salt length fits usize")),
    };

    let mut salt = String::new();
    salt.push_str(prefix.unwrap_or(""));
    salt.push_str(&rounds_str);
    for byte in bytes {
        salt.push(char::from(byte));
    }
    Ok(salt)
}

/// Fills `bytes` from the OS RNG, aborting instead of hashing zeroed salt.
pub(crate) fn fill_entropy(bytes: &mut [u8]) {
    if getrandom::fill(bytes).is_err() {
        crate::error::err_quit("getrandom failed");
    }
}

fn random_length(min: u32, max: u32) -> u32 {
    if max <= min {
        return min;
    }
    let mut byte = [0u8; 1];
    fill_entropy(&mut byte);
    min + (u32::from(byte[0]) % (max - min + 1))
}

fn random_salt(length: usize) -> Vec<u8> {
    let mut entropy = vec![0u8; length];
    fill_entropy(&mut entropy);
    entropy
        .iter()
        .map(|&byte| VALID_SALTS[usize::from(byte) % VALID_SALTS.len()])
        .collect()
}
