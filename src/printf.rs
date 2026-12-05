// SPDX-License-Identifier: GPL-2.0-or-later
//! Minimal printf-compatible formatting for the translated message strings.
//!
//! The translation catalogs only use `%s`, `%d`, `%u`, `%c` and `%%`, in the
//! same order as the arguments. Anything else is copied through unchanged.

/// One argument for [`format()`] / [`format_bytes`].
#[expect(
    clippy::exhaustive_enums,
    reason = "the variants mirror the printf conversions the catalogs use and are constructed by the query layer and tests"
)]
#[derive(Debug, Clone, Copy)]
pub enum Arg<'a> {
    /// A UTF-8 string argument (`%s`).
    Str(&'a str),
    /// Raw bytes, for queries and server names that need not be UTF-8.
    Bytes(&'a [u8]),
    /// A signed integer argument (`%d`).
    Int(i64),
    /// An unsigned integer argument (`%u`).
    UInt(u64),
    /// A Unicode scalar argument (`%c`, UTF-8 encoded).
    Char(char),
    /// A single raw byte, for `printf("%c")` output that must not be encoded.
    Byte(u8),
}

/// Formats `fmt` as a UTF-8 string (invalid byte arguments become U+FFFD).
pub fn format(fmt: &str, args: &[Arg<'_>]) -> String {
    String::from_utf8_lossy(&format_bytes(fmt, args)).into_owned()
}

/// Formats `fmt` byte for byte, preserving non-UTF-8 `Bytes` arguments.
pub fn format_bytes(fmt: &str, args: &[Arg<'_>]) -> Vec<u8> {
    let mut out = Vec::with_capacity(fmt.len() + 16);
    let bytes = fmt.as_bytes();
    let mut position = 0;
    let mut argument = 0;

    while position < bytes.len() {
        if bytes[position] != b'%' {
            out.push(bytes[position]);
            position += 1;
            continue;
        }
        position += 1;
        if position >= bytes.len() {
            out.push(b'%');
            break;
        }
        match bytes[position] {
            b'%' => {
                out.push(b'%');
                position += 1;
            }
            b's' => {
                position += 1;
                match args.get(argument).copied() {
                    Some(Arg::Str(value)) => out.extend_from_slice(value.as_bytes()),
                    Some(Arg::Bytes(value)) => out.extend_from_slice(value),
                    Some(Arg::Char(value)) => push_char(&mut out, value),
                    _ => out.extend_from_slice(b"%s"),
                }
                argument += 1;
            }
            b'd' => {
                position += 1;
                match args.get(argument).copied() {
                    Some(Arg::Int(value)) => out.extend_from_slice(value.to_string().as_bytes()),
                    Some(Arg::UInt(value)) => {
                        out.extend_from_slice(signed_low_word(value).to_string().as_bytes());
                    }
                    _ => out.extend_from_slice(b"%d"),
                }
                argument += 1;
            }
            b'u' => {
                position += 1;
                match args.get(argument).copied() {
                    Some(Arg::UInt(value)) => out.extend_from_slice(value.to_string().as_bytes()),
                    Some(Arg::Int(value)) => {
                        out.extend_from_slice(unsigned_low_word(value).to_string().as_bytes());
                    }
                    _ => out.extend_from_slice(b"%u"),
                }
                argument += 1;
            }
            b'c' => {
                position += 1;
                match args.get(argument).copied() {
                    // C's `%c` converts its argument to `unsigned char`.
                    Some(Arg::Byte(value)) => out.push(value),
                    Some(Arg::Char(value)) => out.push(low_byte_u32(u32::from(value))),
                    Some(Arg::Int(value)) => out.push(low_byte_i64(value)),
                    Some(Arg::UInt(value)) => out.push(low_byte_u64(value)),
                    _ => out.extend_from_slice(b"%c"),
                }
                argument += 1;
            }
            _ => out.push(b'%'),
        }
    }

    out
}

fn push_char(out: &mut Vec<u8>, value: char) {
    let mut buffer = [0u8; 4];
    out.extend_from_slice(value.encode_utf8(&mut buffer).as_bytes());
}

/// Reinterprets the low 32 bits of a `%u` argument as a signed `int`.
fn signed_low_word(value: u64) -> i32 {
    let low = u32::try_from(value & u64::from(u32::MAX)).expect("masked to 32 bits");
    i32::from_ne_bytes(low.to_ne_bytes())
}

/// Reinterprets the low 32 bits of a `%d` argument as an `unsigned int`.
fn unsigned_low_word(value: i64) -> u32 {
    u32::try_from(value & i64::from(u32::MAX)).expect("masked to 32 bits")
}

fn low_byte_u32(value: u32) -> u8 {
    u8::try_from(value & u32::from(u8::MAX)).expect("masked to 8 bits")
}

fn low_byte_u64(value: u64) -> u8 {
    u8::try_from(value & u64::from(u8::MAX)).expect("masked to 8 bits")
}

fn low_byte_i64(value: i64) -> u8 {
    u8::try_from(value & i64::from(u8::MAX)).expect("masked to 8 bits")
}

#[cfg(test)]
mod tests {
    use super::{format_bytes, Arg};

    #[test]
    fn percent_c_converts_like_printf_unsigned_char() {
        assert_eq!(format_bytes("%c", &[Arg::Int(-2)]), b"\xfe".to_vec());
        assert_eq!(format_bytes("%c", &[Arg::Char('\u{e9}')]), b"\xe9".to_vec());
    }

    #[test]
    fn signed_and_unsigned_arguments_are_reinterpreted_like_c() {
        assert_eq!(format_bytes("%u", &[Arg::Int(-1)]), b"4294967295".to_vec());
        assert_eq!(
            format_bytes("%d", &[Arg::UInt(u64::from(u32::MAX))]),
            b"-1".to_vec()
        );
    }
}
