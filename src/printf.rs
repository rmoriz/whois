// SPDX-License-Identifier: GPL-2.0-or-later
//! Minimal printf-compatible formatting for the translated message strings.
//!
//! The translation catalogs only use `%s`, `%d`, `%u`, `%c` and `%%`, in the
//! same order as the arguments. Anything else is copied through unchanged.

/// One argument for [`format`].
#[derive(Debug, Clone, Copy)]
pub enum Arg<'a> {
    Str(&'a str),
    Int(i64),
    UInt(u64),
    Char(char),
}

/// Formats `fmt`, consuming `args` left to right.
pub fn format(fmt: &str, args: &[Arg<'_>]) -> String {
    let mut out = String::with_capacity(fmt.len() + 16);
    let mut args = args.iter();
    let mut chars = fmt.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch != '%' {
            out.push(ch);
            continue;
        }
        match chars.peek().copied() {
            Some('%') => {
                chars.next();
                out.push('%');
            }
            Some('s') => {
                chars.next();
                match args.next().copied() {
                    Some(Arg::Str(s)) => out.push_str(s),
                    Some(Arg::Char(c)) => out.push(c),
                    _ => out.push_str("%s"),
                }
            }
            Some('d') => {
                chars.next();
                match args.next().copied() {
                    Some(Arg::Int(n)) => out.push_str(&n.to_string()),
                    Some(Arg::UInt(n)) => out.push_str(&n.to_string()),
                    _ => out.push_str("%d"),
                }
            }
            Some('u') => {
                chars.next();
                match args.next().copied() {
                    Some(Arg::UInt(n)) => out.push_str(&n.to_string()),
                    Some(Arg::Int(n)) => out.push_str(&n.to_string()),
                    _ => out.push_str("%u"),
                }
            }
            Some('c') => {
                chars.next();
                match args.next().copied() {
                    Some(Arg::Char(c)) => out.push(c),
                    Some(Arg::Int(n)) => {
                        if let Some(c) = char::from_u32(n as u32) {
                            out.push(c);
                        }
                    }
                    _ => out.push_str("%c"),
                }
            }
            _ => out.push('%'),
        }
    }

    out
}
