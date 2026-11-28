// SPDX-License-Identifier: GPL-2.0-or-later
//! A thin, safe wrapper around the platform `getopt_long`.
//!
//! Using the C library function directly keeps option permutation,
//! abbreviations, `POSIXLY_CORRECT` and the localized diagnostics identical
//! to the original program.

use std::ffi::{CStr, CString, OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::sync::Mutex;

// libc does not export these on every platform; the symbols come from libSystem
// on macOS and glibc on Linux.
extern "C" {
    static mut optarg: *mut libc::c_char;
    static mut optind: libc::c_int;
}

const NO_ARGUMENT: libc::c_int = 0;
const REQUIRED_ARGUMENT: libc::c_int = 1;
const OPTIONAL_ARGUMENT: libc::c_int = 2;

/// `getopt_long` keeps its state in globals; serialize calls so parallel tests
/// and any future threaded caller cannot corrupt each other.
static GETOPT_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HasArg {
    No,
    Required,
    Optional,
}

#[derive(Debug, Clone, Copy)]
pub struct OptDef {
    pub name: &'static str,
    pub has_arg: HasArg,
    pub val: i32,
}

#[derive(Debug, Clone)]
pub struct ParsedOpt {
    pub code: i32,
    pub arg: Option<OsString>,
    pub long_name: Option<&'static str>,
}

/// Prepend the whitespace-separated options from `WHOIS_OPTIONS`-style
/// environment variables. Splitting is deliberately limited to single
/// spaces, matching the original `strtok` call.
pub fn merge_args(env: Option<&OsStr>, argv: Vec<OsString>) -> Vec<OsString> {
    let Some(env) = env else {
        return argv;
    };
    let parts: Vec<OsString> = env
        .as_bytes()
        .split(|&b| b == b' ')
        .filter(|part| !part.is_empty())
        .map(|part| OsString::from_vec(part.to_vec()))
        .collect();
    if parts.is_empty() {
        return argv;
    }

    let mut merged = Vec::with_capacity(argv.len() + parts.len());
    if let Some(program) = argv.first() {
        merged.push(program.clone());
    }
    merged.extend(parts);
    merged.extend(argv.into_iter().skip(1));
    merged
}

/// Parses `argv` (including the program name at index 0).
pub fn parse(
    argv: Vec<OsString>,
    optstring: &str,
    longopts: &'static [OptDef],
) -> (Vec<ParsedOpt>, Vec<OsString>) {
    let _guard = GETOPT_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    let cargv: Vec<CString> = argv
        .iter()
        .map(|arg| CString::new(arg.as_bytes()).expect("argument contains NUL"))
        .collect();
    let optstring = CString::new(optstring).expect("optstring contains NUL");

    let names: Vec<CString> = longopts
        .iter()
        .map(|def| CString::new(def.name).expect("long option contains NUL"))
        .collect();
    let mut c_opts: Vec<libc::option> = longopts
        .iter()
        .enumerate()
        .map(|(index, def)| libc::option {
            name: names[index].as_ptr(),
            has_arg: match def.has_arg {
                HasArg::No => NO_ARGUMENT,
                HasArg::Required => REQUIRED_ARGUMENT,
                HasArg::Optional => OPTIONAL_ARGUMENT,
            },
            flag: std::ptr::null_mut(),
            val: def.val,
        })
        .collect();
    c_opts.push(libc::option {
        name: std::ptr::null(),
        has_arg: 0,
        flag: std::ptr::null_mut(),
        val: 0,
    });

    let mut argv_ptrs: Vec<*mut libc::c_char> = cargv
        .iter()
        .map(|arg| arg.as_ptr() as *mut libc::c_char)
        .collect();
    argv_ptrs.push(std::ptr::null_mut());

    reset_getopt();

    let mut parsed = Vec::new();
    let mut longindex: libc::c_int = -1;
    loop {
        let code = unsafe {
            libc::getopt_long(
                cargv.len() as libc::c_int,
                argv_ptrs.as_ptr(),
                optstring.as_ptr(),
                c_opts.as_ptr(),
                &mut longindex,
            )
        };
        if code == -1 {
            break;
        }

        let arg = unsafe {
            if optarg.is_null() {
                None
            } else {
                Some(OsString::from_vec(
                    CStr::from_ptr(optarg).to_bytes().to_vec(),
                ))
            }
        };
        let index = unsafe { optind } as usize;
        // glibc and the BSDs report the matched long option in `longindex`.
        // The argv scan is only a fallback: when the option's argument starts
        // with `--`, it would name the argument instead of the option.
        let long_name = if longindex >= 0 && (longindex as usize) < longopts.len() {
            Some(longopts[longindex as usize].name)
        } else {
            find_long_name(&argv_ptrs, index, longopts)
        };
        parsed.push(ParsedOpt {
            code,
            arg,
            long_name,
        });
        longindex = -1;
    }

    let next_arg = unsafe { optind } as usize;
    let rest = argv_ptrs[next_arg.min(argv_ptrs.len())..]
        .iter()
        .take_while(|ptr| !ptr.is_null())
        .map(|ptr| OsString::from_vec(unsafe { CStr::from_ptr(*ptr) }.to_bytes().to_vec()))
        .collect();

    (parsed, rest)
}

fn reset_getopt() {
    // glibc needs optind = 0 for a full reinitialisation after a previous
    // getopt_long call; BSD-style libcs reset with optind = 1 + optreset.
    #[cfg(target_os = "linux")]
    unsafe {
        optind = 0;
    }
    #[cfg(not(target_os = "linux"))]
    unsafe {
        optind = 1;
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    unsafe {
        extern "C" {
            static mut optreset: libc::c_int;
        }
        optreset = 1;
    }
}

fn find_long_name(
    argv: &[*mut libc::c_char],
    position: usize,
    defs: &'static [OptDef],
) -> Option<&'static str> {
    for back in 1..=2 {
        if position < back {
            break;
        }
        let pointer = argv[position - back];
        if pointer.is_null() {
            continue;
        }
        let token = unsafe { CStr::from_ptr(pointer) }.to_bytes();
        if !token.starts_with(b"--") || token.len() <= 2 {
            continue;
        }
        let Some(name) = token[2..]
            .split(|&b| b == b'=')
            .next()
            .and_then(|name| std::str::from_utf8(name).ok())
        else {
            continue;
        };
        let mut matches = defs.iter().filter(|def| def.name.starts_with(name));
        if let Some(first) = matches.next() {
            if matches.next().is_none() {
                return Some(first.name);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{find_long_name, HasArg, OptDef};
    use std::ffi::CString;

    const DEFS: &[OptDef] = &[OptDef {
        name: "diff-versions",
        has_arg: HasArg::Required,
        val: 11,
    }];

    #[test]
    fn invalid_utf8_argument_does_not_hide_the_real_option() {
        let option = CString::new("--diff-versions").unwrap();
        let argument = CString::new(b"--caf\xe9".to_vec()).unwrap();
        let pointers = [option.as_ptr() as *mut _, argument.as_ptr() as *mut _];
        assert_eq!(find_long_name(&pointers, 2, DEFS), Some("diff-versions"));
    }
}
