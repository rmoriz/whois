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

/// How a long option takes its argument.
#[expect(
    clippy::exhaustive_enums,
    reason = "the three getopt modes are complete and are constructed by the CLI tables"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HasArg {
    /// The option takes no argument.
    No,
    /// The option requires an argument.
    Required,
    /// The option accepts an optional argument.
    Optional,
}

/// One entry of the `struct option` array passed to `getopt_long`.
#[derive(Debug, Clone, Copy)]
pub struct OptDef {
    /// Long option name without the leading `--`.
    pub name: &'static str,
    /// Whether the option takes an argument.
    pub has_arg: HasArg,
    /// Value `getopt_long` returns for the option.
    pub val: i32,
}

/// One option returned by [`parse`].
#[derive(Debug, Clone)]
pub struct ParsedOpt {
    /// Option code: a short-option character or an [`OptDef::val`].
    pub code: i32,
    /// The option argument, if any.
    pub arg: Option<OsString>,
    /// Name of the matched long option, when it was given as `--name`.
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
///
/// # Panics
///
/// Panics when `optstring`, a long option name or an argument contains a NUL
/// byte, or when the argument count exceeds `c_int`.
pub fn parse(
    argv: &[OsString],
    optstring: &str,
    longopts: &'static [OptDef],
) -> (Vec<ParsedOpt>, Vec<OsString>) {
    let _guard = GETOPT_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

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

    let mut argv_ptrs: Vec<*mut libc::c_char> =
        cargv.iter().map(|arg| arg.as_ptr().cast_mut()).collect();
    argv_ptrs.push(std::ptr::null_mut());

    reset_getopt();

    let mut parsed = Vec::new();
    let mut longindex: libc::c_int = -1;
    loop {
        // SAFETY: every pointer in `argv_ptrs` and `c_opts` points at a live
        // CString/option for the duration of the call, `optstring` is a live
        // CString, and `longindex` is a valid out pointer. Calls are serialized
        // by GETOPT_LOCK because getopt_long keeps global state.
        let code = unsafe {
            libc::getopt_long(
                libc::c_int::try_from(cargv.len()).expect("argument count fits c_int"),
                argv_ptrs.as_ptr(),
                optstring.as_ptr(),
                c_opts.as_ptr(),
                &raw mut longindex,
            )
        };
        if code == -1 {
            break;
        }

        // SAFETY: getopt_long, called under the lock, set `optarg` either to
        // NULL or to a NUL-terminated argument valid until the next call.
        let argument = unsafe { optarg };
        let arg = if argument.is_null() {
            None
        } else {
            // SAFETY: non-NULL `optarg` points at a NUL-terminated string.
            Some(OsString::from_vec(
                unsafe { CStr::from_ptr(argument) }.to_bytes().to_vec(),
            ))
        };
        // SAFETY: getopt_long set the global optind under the lock.
        let index = usize::try_from(unsafe { optind }).unwrap_or(0);
        // glibc and the BSDs report the matched long option in `longindex`.
        // The argv scan is only a fallback: when the option's argument starts
        // with `--`, it would name the argument instead of the option.
        let long_name = match usize::try_from(longindex) {
            Ok(index) if index < longopts.len() => Some(longopts[index].name),
            _ => find_long_name(&argv_ptrs, index, longopts),
        };
        parsed.push(ParsedOpt {
            code,
            arg,
            long_name,
        });
        longindex = -1;
    }

    // SAFETY: getopt_long set the global optind under the lock.
    let next_arg = usize::try_from(unsafe { optind }).unwrap_or(0);
    let rest = argv_ptrs[next_arg.min(argv_ptrs.len())..]
        .iter()
        .take_while(|ptr| !ptr.is_null())
        .map(|ptr| {
            // SAFETY: the entries up to the NULL sentinel are the original,
            // NUL-terminated argv strings.
            OsString::from_vec(unsafe { CStr::from_ptr(*ptr) }.to_bytes().to_vec())
        })
        .collect();

    (parsed, rest)
}

fn reset_getopt() {
    // glibc needs optind = 0 for a full reinitialisation after a previous
    // getopt_long call; BSD-style libcs reset with optind = 1 + optreset.
    #[cfg(target_os = "linux")]
    // SAFETY: getopt_long's global state is reset under GETOPT_LOCK.
    unsafe {
        optind = 0;
    }
    #[cfg(not(target_os = "linux"))]
    // SAFETY: getopt_long's global state is reset under GETOPT_LOCK.
    unsafe {
        optind = 1;
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    // SAFETY: optreset is the libc's documented reset flag; the lock is held.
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
        // SAFETY: argv entries before the NULL sentinel are NUL-terminated
        // strings owned by the caller for the duration of the call.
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
        let pointers = [option.as_ptr().cast_mut(), argument.as_ptr().cast_mut()];
        assert_eq!(find_long_name(&pointers, 2, DEFS), Some("diff-versions"));
    }
}
