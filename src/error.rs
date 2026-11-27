// SPDX-License-Identifier: GPL-2.0-or-later
//! Error helpers that match the C program's `err_quit`/`err_sys`.

use std::ffi::CStr;
use std::io::Write;

/// `strerror(3)` for an errno value.
pub fn strerror(code: i32) -> String {
    unsafe {
        let pointer = libc::strerror(code);
        if pointer.is_null() {
            format!("error {code}")
        } else {
            CStr::from_ptr(pointer).to_string_lossy().into_owned()
        }
    }
}

/// Prints `msg` plus a newline to stderr and exits with status 2.
pub fn err_quit(msg: &str) -> ! {
    let stderr = std::io::stderr();
    let mut handle = stderr.lock();
    let _ = writeln!(handle, "{msg}");
    let _ = handle.flush();
    std::process::exit(2);
}

/// Prints `<prefix>: <strerror(code)>` to stderr and exits with status 2.
pub fn err_sys_errno(prefix: &str, code: i32) -> ! {
    let stderr = std::io::stderr();
    let mut handle = stderr.lock();
    let _ = writeln!(handle, "{prefix}: {}", strerror(code));
    let _ = handle.flush();
    std::process::exit(2);
}

/// Prints `<prefix>: <strerror(errno)>` to stderr and exits with status 2.
pub fn err_sys(prefix: &str) -> ! {
    let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    err_sys_errno(prefix, code)
}

/// Like `err_sys`, but for an already captured [`std::io::Error`].
pub fn err_sys_io(prefix: &str, error: &std::io::Error) -> ! {
    match error.raw_os_error() {
        Some(code) => err_sys_errno(prefix, code),
        None => err_quit(&format!("{prefix}: {error}")),
    }
}
