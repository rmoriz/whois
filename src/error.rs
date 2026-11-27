// SPDX-License-Identifier: GPL-2.0-or-later
//! Error helpers that match the C program's `err_quit`/`err_sys`.

use std::ffi::CStr;
use std::io::Write;

/// Prints `msg` plus a newline to stderr and exits with status 2.
pub fn err_quit(msg: &str) -> ! {
    let stderr = std::io::stderr();
    let mut handle = stderr.lock();
    let _ = writeln!(handle, "{msg}");
    let _ = handle.flush();
    std::process::exit(2);
}

/// Prints `<prefix>: <strerror(errno)>` to stderr and exits with status 2.
pub fn err_sys(prefix: &str) -> ! {
    let code = std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(0);
    let message = unsafe {
        let ptr = libc::strerror(code);
        if ptr.is_null() {
            format!("error {code}")
        } else {
            CStr::from_ptr(ptr).to_string_lossy().into_owned()
        }
    };
    let stderr = std::io::stderr();
    let mut handle = stderr.lock();
    let _ = writeln!(handle, "{prefix}: {message}");
    let _ = handle.flush();
    std::process::exit(2);
}
