// SPDX-License-Identifier: GPL-2.0-or-later
//! Error helpers that match the C program's `err_quit`/`err_sys`.

use std::ffi::CStr;
use std::io::Write;

/// `strerror(3)` as raw bytes; the message follows the locale's codeset.
pub fn strerror_bytes(code: i32) -> Vec<u8> {
    // SAFETY: strerror has no preconditions; it returns a pointer to a
    // NUL-terminated string or NULL, and never writes to our memory.
    let pointer = unsafe { libc::strerror(code) };
    if pointer.is_null() {
        format!("error {code}").into_bytes()
    } else {
        // SAFETY: strerror returned a non-NULL pointer to a NUL-terminated
        // string that stays valid until the next strerror call, which this
        // function does not make.
        unsafe { CStr::from_ptr(pointer) }.to_bytes().to_vec()
    }
}

/// [`strerror_bytes`] lossily decoded, for callers that need a `String`.
pub fn strerror(code: i32) -> String {
    String::from_utf8_lossy(&strerror_bytes(code)).into_owned()
}

/// Writes `msg` plus a newline to stderr and exits with status 2.
pub fn err_quit_bytes(msg: &[u8]) -> ! {
    let stderr = std::io::stderr();
    let mut handle = stderr.lock();
    let _ = handle.write_all(msg);
    let _ = handle.write_all(b"\n");
    let _ = handle.flush();
    std::process::exit(2);
}

/// Prints `msg` plus a newline to stderr and exits with status 2.
pub fn err_quit(msg: &str) -> ! {
    err_quit_bytes(msg.as_bytes())
}

/// Prints `<prefix>: <strerror(code)>` to stderr and exits with status 2.
pub fn err_sys_errno(prefix: &str, code: i32) -> ! {
    let mut message = Vec::with_capacity(prefix.len() + 2 + 32);
    message.extend_from_slice(prefix.as_bytes());
    message.extend_from_slice(b": ");
    message.extend_from_slice(&strerror_bytes(code));
    err_quit_bytes(&message)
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
