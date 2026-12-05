// SPDX-License-Identifier: GPL-2.0-or-later
//! Rust port of Debian's `whois` client and `mkpasswd`.
//!
//! The binary entry points live in `src/bin`; this crate exposes the ported
//! modules so the integration tests can exercise them directly.
pub mod crypt;
pub mod error;
pub mod getopt;
pub mod i18n;
pub mod idn;
pub mod mkpasswd;
pub mod printf;
pub mod whois;

include!(concat!(env!("OUT_DIR"), "/version.rs"));

/// Restores the default SIGPIPE disposition that the C client relies on.
///
/// The Rust runtime ignores SIGPIPE, so a reader closing the pipe would only
/// cause discarded write errors and exit status 0. The C client dies by
/// SIGPIPE (status 141 through a shell); restoring the default keeps the
/// observable exit status byte-compatible.
pub fn restore_sigpipe() {
    // SAFETY: signal has no preconditions, and SIG_DFL is a valid handler.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}
