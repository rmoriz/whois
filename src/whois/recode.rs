// SPDX-License-Identifier: GPL-2.0-or-later
//! `iconv` wrapper with the original "garbage in, garbage out" behaviour.

use std::ffi::CString;
use std::io;
use std::os::raw::{c_char, c_int, c_void};

#[cfg_attr(any(target_os = "macos", target_os = "openbsd"), link(name = "iconv"))]
extern "C" {
    // OpenBSD has no iconv in libc; its libiconv package exports the GNU
    // names, which `<iconv.h>` normally hides behind macros.
    #[cfg_attr(target_os = "openbsd", link_name = "libiconv_open")]
    fn iconv_open(tocode: *const c_char, fromcode: *const c_char) -> *mut c_void;
    #[cfg_attr(target_os = "openbsd", link_name = "libiconv")]
    fn iconv(
        cd: *mut c_void,
        inbuf: *mut *mut c_char,
        inbytesleft: *mut usize,
        outbuf: *mut *mut c_char,
        outbytesleft: *mut usize,
    ) -> usize;
    #[cfg_attr(target_os = "openbsd", link_name = "libiconv_close")]
    fn iconv_close(cd: *mut c_void) -> c_int;
}

/// An open `iconv` conversion descriptor.
#[derive(Debug)]
pub struct Recoder {
    handle: *mut c_void,
}

impl Recoder {
    /// Opens a conversion from `input_charset` to `output_charset`.
    ///
    /// # Errors
    ///
    /// Returns the OS error from `iconv_open`, or [`io::ErrorKind::InvalidInput`]
    /// when a charset name contains a NUL byte.
    pub fn open(output_charset: &str, input_charset: &str) -> io::Result<Self> {
        let output = CString::new(output_charset).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "output charset contains NUL")
        })?;
        let input = CString::new(input_charset).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "input charset contains NUL")
        })?;
        // SAFETY: both pointers come from live CString values and stay valid
        // for the duration of the call.
        let handle = unsafe { iconv_open(output.as_ptr(), input.as_ptr()) };
        if handle.addr() == usize::MAX {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self { handle })
        }
    }

    /// Converts `input`, copying invalid/incomplete sequences unchanged.
    pub fn recode(&mut self, input: &[u8]) -> Vec<u8> {
        let mut in_pos = 0usize;
        let mut out_size = if input.len() < 128 {
            256
        } else {
            input.len() + 1 + (input.len() >> 1)
        };
        let mut output = vec![0u8; out_size];
        let mut used = 0usize;

        loop {
            let mut in_ptr = input[in_pos..].as_ptr().cast_mut().cast::<c_char>();
            let mut in_left = input.len() - in_pos;
            let mut out_ptr = output[used..].as_mut_ptr().cast::<c_char>();
            let mut out_left = out_size - used - 1;

            // SAFETY: both buffers are live, `in_left`/`out_left` describe the
            // remaining space, and iconv updates the pointers and counts. The
            // descriptor was opened by `open` and is not copied.
            let result = unsafe {
                iconv(
                    self.handle,
                    &raw mut in_ptr,
                    &raw mut in_left,
                    &raw mut out_ptr,
                    &raw mut out_left,
                )
            };
            let consumed = (input.len() - in_pos) - in_left;
            in_pos += consumed;
            used = out_size - 1 - out_left;

            if result != usize::MAX {
                break;
            }

            match std::io::Error::last_os_error().raw_os_error().unwrap_or(0) {
                libc::E2BIG => {
                    let new_size = if out_size < 1024 {
                        1024
                    } else {
                        out_size + (out_size >> 1)
                    };
                    output.resize(new_size, 0);
                    out_size = new_size;
                }
                libc::EILSEQ | libc::EINVAL => {
                    if in_pos >= input.len() {
                        break;
                    }
                    // The C client copies the offending byte through unchanged.
                    if used + 1 >= out_size {
                        output.resize(out_size + 64, 0);
                        out_size += 64;
                    }
                    output[used] = input[in_pos];
                    used += 1;
                    in_pos += 1;
                }
                _ => break,
            }
        }

        output.truncate(used);
        output
    }
}

impl Drop for Recoder {
    fn drop(&mut self) {
        if !self.handle.is_null() && self.handle.addr() != usize::MAX {
            // SAFETY: the descriptor came from iconv_open and is closed once.
            unsafe {
                iconv_close(self.handle);
            }
        }
    }
}

/// The character set of the current locale.
pub fn output_charset() -> String {
    crate::i18n::codeset()
}
