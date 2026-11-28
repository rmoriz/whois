// SPDX-License-Identifier: GPL-2.0-or-later
//! `whois.conf` parsing with POSIX extended regular expressions.

use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::Read;
use std::path::Path;

const CONFIG_FILE: &str = env!("CONFIG_FILE");

/// Reads the compiled-in config file and returns the matching server.
pub fn match_config_file(query: &[u8]) -> Option<Vec<u8>> {
    match match_query_in(Path::new(CONFIG_FILE), query) {
        Ok(server) => server,
        Err(message) => crate::error::err_quit(&message),
    }
}

/// Testable core: returns `Ok(None)` for no match and `Err` for parse errors.
pub fn match_query_in(path: &Path, query: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(format!(
                "Cannot open {}: {}",
                path.display(),
                io_error_text(&error)
            ))
        }
    };

    let mut pending: Vec<u8> = Vec::new();
    let mut eof = false;
    loop {
        // Refill until a whole fgets-sized chunk (or EOF) is buffered, so a
        // line crossing a read boundary is not emitted as a bogus fragment.
        while !eof && pending.len() < 512 {
            let mut chunk = [0u8; 512];
            let read = file.read(&mut chunk).map_err(|error| {
                format!("Cannot read {}: {}", path.display(), io_error_text(&error))
            })?;
            if read == 0 {
                eof = true;
            } else {
                pending.extend_from_slice(&chunk[..read]);
            }
        }
        if pending.is_empty() {
            return Ok(None);
        }

        // fgets(buf, 512): at most 511 bytes, or up to and including a newline.
        let take = match pending.iter().position(|&byte| byte == b'\n') {
            Some(index) if index < 511 => index + 1,
            _ => pending.len().min(511),
        };
        let mut line: Vec<u8> = pending.drain(..take).collect();
        if let Some(stop) = line.iter().position(|&byte| byte == b'\r' || byte == b'\n') {
            line.truncate(stop);
        }
        let line = trim_start(&line);
        if line.is_empty() || line[0] == b'#' {
            continue;
        }

        let tokens: Vec<&[u8]> = line
            .split(|&byte| byte == b' ' || byte == b'\t')
            .filter(|token| !token.is_empty())
            .collect();
        if tokens.len() != 2 {
            return Err(format!(
                "Cannot parse this line: {}",
                String::from_utf8_lossy(line)
            ));
        }

        if regex_matches(tokens[0], query)? {
            return Ok(Some(tokens[1].to_vec()));
        }
    }
}

/// `strerror(3)` text without Rust's `(os error N)` suffix, matching `err_sys`.
fn io_error_text(error: &std::io::Error) -> String {
    match error.raw_os_error() {
        Some(code) => String::from_utf8_lossy(&crate::error::strerror_bytes(code)).into_owned(),
        None => error.to_string(),
    }
}

fn trim_start(mut line: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = line.split_first() {
        if first == b' ' || first == b'\t' {
            line = rest;
        } else {
            break;
        }
    }
    line
}

fn regex_matches(pattern: &[u8], query: &[u8]) -> Result<bool, String> {
    let pattern_text = String::from_utf8_lossy(pattern);
    let pattern_c = CString::new(pattern)
        .map_err(|_| format!("Invalid regular expression '{pattern_text}': contains NUL"))?;
    let query_c =
        CString::new(query).map_err(|_| "Cannot match a query containing NUL".to_string())?;

    let mut regex: libc::regex_t = unsafe { std::mem::zeroed() };
    let flags = libc::REG_EXTENDED | libc::REG_ICASE | libc::REG_NOSUB;
    let compiled = unsafe { libc::regcomp(&mut regex, pattern_c.as_ptr(), flags) };
    if compiled != 0 {
        let mut message = [0 as libc::c_char; 1024];
        unsafe {
            libc::regerror(compiled, &regex, message.as_mut_ptr(), message.len());
            libc::regfree(&mut regex);
        }
        let message = unsafe { CStr::from_ptr(message.as_ptr()) };
        return Err(format!(
            "Invalid regular expression '{pattern_text}': {}",
            message.to_string_lossy()
        ));
    }

    let result = unsafe { libc::regexec(&regex, query_c.as_ptr(), 0, std::ptr::null_mut(), 0) };
    unsafe {
        libc::regfree(&mut regex);
    }
    if result == 0 {
        Ok(true)
    } else if result == libc::REG_NOMATCH {
        Ok(false)
    } else {
        let mut message = [0 as libc::c_char; 1024];
        unsafe {
            libc::regerror(result, &regex, message.as_mut_ptr(), message.len());
        }
        let message = unsafe { CStr::from_ptr(message.as_ptr()) };
        Err(format!("regexec: {}", message.to_string_lossy()))
    }
}
