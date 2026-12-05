// SPDX-License-Identifier: GPL-2.0-or-later
//! Socket handling with the original connect timeout and signal behaviour.

use std::ffi::{CStr, CString};
use std::fmt;
use std::io;
use std::os::raw::c_int;
use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicI32, Ordering};

static SOCKFD: AtomicI32 = AtomicI32::new(-1);

/// A connect or name-resolution failure, kept as raw bytes for `err_sys`.
#[derive(Debug)]
pub struct NetError(Vec<u8>);

impl NetError {
    fn new(message: Vec<u8>) -> Self {
        Self(message)
    }

    /// The message as the bytes the C client would print.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Display for NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&String::from_utf8_lossy(&self.0))
    }
}

fn getaddrinfo_error(host: &[u8], detail: &[u8]) -> NetError {
    let mut message = Vec::with_capacity(14 + host.len() + 2 + detail.len());
    message.extend_from_slice(b"getaddrinfo(");
    message.extend_from_slice(host);
    message.extend_from_slice(b"): ");
    message.extend_from_slice(detail);
    NetError::new(message)
}

/// An open TCP connection to a whois server.
#[derive(Debug)]
pub struct Connection {
    fd: RawFd,
    pending: Vec<u8>,
}

impl Connection {
    /// Resolves `host` and connects, with the client's 10/60 s timeouts.
    ///
    /// # Errors
    ///
    /// Returns a [`NetError`] when resolution fails, the host contains a NUL
    /// byte, or no address accepts the connection.
    pub fn open(host: &[u8], port: Option<&[u8]>) -> Result<Self, NetError> {
        // SAFETY: alarm has no preconditions; it affects the process timer.
        unsafe {
            libc::alarm(60);
        }

        let node = CString::new(host)
            .map_err(|_| NetError::new(b"getaddrinfo: host contains NUL".to_vec()))?;
        let service_bytes = port.unwrap_or(b"nicname");
        let service = CString::new(service_bytes)
            .map_err(|_| NetError::new(b"getaddrinfo: service contains NUL".to_vec()))?;

        // SAFETY: `addrinfo` is a plain C struct of integers and pointers that
        // the zero bit pattern represents validly (a null linked list and
        // family 0), and every field is set before use below.
        let mut hints: libc::addrinfo = unsafe { std::mem::zeroed() };
        hints.ai_family = libc::AF_UNSPEC;
        hints.ai_socktype = libc::SOCK_STREAM;
        // glibc's AI_IDN lets getaddrinfo convert an IDN host itself. musl does
        // not implement IDN there and rejects the unknown flag with
        // EAI_BADFLAGS, so only set it for glibc targets.
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        let flags = libc::AI_ADDRCONFIG | 0x0040; // glibc AI_IDN
        #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
        let flags = libc::AI_ADDRCONFIG;
        hints.ai_flags = flags;

        let mut result: *mut libc::addrinfo = std::ptr::null_mut();
        // SAFETY: `node` and `service` are NUL-terminated CStrings, `hints` is
        // initialized, and `result` is a valid out pointer that getaddrinfo
        // fills with an allocation freed by freeaddrinfo below.
        let rc = unsafe {
            libc::getaddrinfo(
                node.as_ptr(),
                service.as_ptr(),
                &raw const hints,
                &raw mut result,
            )
        };
        if rc != 0 {
            if rc == libc::EAI_SYSTEM {
                let code = io::Error::last_os_error().raw_os_error().unwrap_or(0);
                return Err(getaddrinfo_error(host, &crate::error::strerror_bytes(code)));
            }
            // SAFETY: gai_strerror only maps an EAI_* code to a static
            // NUL-terminated string; it has no preconditions.
            let pointer = unsafe { libc::gai_strerror(rc) };
            let detail = if pointer.is_null() {
                format!("error {rc}").into_bytes()
            } else {
                // SAFETY: gai_strerror returns a NUL-terminated static string.
                unsafe { CStr::from_ptr(pointer) }.to_bytes().to_vec()
            };
            return Err(getaddrinfo_error(host, &detail));
        }

        let mut current = result;
        let mut connected: Option<RawFd> = None;
        let mut last_error: Option<io::Error> = None;
        while !current.is_null() {
            // SAFETY: `current` is either the getaddrinfo result or an
            // `ai_next` link, both valid for the lifetime of the allocation.
            let info = unsafe { &*current };
            let timeout = if info.ai_next.is_null() { 0 } else { 10 };
            // SAFETY: the socket arguments come from a resolved addrinfo.
            let fd = unsafe { libc::socket(info.ai_family, info.ai_socktype, info.ai_protocol) };
            if fd >= 0 {
                // SAFETY: `fd` is a fresh socket and the address belongs to a
                // live addrinfo entry.
                match unsafe { connect_with_timeout(fd, info.ai_addr, info.ai_addrlen, timeout) } {
                    Ok(()) => {
                        connected = Some(fd);
                        break;
                    }
                    Err(error) => {
                        last_error = Some(error);
                        // SAFETY: `fd` was opened above and is not stored yet.
                        unsafe {
                            libc::close(fd);
                        }
                    }
                }
            } else {
                last_error = Some(io::Error::last_os_error());
            }
            current = info.ai_next;
        }
        // SAFETY: `result` came from getaddrinfo and is freed exactly once.
        unsafe {
            libc::freeaddrinfo(result);
        }

        if let Some(fd) = connected {
            SOCKFD.store(fd, Ordering::SeqCst);
            Ok(Self {
                fd,
                pending: Vec::new(),
            })
        } else {
            let detail = last_error.map_or_else(
                || b"no addresses".to_vec(),
                |error| match error.raw_os_error() {
                    Some(code) => crate::error::strerror_bytes(code),
                    None => error.to_string().into_bytes(),
                },
            );
            let mut message = b"connect: ".to_vec();
            message.extend_from_slice(&detail);
            Err(NetError::new(message))
        }
    }

    /// Writes the whole buffer, retrying interrupted writes.
    ///
    /// # Errors
    ///
    /// Returns the OS error, or [`io::ErrorKind::WriteZero`] when the socket
    /// accepts no bytes.
    pub fn write_all(&mut self, mut buf: &[u8]) -> io::Result<()> {
        while !buf.is_empty() {
            // SAFETY: `buf` is a live byte slice and `fd` is the open socket
            // owned by this connection.
            let written = unsafe { libc::write(self.fd, buf.as_ptr().cast(), buf.len()) };
            if written < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if written == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "write returned zero",
                ));
            }
            buf = &buf[written.unsigned_abs()..];
        }
        Ok(())
    }

    /// Reads one `fgets(buf, 2000)`-equivalent chunk: at most 1999 bytes or up
    /// to and including the next newline. Returns false at EOF.
    ///
    /// # Errors
    ///
    /// Returns the OS error from `read(2)`.
    pub fn read_line(&mut self, out: &mut Vec<u8>) -> io::Result<bool> {
        out.clear();
        let mut chunk = [0u8; 512];
        loop {
            if let Some(newline) = self.pending.iter().position(|&byte| byte == b'\n') {
                let take = (newline + 1).min(1999);
                out.extend(self.pending.drain(..take));
                return Ok(true);
            }
            if self.pending.len() >= 1999 {
                out.extend(self.pending.drain(..1999));
                return Ok(true);
            }

            // SAFETY: `chunk` is a live array and `fd` is the open socket owned
            // by this connection.
            let read = unsafe { libc::read(self.fd, chunk.as_mut_ptr().cast(), chunk.len()) };
            if read < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if read == 0 {
                if self.pending.is_empty() {
                    return Ok(false);
                }
                let take = self.pending.len().min(1999);
                out.extend(self.pending.drain(..take));
                return Ok(true);
            }
            self.pending
                .extend_from_slice(&chunk[..read.unsigned_abs()]);
        }
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        SOCKFD.store(-1, Ordering::SeqCst);
        // SAFETY: the descriptor is owned by this connection and closed once.
        unsafe {
            libc::close(self.fd);
        }
    }
}

unsafe fn connect_with_timeout(
    fd: RawFd,
    address: *const libc::sockaddr,
    length: libc::socklen_t,
    timeout: c_int,
) -> io::Result<()> {
    if timeout <= 0 {
        // SAFETY: the caller passes a live socket and a resolved address.
        if unsafe { libc::connect(fd, address, length) } < 0 {
            return Err(io::Error::last_os_error());
        }
        return Ok(());
    }

    // SAFETY: `fd` is an open socket; fcntl(F_GETFL) only reads its flags.
    let saved = unsafe { libc::fcntl(fd, libc::F_GETFL, 0) };
    if saved < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `saved` came from F_GETFL on this descriptor.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, saved | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: the caller passes a live socket and a resolved address.
    let rc = unsafe { libc::connect(fd, address, length) };
    let connect_error = io::Error::last_os_error();
    // SAFETY: restore the flags read above; the descriptor is still open.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, saved) } < 0 {
        return Err(io::Error::last_os_error());
    }
    if rc == 0 || connect_error.raw_os_error() != Some(libc::EINPROGRESS) {
        return if rc == 0 { Ok(()) } else { Err(connect_error) };
    }

    // poll(2) has no FD_SETSIZE limit; FD_SET on an fd >= 1024 would write
    // past the stack-allocated fd_set.
    let mut pollfd = libc::pollfd {
        fd,
        events: libc::POLLOUT,
        revents: 0,
    };
    let millis = timeout.saturating_mul(1000);

    let mut ready;
    loop {
        // SAFETY: `pollfd` is a live one-element array for the call duration.
        ready = unsafe { libc::poll(&raw mut pollfd, 1, millis) };
        if ready < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        break;
    }

    if ready == 0 {
        return Err(io::Error::from_raw_os_error(libc::ETIMEDOUT));
    }
    if ready < 0 {
        return Err(io::Error::last_os_error());
    }

    let mut option: c_int = 0;
    let mut option_len =
        libc::socklen_t::try_from(std::mem::size_of::<c_int>()).expect("c_int size fits socklen_t");
    // SAFETY: the socket and the out-parameters are live for the call.
    if unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            std::ptr::from_mut(&mut option).cast(),
            &raw mut option_len,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    if option != 0 {
        return Err(io::Error::from_raw_os_error(option));
    }
    Ok(())
}

/// Remembers the socket the signal handlers must close.
pub fn set_sockfd(fd: RawFd) {
    SOCKFD.store(fd, Ordering::SeqCst);
}

/// Arms the `SIGALRM` watchdog, as the C client does before connecting.
pub fn start_alarm(seconds: u32) {
    // SAFETY: alarm has no preconditions.
    unsafe {
        libc::alarm(seconds);
    }
}

/// Installs the SIGTERM/SIGINT/SIGALRM handlers used by the C client.
pub fn install_signal_handlers() {
    // SAFETY: the handlers have the C signature `extern "C" fn(c_int)` and
    // only touch the atomic socket slot and async-signal-safe syscalls.
    unsafe {
        libc::signal(libc::SIGTERM, signal_address(on_signal));
    }
    // SAFETY: as above.
    unsafe {
        libc::signal(libc::SIGINT, signal_address(on_signal));
    }
    // SAFETY: as above.
    unsafe {
        libc::signal(libc::SIGALRM, signal_address(on_alarm));
    }
}

/// Converts a C signal handler to the integer form `signal(3)` takes.
#[expect(
    clippy::as_conversions,
    reason = "the C API takes the handler as an integer; there is no safe conversion"
)]
fn signal_address(handler: extern "C" fn(c_int)) -> libc::sighandler_t {
    (handler as *const ()).expose_provenance()
}

extern "C" fn on_alarm(_: c_int) {
    close_socket();
    write_stderr(b"Timeout.\n");
    // SAFETY: _exit is async-signal-safe and ends the process immediately, as
    // the C client does.
    unsafe { libc::_exit(2) };
}

extern "C" fn on_signal(signal: c_int) {
    close_socket();
    let mut buffer = [0u8; 64];
    let prefix = b"Interrupted by signal ";
    buffer[..prefix.len()].copy_from_slice(prefix);
    let mut pos = prefix.len();
    let mut value = u32::try_from(signal.max(0)).expect("clamped to non-negative");
    let mut digits = [0u8; 10];
    let mut count = 0;
    if value == 0 {
        digits[0] = b'0';
        count = 1;
    }
    while value > 0 {
        digits[count] = b'0' + u8::try_from(value % 10).expect("decimal digit");
        value /= 10;
        count += 1;
    }
    for index in (0..count).rev() {
        buffer[pos] = digits[index];
        pos += 1;
    }
    buffer[pos..pos + 5].copy_from_slice(b"...\n\0");
    write_stderr(&buffer[..pos + 4]);
    // SAFETY: _exit is async-signal-safe and ends the process immediately.
    unsafe { libc::_exit(2) };
}

fn close_socket() {
    let fd = SOCKFD.swap(-1, Ordering::SeqCst);
    if fd >= 0 {
        // SAFETY: the slot owned this descriptor and now hands it over.
        unsafe {
            libc::close(fd);
        }
    }
}

fn write_stderr(bytes: &[u8]) {
    // SAFETY: fd 2 is the process's stderr and `bytes` is a live slice.
    unsafe {
        let _ = libc::write(2, bytes.as_ptr().cast(), bytes.len());
    }
}

#[cfg(test)]
mod tests {
    use super::getaddrinfo_error;

    #[test]
    fn getaddrinfo_error_keeps_raw_host_bytes() {
        let error = getaddrinfo_error(b"caf\xe9.invalid", b"Name or service not known");
        assert_eq!(
            error.as_bytes(),
            b"getaddrinfo(caf\xe9.invalid): Name or service not known"
        );
    }
}
