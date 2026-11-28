// SPDX-License-Identifier: GPL-2.0-or-later
//! Socket handling with the original connect timeout and signal behaviour.

use std::ffi::{CStr, CString};
use std::fmt;
use std::io;
use std::os::raw::c_int;
use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicI32, Ordering};

static SOCKFD: AtomicI32 = AtomicI32::new(-1);

#[derive(Debug)]
pub struct NetError(Vec<u8>);

impl NetError {
    fn new(message: Vec<u8>) -> Self {
        Self(message)
    }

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

pub struct Connection {
    fd: RawFd,
    pending: Vec<u8>,
}

impl Connection {
    pub fn open(host: &[u8], port: Option<&[u8]>) -> Result<Self, NetError> {
        unsafe {
            libc::alarm(60);
        }

        let node = CString::new(host)
            .map_err(|_| NetError::new(b"getaddrinfo: host contains NUL".to_vec()))?;
        let service_bytes = port.unwrap_or(b"nicname");
        let service = CString::new(service_bytes)
            .map_err(|_| NetError::new(b"getaddrinfo: service contains NUL".to_vec()))?;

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
        let rc = unsafe { libc::getaddrinfo(node.as_ptr(), service.as_ptr(), &hints, &mut result) };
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
            let info = unsafe { &*current };
            let timeout = if info.ai_next.is_null() { 0 } else { 10 };
            let fd = unsafe { libc::socket(info.ai_family, info.ai_socktype, info.ai_protocol) };
            if fd >= 0 {
                match unsafe { connect_with_timeout(fd, info.ai_addr, info.ai_addrlen, timeout) } {
                    Ok(()) => {
                        connected = Some(fd);
                        break;
                    }
                    Err(error) => {
                        last_error = Some(error);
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
        unsafe {
            libc::freeaddrinfo(result);
        }

        match connected {
            Some(fd) => {
                SOCKFD.store(fd, Ordering::SeqCst);
                Ok(Self {
                    fd,
                    pending: Vec::new(),
                })
            }
            None => {
                let detail = last_error
                    .map(|error| match error.raw_os_error() {
                        Some(code) => crate::error::strerror_bytes(code),
                        None => error.to_string().into_bytes(),
                    })
                    .unwrap_or_else(|| b"no addresses".to_vec());
                let mut message = b"connect: ".to_vec();
                message.extend_from_slice(&detail);
                Err(NetError::new(message))
            }
        }
    }

    pub fn write_all(&mut self, mut buf: &[u8]) -> io::Result<()> {
        while !buf.is_empty() {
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
            buf = &buf[written as usize..];
        }
        Ok(())
    }

    /// Reads one `fgets(buf, 2000)`-equivalent chunk: at most 1999 bytes or up
    /// to and including the next newline. Returns false at EOF.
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
            self.pending.extend_from_slice(&chunk[..read as usize]);
        }
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        SOCKFD.store(-1, Ordering::SeqCst);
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
        if unsafe { libc::connect(fd, address, length) } < 0 {
            return Err(io::Error::last_os_error());
        }
        return Ok(());
    }

    let saved = unsafe { libc::fcntl(fd, libc::F_GETFL, 0) };
    if saved < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, saved | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }

    let rc = unsafe { libc::connect(fd, address, length) };
    let connect_error = io::Error::last_os_error();
    if unsafe { libc::fcntl(fd, libc::F_SETFL, saved) } < 0 {
        return Err(io::Error::last_os_error());
    }
    if rc == 0 || connect_error.raw_os_error() != Some(libc::EINPROGRESS) {
        return if rc == 0 { Ok(()) } else { Err(connect_error) };
    }

    let mut write_set: libc::fd_set = unsafe { std::mem::zeroed() };
    unsafe {
        libc::FD_ZERO(&mut write_set);
        libc::FD_SET(fd, &mut write_set);
    }
    let mut timeval = libc::timeval {
        tv_sec: timeout as libc::time_t,
        tv_usec: 0,
    };

    let mut selected;
    loop {
        selected = unsafe {
            libc::select(
                fd + 1,
                std::ptr::null_mut(),
                &mut write_set,
                std::ptr::null_mut(),
                &mut timeval,
            )
        };
        if selected < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        break;
    }

    if selected == 0 {
        return Err(io::Error::from_raw_os_error(libc::ETIMEDOUT));
    }
    if selected < 0 {
        return Err(io::Error::last_os_error());
    }

    let mut option: c_int = 0;
    let mut option_len = std::mem::size_of::<c_int>() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            (&mut option as *mut c_int).cast(),
            &mut option_len,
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

pub fn set_sockfd(fd: RawFd) {
    SOCKFD.store(fd, Ordering::SeqCst);
}

pub fn start_alarm(seconds: u32) {
    unsafe {
        libc::alarm(seconds);
    }
}

pub fn install_signal_handlers() {
    unsafe {
        libc::signal(libc::SIGTERM, on_signal as extern "C" fn(c_int) as usize);
        libc::signal(libc::SIGINT, on_signal as extern "C" fn(c_int) as usize);
        libc::signal(libc::SIGALRM, on_alarm as extern "C" fn(c_int) as usize);
    }
}

extern "C" fn on_alarm(_: c_int) {
    close_socket();
    write_stderr(b"Timeout.\n");
    unsafe { libc::_exit(2) };
}

extern "C" fn on_signal(signal: c_int) {
    close_socket();
    let mut buffer = [0u8; 64];
    let prefix = b"Interrupted by signal ";
    buffer[..prefix.len()].copy_from_slice(prefix);
    let mut pos = prefix.len();
    let mut value = signal.max(0) as u32;
    let mut digits = [0u8; 10];
    let mut count = 0;
    if value == 0 {
        digits[0] = b'0';
        count = 1;
    }
    while value > 0 {
        digits[count] = b'0' + (value % 10) as u8;
        value /= 10;
        count += 1;
    }
    for index in (0..count).rev() {
        buffer[pos] = digits[index];
        pos += 1;
    }
    buffer[pos..pos + 5].copy_from_slice(b"...\n\0");
    write_stderr(&buffer[..pos + 4]);
    unsafe { libc::_exit(2) };
}

fn close_socket() {
    let fd = SOCKFD.swap(-1, Ordering::SeqCst);
    if fd >= 0 {
        unsafe {
            libc::close(fd);
        }
    }
}

fn write_stderr(bytes: &[u8]) {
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
