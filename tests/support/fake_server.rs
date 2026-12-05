// SPDX-License-Identifier: GPL-2.0-or-later
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

/// A scripted whois server: each accepted connection gets the next response.
pub(crate) struct FakeWhois {
    pub addr: SocketAddr,
}

impl FakeWhois {
    pub(crate) fn start(responses: Vec<Vec<u8>>) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let responses = Arc::new(responses);
        let index = Arc::new(AtomicUsize::new(0));

        std::thread::spawn(move || {
            for socket in listener.incoming() {
                let Ok(mut socket) = socket else { continue };
                let mut request = Vec::new();
                let mut buffer = [0u8; 512];
                while !request.ends_with(b"\r\n") {
                    match socket.read(&mut buffer) {
                        Ok(0) | Err(_) => break,
                        Ok(read) => request.extend_from_slice(&buffer[..read]),
                    }
                }
                let position = index.fetch_add(1, Ordering::SeqCst);
                if let Some(response) = responses.get(position) {
                    let _ = socket.write_all(response);
                }
                let _ = socket.flush();
            }
        });

        Self { addr }
    }
}
