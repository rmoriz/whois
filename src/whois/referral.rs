// SPDX-License-Identifier: GPL-2.0-or-later
//! Port of the referral-detection handlers. Their `static` state lives in
//! [`ReferralTracker`] so it survives recursive queries like in the C client.

/// Which server-specific referral handler a response is scanned with.
#[expect(
    clippy::exhaustive_enums,
    reason = "mirrors the C handler table and is constructed by the query orchestration and tests"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandlerKind {
    /// APNIC's `Transferred to the ...` paragraphs.
    Apnic,
    /// ARIN's `ReferralServer:` line.
    Arin,
    /// IANA's `refer:` line.
    Iana,
    /// Verisign's domain/nameserver interface.
    Verisign,
    /// Registrar referrals from a recursive registry.
    Recursive,
}

/// Selects the handler for a host, if the C client has one for it.
pub fn handler_for_host(host: &[u8]) -> Option<HandlerKind> {
    match host {
        b"whois.apnic.net" => Some(HandlerKind::Apnic),
        b"whois.arin.net" => Some(HandlerKind::Arin),
        b"whois.iana.org" => Some(HandlerKind::Iana),
        _ => None,
    }
}

#[derive(Debug, Default)]
struct ApnicState {
    state: u8,
    rir_name: Option<Vec<u8>>,
}

#[derive(Debug, Default)]
struct RecursiveState {
    state: u8,
}

#[derive(Debug, Default)]
struct VerisignState {
    state: u8,
}

/// Per-handler state that the C client keeps in function-level statics.
#[derive(Debug, Default)]
pub struct ReferralTracker {
    apnic: ApnicState,
    recursive: RecursiveState,
    verisign: VerisignState,
}

impl ReferralTracker {
    /// Creates an empty tracker.
    pub fn new() -> Self {
        Self::default()
    }

    /// Starts scanning one response.
    pub fn scan(&mut self, kind: Option<HandlerKind>) -> ReferralScan<'_> {
        ReferralScan {
            tracker: self,
            kind,
            found: None,
        }
    }
}

/// A scan in progress over one server response.
#[derive(Debug)]
pub struct ReferralScan<'a> {
    tracker: &'a mut ReferralTracker,
    kind: Option<HandlerKind>,
    found: Option<Vec<u8>>,
}

impl ReferralScan<'_> {
    /// Feeds one response line to the active handler.
    pub fn feed(&mut self, line: &[u8]) {
        match self.kind {
            Some(HandlerKind::Apnic) => apnic_feed(&mut self.tracker.apnic, line, &mut self.found),
            Some(HandlerKind::Arin) => arin_feed(line, &mut self.found),
            Some(HandlerKind::Iana) => iana_feed(line, &mut self.found),
            Some(HandlerKind::Verisign) => {
                verisign_feed(&mut self.tracker.verisign, line, &mut self.found);
            }
            Some(HandlerKind::Recursive) => {
                recursive_feed(&mut self.tracker.recursive, line, &mut self.found);
            }
            None => {}
        }
    }

    /// Returns the referral unless it points back at the same server.
    pub fn finish(self, server: &[u8]) -> Option<Vec<u8>> {
        match self.found {
            Some(found) if found != server => Some(found),
            _ => None,
        }
    }
}

fn trim_start_spaces_tabs(mut line: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = line.split_first() {
        if first == b' ' || first == b'\t' {
            line = rest;
        } else {
            break;
        }
    }
    line
}

fn trim_start_spaces(mut line: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = line.split_first() {
        if first == b' ' {
            line = rest;
        } else {
            break;
        }
    }
    line
}

fn apnic_feed(state: &mut ApnicState, line: &[u8], found: &mut Option<Vec<u8>>) {
    if state.state == 4 {
        return;
    }

    if state.state <= 2 {
        if let Some(rest) = line.strip_prefix(b"descr:") {
            let value = trim_start_spaces_tabs(rest);
            if let Some(name) = value.strip_prefix(b"Transferred to the ") {
                let name = name
                    .split(|&byte| byte == b' ')
                    .next()
                    .unwrap_or(name)
                    .to_vec();
                state.rir_name = Some(name);
                state.state = if state.state == 0 { 1 } else { 3 };
            }
        } else if let Some(rest) = line.strip_prefix(b"mnt-by:") {
            if trim_start_spaces_tabs(rest) == b"APNIC-STUB" {
                state.state = if state.state == 0 { 2 } else { 3 };
            }
        } else if line.is_empty() {
            if state.state == 1 {
                state.rir_name = None;
            }
            state.state = 0;
        }
        return;
    }

    if state.state == 3 && line.is_empty() {
        state.state = 4;
        if let Some(name) = state.rir_name.take() {
            let server = match name.as_slice() {
                b"AFRINIC" => Some("whois.afrinic.net"),
                b"ARIN" => Some("whois.arin.net"),
                b"LACNIC" => Some("whois.lacnic.net"),
                b"RIPE" => Some("whois.ripe.net"),
                _ => None,
            };
            if let Some(server) = server {
                *found = Some(server.as_bytes().to_vec());
            }
        }
    }
}

fn arin_feed(line: &[u8], found: &mut Option<Vec<u8>>) {
    if !line.starts_with(b"ReferralServer:") {
        return;
    }
    *found = None;

    let value = if let Some(pos) = find_subslice(line, b"rwhois://") {
        &line[pos + 9..]
    } else if let Some(pos) = find_subslice(line, b"whois://") {
        &line[pos + 8..]
    } else if line.len() > 17 {
        &line[17..]
    } else {
        &[][..]
    };

    let value = value
        .split(|&byte| byte == b'/')
        .next()
        .unwrap_or(value)
        .to_vec();
    *found = Some(value);
}

fn iana_feed(line: &[u8], found: &mut Option<Vec<u8>>) {
    if found.is_some() {
        return;
    }
    if let Some(rest) = line.strip_prefix(b"refer:") {
        *found = Some(trim_start_spaces_tabs(rest).to_vec());
    }
}

fn recursive_feed(state: &mut RecursiveState, line: &[u8], found: &mut Option<Vec<u8>>) {
    if found.is_some() {
        return;
    }
    if state.state == 0 && line.starts_with(b"Domain Name:") {
        state.state = 1;
    } else if state.state == 1 && line.starts_with(b"Domain Name:") {
        state.state = 2;
    } else if state.state == 1 {
        if let Some(rest) = line.strip_prefix(b"Registrar WHOIS Server:") {
            *found = Some(trim_start_spaces(rest).to_vec());
            state.state = 2;
        }
    }
}

fn verisign_feed(state: &mut VerisignState, line: &[u8], found: &mut Option<Vec<u8>>) {
    if found.is_some() {
        return;
    }
    if state.state == 0 && line.starts_with(b"   Domain Name:") {
        state.state = 1;
    } else if state.state == 0 && line.starts_with(b"   Server Name:") {
        *found = Some(Vec::new());
        state.state = 2;
    } else if state.state == 1 {
        if let Some(rest) = line.strip_prefix(b"   Registrar WHOIS Server:") {
            *found = Some(trim_start_spaces(rest).to_vec());
            state.state = 2;
        }
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}
