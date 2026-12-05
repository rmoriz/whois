// SPDX-License-Identifier: GPL-2.0-or-later
//! State shared across a whole `whois` invocation (including recursion).

use crate::whois::cli::Cli;
use crate::whois::referral::ReferralTracker;

/// State shared across a whole `whois` invocation (including recursion).
#[derive(Debug)]
pub struct Session {
    /// `-v`: print the server and the query string.
    pub verbose: bool,
    /// `-r`: never follow referrals.
    pub no_recursion: bool,
    /// Client tag announced with `-V`, empty when none was given.
    pub client_tag: Vec<u8>,
    /// `-H`: hide the known disclaimer sections.
    pub hide_enabled: bool,
    /// Port from `-p`; applies to the first (and referral) server like in C.
    pub port: Option<Vec<u8>>,
    /// Referral tracking shared across the recursion.
    pub referral: ReferralTracker,
}

impl Session {
    /// Derives the session state from the parsed command line.
    pub fn new(cli: &Cli) -> Self {
        Self {
            verbose: cli.verbose,
            no_recursion: cli.no_recursion,
            client_tag: cli.client_tag.clone(),
            hide_enabled: cli.hide_discl,
            port: cli.port.clone(),
            referral: ReferralTracker::new(),
        }
    }
}
