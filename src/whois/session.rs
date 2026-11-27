// SPDX-License-Identifier: GPL-2.0-or-later
//! State shared across a whole `whois` invocation (including recursion).

use crate::whois::cli::Cli;
use crate::whois::referral::ReferralTracker;

#[derive(Debug)]
pub struct Session {
    pub verbose: bool,
    pub no_recursion: bool,
    pub client_tag: String,
    pub hide_enabled: bool,
    pub referral: ReferralTracker,
}

impl Session {
    pub fn new(cli: &Cli) -> Self {
        Self {
            verbose: cli.verbose,
            no_recursion: cli.no_recursion,
            client_tag: cli.client_tag.clone(),
            hide_enabled: cli.hide_discl,
            referral: ReferralTracker::new(),
        }
    }
}
