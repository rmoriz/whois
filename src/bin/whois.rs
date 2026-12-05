// SPDX-License-Identifier: GPL-2.0-or-later
//! `whois` command-line entry point.
fn main() {
    whois::restore_sigpipe();
    std::process::exit(whois::whois::query::run_from_env());
}
