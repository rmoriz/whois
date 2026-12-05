// SPDX-License-Identifier: GPL-2.0-or-later
//! `mkpasswd` command-line entry point.
fn main() {
    whois::restore_sigpipe();
    whois::i18n::set_locale();
    std::process::exit(whois::mkpasswd::run(std::env::args_os().collect()));
}
