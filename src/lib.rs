// SPDX-License-Identifier: GPL-2.0-or-later
pub mod crypt;
pub mod idn;
pub mod mkpasswd;
pub mod whois;
pub mod error;
pub mod getopt;
pub mod i18n;
pub mod printf;

include!(concat!(env!("OUT_DIR"), "/version.rs"));
