// SPDX-License-Identifier: GPL-2.0-or-later
//! `whois` client modules.
pub mod cli;
pub mod config;
pub mod guess;
pub mod hide;
pub mod ipmath;
pub mod net;
pub mod normalize;
pub mod query;
pub mod queryformat;
pub mod rdap;
pub mod recode;
pub mod referral;
pub mod session;
/// Generated lookup tables from `data/` (see `build.rs`).
pub mod tables;
pub mod target;
pub mod text;
