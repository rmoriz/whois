// SPDX-License-Identifier: GPL-2.0-or-later
//! Server selection targets and the generated upstream tables.

use crate::whois::tables;

/// What to do for a query, decoded from the upstream control-byte encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerTarget {
    /// A normal whois server (possibly `host:port`).
    Host(&'static str),
    /// Query Verisign's `domain`/`nameserver` interface first.
    Verisign(&'static str),
    /// Follow registrar referrals recursively.
    Recursive(&'static str),
    /// The TLD has no whois server, but a web interface at this URL.
    Web(&'static str),
    /// The TLD has no whois server at all.
    NoServer,
    /// No whois server is known for this kind of object.
    UnknownObject,
    /// Unknown AS number or IP network.
    UnknownAllocation,
    /// IPv6 6to4 address.
    SixToFour,
    /// IPv6 Teredo address.
    Teredo,
    /// IPv4 reverse delegation name.
    InAddrArpa,
    /// IPv6 reverse delegation name.
    Ip6Arpa,
    /// Ask whois.iana.org and follow its referral.
    Iana,
    /// Fall back to `WHOIS_SERVER` or the compiled-in default.
    Default,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CharsetSpec {
    pub name: &'static str,
    pub charset: &'static str,
    pub options: Option<&'static str>,
}

/// Default charset for "new" gTLDs without an explicit server entry.
pub const UTF8_CHARSET: CharsetSpec = CharsetSpec {
    name: "",
    charset: "utf-8",
    options: None,
};

pub fn tld_serv() -> &'static [(&'static str, ServerTarget)] {
    tables::TLD_SERV
}

pub fn ipv4_assign() -> &'static [(u32, u32, ServerTarget)] {
    tables::IPV4_ASSIGN
}

pub fn ipv6_assign() -> &'static [(u32, u8, ServerTarget)] {
    tables::IPV6_ASSIGN
}

pub fn asn_assign() -> &'static [(u32, u32, ServerTarget)] {
    tables::ASN_ASSIGN
}

pub fn new_gtlds() -> &'static [&'static str] {
    tables::NEW_GTLDS
}

pub fn new_gtld_host(tld: &str) -> Option<&'static str> {
    tables::NEW_GTLD_HOSTS
        .iter()
        .find(|(name, _)| *name == tld)
        .map(|(_, host)| *host)
}

pub fn nic_handles_pre() -> &'static [(&'static str, &'static str)] {
    tables::NIC_HANDLES_PRE
}

pub fn nic_handles_post() -> &'static [(&'static str, &'static str)] {
    tables::NIC_HANDLES_POST
}

pub fn rdap_bootstrap() -> &'static [(&'static str, &'static str)] {
    tables::RDAP_BOOTSTRAP
}

pub fn rdap_defaults() -> &'static [(&'static str, &'static str)] {
    tables::RDAP_DEFAULTS
}

pub fn servers_charset() -> &'static [CharsetSpec] {
    tables::SERVERS_CHARSET
}
