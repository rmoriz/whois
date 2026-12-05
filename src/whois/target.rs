// SPDX-License-Identifier: GPL-2.0-or-later
//! Server selection targets and the generated upstream tables.

use crate::whois::tables;

/// What to do for a query, decoded from the upstream control-byte encoding.
#[expect(
    clippy::exhaustive_enums,
    reason = "the variants mirror the C control-byte encoding and are matched exhaustively by the port and its integration tests"
)]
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

/// Charset conversion for one server, from `data/servers_charset_list`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CharsetSpec {
    /// Server host name the entry applies to.
    pub name: &'static str,
    /// Output charset passed to `iconv_open`.
    pub charset: &'static str,
    /// Extra iconv flags, for example `//TRANSLIT`.
    pub options: Option<&'static str>,
}

/// Default charset for "new" gTLDs without an explicit server entry.
pub const UTF8_CHARSET: CharsetSpec = CharsetSpec {
    name: "",
    charset: "utf-8",
    options: None,
};

/// The generated TLD/suffix table, in upstream order.
pub fn tld_serv() -> &'static [(&'static str, ServerTarget)] {
    tables::TLD_SERV
}

/// Mask matching a prefix length, as stored in the packed address tables.
///
/// The generated tables keep a prefix length instead of a mask, which costs one
/// byte per entry rather than four.
#[expect(
    clippy::as_conversions,
    reason = "u32::from is not const-callable on the 1.85 MSRV"
)]
pub const fn prefix_mask(prefix: u8) -> u32 {
    match prefix {
        0 => 0,
        _ => !0u32 << (32 - prefix as u32),
    }
}

#[inline]
fn server_target(id: u8) -> ServerTarget {
    tables::SERVER_TARGETS[usize::from(id)]
}

/// `(network, prefix length, target)` in upstream order: most specific prefix
/// first, so the first match wins.
pub fn ipv4_assign() -> impl Iterator<Item = (u32, u8, ServerTarget)> + 'static {
    let (nets, masks, servers) = (tables::IPV4_NET, tables::IPV4_MASK, tables::IPV4_SERVER);
    (0..nets.len()).map(move |index| (nets[index], masks[index], server_target(servers[index])))
}

/// IPv6 `(network, prefix length, target)` entries, same order semantics.
pub fn ipv6_assign() -> impl Iterator<Item = (u32, u8, ServerTarget)> + 'static {
    let (nets, masks, servers) = (tables::IPV6_NET, tables::IPV6_MASK, tables::IPV6_SERVER);
    (0..nets.len()).map(move |index| (nets[index], masks[index], server_target(servers[index])))
}

/// `(first, last, target)` AS number ranges, sorted by upper bound.
pub fn asn_assign() -> impl Iterator<Item = (u32, u32, ServerTarget)> + 'static {
    let (first, last, servers) = (tables::ASN_FIRST, tables::ASN_LAST, tables::ASN_SERVER);
    (0..first.len()).map(move |index| (first[index], last[index], server_target(servers[index])))
}

/// The upstream list of new gTLDs.
pub fn new_gtlds() -> &'static [&'static str] {
    tables::NEW_GTLDS
}

/// The whois host for a new gTLD.
pub fn new_gtld_host(tld: &str) -> Option<&'static str> {
    tables::NEW_GTLD_HOSTS
        .iter()
        .find(|(name, _)| *name == tld)
        .map(|(_, host)| *host)
}

/// NIC handle prefixes that are looked up before the TLD table.
pub fn nic_handles_pre() -> &'static [(&'static str, &'static str)] {
    tables::NIC_HANDLES_PRE
}

/// NIC handle suffixes checked after the TLD table.
pub fn nic_handles_post() -> &'static [(&'static str, &'static str)] {
    tables::NIC_HANDLES_POST
}

/// The embedded IANA RDAP bootstrap, ordered by suffix length.
pub fn rdap_bootstrap() -> &'static [(&'static str, &'static str)] {
    tables::RDAP_BOOTSTRAP
}

/// TLDs with a project-maintained RDAP base URL.
pub fn rdap_defaults() -> &'static [(&'static str, &'static str)] {
    tables::RDAP_DEFAULTS
}

/// Per-server charset conversions.
pub fn servers_charset() -> &'static [CharsetSpec] {
    tables::SERVERS_CHARSET
}
