// SPDX-License-Identifier: GPL-2.0-or-later
//! Build script: generates the lookup tables, catalogs and version string
//! that the crate embeds, and detects the optional system libraries.
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    generate_version(&out_dir);
    generate_catalogs(&out_dir);
    detect_system_libs();
    generate_tables(&out_dir);

    let config_file = env::var("CONFIG_FILE").unwrap_or_else(|_| "/etc/whois.conf".to_string());
    println!("cargo:rustc-env=CONFIG_FILE={config_file}");
    println!("cargo:rerun-if-env-changed=CONFIG_FILE");
    println!("cargo:rerun-if-changed=data/debian-changelog");
    println!("cargo:rerun-if-changed=po");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=data");
}

fn generate_version(out_dir: &Path) {
    let changelog =
        fs::read_to_string("data/debian-changelog").expect("read data/debian-changelog");
    let first = changelog.lines().next().expect("empty changelog");
    let open = first.find('(').expect("changelog: missing '('") + 1;
    let close = first[open..].find(')').expect("changelog: missing ')'") + open;
    let version = clean_version(&first[open..close]);

    let mut parsed = version.split('.');
    let major = parsed.next().and_then(|s| s.parse::<u32>().ok());
    let minor = parsed.next().and_then(|s| s.parse::<u32>().ok());
    assert!(
        major.is_some() && minor.is_some(),
        "invalid version number in changelog: {version:?}"
    );

    fs::write(
        out_dir.join("version.rs"),
        format!(
            "/// Upstream whois version this port follows.\n\
             pub const BASE_VERSION: &str = {version:?};\n\
             /// Client tag announced to the RIPE server.\n\
             pub const IDSTRING: &str = {:?};\n",
            format!(
                "rmoriz/{}",
                env::var("CARGO_PKG_VERSION").expect("CARGO_PKG_VERSION")
            )
        ),
    )
    .expect("write version.rs");
}

fn clean_version(raw: &str) -> String {
    let mut version = raw.trim().to_string();
    for marker in ['~', '+'] {
        if let Some(pos) = version.find(marker) {
            version.truncate(pos);
        }
    }
    for marker in ["build", "ubuntu"] {
        if let Some(pos) = version.find(marker) {
            let (head, tail) = version.split_at(pos);
            if tail[marker.len()..].bytes().all(|b| b.is_ascii_digit()) {
                version = head.to_string();
            }
        }
    }
    version
}

fn generate_catalogs(out_dir: &Path) {
    let mut files: Vec<PathBuf> = fs::read_dir("po")
        .expect("read po/")
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "po"))
        .collect();
    files.sort();

    let mut lines = String::new();
    for path in files {
        let lang = path
            .file_stem()
            .and_then(|s| s.to_str())
            .expect("catalog language");
        let raw = fs::read(&path).expect("read catalog");
        // The upstream eu.po is ISO-8859-1. Convert to UTF-8 so the catalog
        // can be embedded with include_str!; msgfmt would do the same for the
        // installed .mo file.
        let text = match String::from_utf8(raw) {
            Ok(text) => text,
            Err(err) => err
                .into_bytes()
                .iter()
                .map(|&byte| char::from(byte))
                .collect::<String>(),
        };
        let converted = out_dir.join(format!("catalog-{lang}.po"));
        fs::write(&converted, text).expect("write converted catalog");
        let absolute = fs::canonicalize(&converted).expect("canonicalize catalog");
        writeln!(
            lines,
            "    ({lang:?}, include_str!({:?})),",
            absolute.to_str().expect("catalog path")
        )
        .expect("write catalogs.rs");
    }

    fs::write(
        out_dir.join("catalogs.rs"),
        format!(
            "/// Embedded gettext catalogs as (language, catalog) pairs.\n\
             pub static CATALOGS: &[(&str, &str)] = &[\n{lines}];\n"
        ),
    )
    .expect("write catalogs.rs");
}

fn detect_system_libs() {
    println!("cargo:rerun-if-env-changed=WHOIS_STATIC_SYSTEM_LIBS");
    let static_libs = static_link_requested();
    for (cfg, package) in [("have_libidn2", "libidn2"), ("have_libxcrypt", "libxcrypt")] {
        println!("cargo:rustc-check-cfg=cfg({cfg})");
        println!("cargo:rustc-check-cfg=cfg(libxcrypt_sm3)");
        println!("cargo:rustc-check-cfg=cfg(libxcrypt_gost)");
        let output = Command::new("pkg-config")
            .args(["--libs", package])
            .output();
        let Ok(output) = output else { continue };
        if !output.status.success() {
            continue;
        }
        println!("cargo:rustc-cfg={cfg}");
        if cfg == "have_libxcrypt" {
            if let Ok(version) = Command::new("pkg-config")
                .args(["--modversion", package])
                .output()
            {
                let version = String::from_utf8_lossy(&version.stdout);
                let mut parts = version.trim().split('.');
                let major = parts.next().and_then(|p| p.parse::<u32>().ok());
                let minor = parts.next().and_then(|p| p.parse::<u32>().ok());
                if let (Some(major), Some(minor)) = (major, minor) {
                    if (major, minor) >= (4, 4) {
                        println!("cargo:rustc-cfg=libxcrypt_gost");
                    }
                    if (major, minor) >= (4, 5) {
                        println!("cargo:rustc-cfg=libxcrypt_sm3");
                    }
                }
            }
        }
        if static_libs && cfg == "have_libidn2" && link_static_libidn2() {
            continue;
        }
        for token in String::from_utf8_lossy(&output.stdout).split_whitespace() {
            if let Some(lib) = token.strip_prefix("-l") {
                println!("cargo:rustc-link-lib={lib}");
            } else if let Some(path) = token.strip_prefix("-L") {
                println!("cargo:rustc-link-search=native={path}");
            }
        }
    }
}

/// `WHOIS_STATIC_SYSTEM_LIBS=1` asks for self-contained binaries: the release
/// build links libidn2 and libunistring statically so the macOS tarball does
/// not depend on a Homebrew installation. `libiconv` stays the system library.
fn static_link_requested() -> bool {
    match std::env::var("WHOIS_STATIC_SYSTEM_LIBS") {
        Ok(value) => !value.is_empty() && value != "0",
        Err(_) => false,
    }
}

fn link_static_libidn2() -> bool {
    let Some(libdir) = pkg_config_output(&["--variable=libdir", "libidn2"]) else {
        return false;
    };
    let libdir = Path::new(&libdir);
    if !libdir.join("libidn2.a").is_file() {
        return false;
    }
    let Some(unistring) = find_unistring_libdir(libdir) else {
        return false;
    };
    println!("cargo:rustc-link-search=native={}", libdir.display());
    println!("cargo:rustc-link-search=native={}", unistring.display());
    println!("cargo:rustc-link-lib=static=idn2");
    println!("cargo:rustc-link-lib=static=unistring");
    // glibc and musl keep iconv in libc; macOS and OpenBSD need libiconv.
    // Check the target, not the build host, so cross builds stay correct.
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "macos" || target_os == "openbsd" {
        println!("cargo:rustc-link-lib=iconv");
    }
    true
}

fn pkg_config_output(args: &[&str]) -> Option<String> {
    let output = Command::new("pkg-config").args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let value = String::from_utf8_lossy(&output.stdout);
    let value = value.trim();
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

/// Homebrew ships `libunistring.a` in its own keg without a `.pc` file, so it
/// is looked up next to the libidn2 keg and in the usual Homebrew prefixes.
fn find_unistring_libdir(idn2_libdir: &Path) -> Option<PathBuf> {
    let mut candidates = vec![idn2_libdir.to_path_buf()];
    if let Some(prefix) = idn2_libdir
        .to_str()
        .and_then(|path| path.split_once("/Cellar/"))
        .map(|(prefix, _)| prefix)
    {
        candidates.push(Path::new(prefix).join("opt/libunistring/lib"));
    }
    candidates.push(Path::new("/opt/homebrew/opt/libunistring/lib").to_path_buf());
    candidates.push(Path::new("/usr/local/opt/libunistring/lib").to_path_buf());
    candidates
        .into_iter()
        .find(|dir| dir.join("libunistring.a").is_file())
}

// ---------------------------------------------------------------------------
// Server tables
// ---------------------------------------------------------------------------

/// Rust expression for a server shorthand from the upstream lists.
fn server_expr(token: &str) -> String {
    match token {
        "UNKNOWN" => "ServerTarget::UnknownObject".to_string(),
        "UNALLOCATED" => "ServerTarget::UnknownAllocation".to_string(),
        "6to4" => "ServerTarget::SixToFour".to_string(),
        "teredo" => "ServerTarget::Teredo".to_string(),
        other if other.contains('.') => format!("ServerTarget::Host({other:?})"),
        other => format!("ServerTarget::Host({:?})", format!("whois.{other}.net")),
    }
}

fn clean_lines(path: &str) -> Vec<String> {
    let text = fs::read_to_string(path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    text.lines()
        .filter_map(|line| {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                None
            } else {
                Some(line.to_string())
            }
        })
        .collect()
}

fn split3(line: &str) -> (&str, Option<&str>, Option<&str>) {
    let first_end = line.find(char::is_whitespace).unwrap_or(line.len());
    let first = &line[..first_end];
    let rest = line[first_end..].trim_start();
    if rest.is_empty() {
        return (first, None, None);
    }
    let second_end = rest.find(char::is_whitespace).unwrap_or(rest.len());
    let second = &rest[..second_end];
    let third = rest[second_end..].trim();
    if third.is_empty() {
        (first, Some(second), None)
    } else {
        (first, Some(second), Some(third))
    }
}

fn tld_expr(rest: &str) -> String {
    let rest = rest.trim();
    if let Some(url) = rest
        .strip_prefix("WEB ")
        .or_else(|| rest.strip_prefix("W "))
    {
        return format!("ServerTarget::Web({:?})", url.trim());
    }
    if let Some(host) = rest.strip_prefix("VERISIGN ") {
        return format!("ServerTarget::Verisign({:?})", host.trim());
    }
    if let Some(host) = rest.strip_prefix("RECURSIVE ") {
        return format!("ServerTarget::Recursive({:?})", host.trim());
    }
    match rest {
        "NONE" => return "ServerTarget::NoServer".to_string(),
        "ARPA" => return "ServerTarget::InAddrArpa".to_string(),
        "IP6" => return "ServerTarget::Ip6Arpa".to_string(),
        _ => {}
    }
    if rest == "whois.flexireg.net" || rest == "whois.nixiregistry.in" {
        return format!("ServerTarget::Recursive({rest:?})");
    }
    format!("ServerTarget::Host({rest:?})")
}

/// Deduplicated server targets of the packed address tables: a one-byte index
/// replaces the 24-byte `ServerTarget` in every entry.
#[derive(Default)]
struct ServerIds {
    exprs: Vec<String>,
}

impl ServerIds {
    fn id(&mut self, expr: String) -> u8 {
        if let Some(position) = self.exprs.iter().position(|existing| *existing == expr) {
            return u8::try_from(position).expect("server table index fits in u8");
        }
        assert!(
            self.exprs.len() < usize::from(u8::MAX),
            "more than 255 distinct server targets"
        );
        self.exprs.push(expr);
        u8::try_from(self.exprs.len() - 1).expect("server table index fits in u8")
    }

    fn len(&self) -> usize {
        self.exprs.len()
    }

    fn exprs(&self) -> &[String] {
        &self.exprs
    }
}

/// Net, prefix length, server index.
type AddrEntry = (u32, u8, u8);

/// First AS number, last AS number, server index.
type AsnEntry = (u32, u32, u8);

/// Mask matching a prefix length, the same arithmetic the client uses.
fn prefix_mask(prefix: u8) -> u32 {
    match prefix {
        0 => 0,
        _ => !0u32 << (32 - u32::from(prefix)),
    }
}

/// Formats a decimal literal with `_` separators, as clippy's
/// `unreadable_literal` expects in the generated table.
fn decimal(value: u32) -> String {
    let digits = value.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index) % 3 == 0 {
            out.push('_');
        }
        out.push(digit);
    }
    out
}

fn write_addr_arrays(out: &mut String, name: &str, rows: &[AddrEntry], servers: usize) {
    writeln!(
        out,
        "/// Network addresses of the {name} table, most specific first.\n\
         pub static {name}_NET: &[u32] = &["
    )
    .expect("write tables.rs");
    for row in rows {
        writeln!(out, "    {},", decimal(row.0)).expect("write tables.rs");
    }
    out.push_str("];\n");

    writeln!(
        out,
        "/// Prefix lengths matching `{name}_NET`.\n\
         pub static {name}_MASK: &[u8] = &["
    )
    .expect("write tables.rs");
    for row in rows {
        writeln!(out, "    {},", row.1).expect("write tables.rs");
    }
    out.push_str("];\n");

    write_server_column(out, name, rows.iter().map(|row| row.2), servers);
}

fn write_asn_arrays(out: &mut String, rows: &[AsnEntry], servers: usize) {
    for (name, column) in [("ASN_FIRST", 0), ("ASN_LAST", 1)] {
        writeln!(
            out,
            "/// `{name}` bounds of each ASN range.\npub static {name}: &[u32] = &["
        )
        .expect("write tables.rs");
        for row in rows {
            let value = if column == 0 { row.0 } else { row.1 };
            writeln!(out, "    {},", decimal(value)).expect("write tables.rs");
        }
        out.push_str("];\n");
    }

    write_server_column(out, "ASN", rows.iter().map(|row| row.2), servers);
}

fn write_server_column(
    out: &mut String,
    name: &str,
    ids: impl Iterator<Item = u8>,
    servers: usize,
) {
    writeln!(
        out,
        "/// Server index into `SERVER_TARGETS` for each {name} entry.\n\
         pub static {name}_SERVER: &[u8] = &["
    )
    .expect("write tables.rs");
    for id in ids {
        assert!(
            usize::from(id) < servers,
            "server index {id} outside the {servers} known targets"
        );
        writeln!(out, "    {id},").expect("write tables.rs");
    }
    out.push_str("];\n\n");
}

fn generate_tables(out_dir: &Path) {
    let mut out = String::new();
    out.push_str("// generated by build.rs from data/*\n\n");

    out.push_str(
        "/// TLD and suffix lookup, ordered as in `data/tld_serv_list`.\n\
         pub static TLD_SERV: &[(&str, ServerTarget)] = &[\n",
    );
    for line in clean_lines("data/tld_serv_list") {
        let Some((domain, rest)) = line.split_once(char::is_whitespace) else {
            panic!("tld_serv_list: cannot parse {line:?}");
        };
        // The Perl generator captures the name *after* the leading dot, and
        // in_domain() expects a dotless suffix.
        let domain = domain.strip_prefix('.').unwrap_or(domain);
        writeln!(out, "    ({domain:?}, {}),", tld_expr(rest.trim())).expect("write tables.rs");
    }
    out.push_str("];\n\n");

    // The address tables are the bulk of the binary. Each entry is a network, a
    // prefix length and a server, so a tuple holding the 24-byte ServerTarget
    // enum wastes most of its space: the packed form uses 6 bytes per IPv4
    // entry and 9 per ASN range instead. Entry order is unchanged, which keeps
    // "most specific prefix first, first match wins" intact.
    let mut servers = ServerIds::default();

    let ipv4 = parse_ipv4(&mut servers);
    write_addr_arrays(&mut out, "IPV4", &ipv4, servers.len());

    let ipv6 = parse_ipv6(&mut servers);
    write_addr_arrays(&mut out, "IPV6", &ipv6, servers.len());

    let asn = parse_asn(&mut servers);
    write_asn_arrays(&mut out, &asn, servers.len());

    write_server_targets(&mut out, &servers);
    write_gtlds(&mut out);
    write_nic_handles(&mut out);
    write_rdap_tables(&mut out);
    write_charset_table(&mut out);

    fs::write(out_dir.join("tables.rs"), out).expect("write tables.rs");
}

/// Parses the recovered and generated IPv4 deletion lists.
fn parse_ipv4(servers: &mut ServerIds) -> Vec<AddrEntry> {
    let mut rows: Vec<AddrEntry> = Vec::new();
    for line in clean_lines("data/ip_del_recovered.h") {
        let Some(open) = line.find('{') else { continue };
        let Some(close) = line[open..].find('}').map(|index| index + open) else {
            panic!("ip_del_recovered.h: cannot parse {line:?}");
        };
        let fields: Vec<&str> = line[open + 1..close].split(',').map(str::trim).collect();
        assert!(
            fields.len() == 3,
            "ip_del_recovered.h: cannot parse {line:?}"
        );
        let net = fields[0]
            .trim_end_matches("UL")
            .parse::<u32>()
            .expect("ip_del_recovered.h: network address");
        let mask = fields[1]
            .trim_end_matches("UL")
            .parse::<u32>()
            .expect("ip_del_recovered.h: netmask");
        let server = fields[2].trim_matches('"');
        // Only contiguous masks are representable as a prefix length.
        let prefix = u8::try_from(mask.leading_ones()).expect("prefix length fits in u8");
        assert_eq!(
            prefix_mask(prefix),
            mask,
            "ip_del_recovered.h: non-contiguous mask {mask:#010x} for {net:#010x}"
        );
        rows.push((net, prefix, servers.id(server_expr(server))));
    }
    for line in clean_lines("data/ip_del_list") {
        let (network, server) = line
            .split_once(char::is_whitespace)
            .expect("ip_del_list: missing server");
        let (address, prefix) = network
            .split_once('/')
            .expect("ip_del_list: missing prefix");
        let octets: Vec<u32> = address
            .split('.')
            .map(|part| part.parse::<u32>().expect("ip_del_list: octet"))
            .collect();
        assert_eq!(octets.len(), 4, "bad IPv4 network {network}");
        let net = (octets[0] << 24) + (octets[1] << 16) + (octets[2] << 8) + octets[3];
        let prefix = prefix.parse::<u8>().expect("ip_del_list: prefix length");
        assert!(prefix <= 32, "bad IPv4 prefix in {network}");
        rows.push((net, prefix, servers.id(server_expr(server.trim()))));
    }
    rows
}

/// Parses the IPv6 deletion list into the first 32 bits the client compares.
fn parse_ipv6(servers: &mut ServerIds) -> Vec<AddrEntry> {
    let mut rows: Vec<AddrEntry> = Vec::new();
    for line in clean_lines("data/ip6_del_list") {
        let (network, server) = line
            .split_once(char::is_whitespace)
            .expect("ip6_del_list: missing server");
        let (address, prefix) = network
            .split_once("::/")
            .expect("ip6_del_list: missing ::/prefix");
        let (high, low) = address
            .split_once(':')
            .expect("ip6_del_list: missing high word");
        let net = (u32::from_str_radix(high, 16).expect("ip6_del_list: high word") << 16)
            + u32::from_str_radix(low, 16).expect("ip6_del_list: low word");
        let prefix = prefix.parse::<u8>().expect("ip6_del_list: prefix length");
        assert!(prefix <= 32, "bad IPv6 prefix in {network}");
        rows.push((net, prefix, servers.id(server_expr(server.trim()))));
    }
    rows
}

/// Parses the ASN deletion list.
fn parse_asn(servers: &mut ServerIds) -> Vec<AsnEntry> {
    let mut rows: Vec<AsnEntry> = Vec::new();
    let mut previous_last = 0u32;
    for line in clean_lines("data/as_del_list") {
        let fields: Vec<&str> = line.split_whitespace().collect();
        assert!(fields.len() == 3, "as_del_list: cannot parse {line:?}");
        let first = asn_number(fields[0]);
        let last = asn_number(fields[1]);
        assert!(
            last >= previous_last,
            "as_del_list: ranges are not sorted by upper bound at {line:?}"
        );
        previous_last = last;
        rows.push((first, last, servers.id(server_expr(fields[2]))));
    }
    rows
}

fn write_server_targets(out: &mut String, servers: &ServerIds) {
    out.push_str("/// Distinct server targets of the packed address tables.\n");
    out.push_str("pub static SERVER_TARGETS: &[ServerTarget] = &[\n");
    for expr in servers.exprs() {
        writeln!(out, "    {expr},").expect("write tables.rs");
    }
    out.push_str("];\n\n");
}

fn write_gtlds(out: &mut String) {
    let gtlds = clean_lines("data/new_gtlds_list");
    out.push_str("/// Generic TLDs handled by the new-gTLD server list.\n");
    out.push_str("pub static NEW_GTLDS: &[&str] = &[\n");
    for line in &gtlds {
        writeln!(out, "    {line:?},").expect("write tables.rs");
    }
    out.push_str("];\n\n");

    out.push_str("/// Whois host for each new gTLD.\n");
    out.push_str("pub static NEW_GTLD_HOSTS: &[(&str, &str)] = &[\n");
    for line in &gtlds {
        writeln!(out, "    ({line:?}, {:?}),", format!("whois.nic.{line}"))
            .expect("write tables.rs");
    }
    out.push_str("];\n\n");
}

fn write_nic_handles(out: &mut String) {
    out.push_str("/// NIC handle prefixes that pick a server regardless of the TLD.\n");
    out.push_str("pub static NIC_HANDLES_PRE: &[(&str, &str)] = &[\n");
    for (prefix, server) in [
        ("net-", "whois.arin.net"),
        ("netblk-", "whois.arin.net"),
        ("poem-", "whois.ripe.net"),
        ("form-", "whois.ripe.net"),
        ("pgpkey-", "whois.ripe.net"),
        ("denic-", "whois.denic.de"),
        ("as-", "whois.ripe.net"),
        ("rs-", "whois.ripe.net"),
        ("rtrs-", "whois.ripe.net"),
        ("fltr-", "whois.ripe.net"),
        ("prng-", "whois.ripe.net"),
    ] {
        writeln!(out, "    ({prefix:?}, {server:?}),").expect("write tables.rs");
    }
    out.push_str("];\n\n");

    out.push_str("/// NIC handle prefixes from `data/nic_handles_list`.\n");
    out.push_str("pub static NIC_HANDLES_POST: &[(&str, &str)] = &[\n");
    for line in clean_lines("data/nic_handles_list") {
        let (prefix, server, _) = split3(&line);
        let server = server.unwrap_or_else(|| panic!("nic_handles_list: {line:?}"));
        writeln!(out, "    ({prefix:?}, {server:?}),").expect("write tables.rs");
    }
    out.push_str("];\n\n");
}

fn write_rdap_tables(out: &mut String) {
    out.push_str("/// RDAP base URLs for TLDs the project maps explicitly.\n");
    out.push_str("pub static RDAP_DEFAULTS: &[(&str, &str)] = &[\n");
    for line in clean_lines("data/rdap_defaults") {
        let (tld, base) = line
            .split_once(char::is_whitespace)
            .unwrap_or_else(|| panic!("rdap_defaults: cannot parse {line:?}"));
        let tld = tld.strip_prefix('.').unwrap_or(tld);
        writeln!(out, "    ({tld:?}, {base:?}),").expect("write tables.rs");
    }
    out.push_str("];\n\n");

    out.push_str("/// IANA RDAP bootstrap entries, ordered by suffix length.\n");
    out.push_str("pub static RDAP_BOOTSTRAP: &[(&str, &str)] = &[\n");
    for line in clean_lines("data/rdap_bootstrap.tsv") {
        let (tld, base) = line
            .split_once(char::is_whitespace)
            .unwrap_or_else(|| panic!("rdap_bootstrap.tsv: cannot parse {line:?}"));
        let tld = tld.strip_prefix('.').unwrap_or(tld);
        writeln!(out, "    ({tld:?}, {base:?}),").expect("write tables.rs");
    }
    out.push_str("];\n\n");
}

fn write_charset_table(out: &mut String) {
    out.push_str("/// Per-server charset conversions and their iconv options.\n");
    out.push_str("pub static SERVERS_CHARSET: &[CharsetSpec] = &[\n");
    for line in clean_lines("data/servers_charset_list") {
        let (name, charset, options) = split3(&line);
        let charset = charset.unwrap_or_else(|| panic!("servers_charset_list: {line:?}"));
        let options = match options {
            Some(options) => format!("Some({options:?})"),
            None => "None".to_string(),
        };
        writeln!(
            out,
            "    CharsetSpec {{ name: {name:?}, charset: {charset:?}, options: {options} }},"
        )
        .expect("write tables.rs");
    }
    out.push_str("];\n");
}

fn asn_number(token: &str) -> u32 {
    if let Some((high, low)) = token.split_once('.') {
        (high.parse::<u32>().expect("ASN high word") << 16)
            + low.parse::<u32>().expect("ASN low word")
    } else {
        token.parse::<u32>().expect("AS number")
    }
}
