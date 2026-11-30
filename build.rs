// SPDX-License-Identifier: GPL-2.0-or-later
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
            "pub const BASE_VERSION: &str = {version:?};\npub const IDSTRING: &str = {:?};\n",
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
        .filter(|p| p.extension().map(|e| e == "po").unwrap_or(false))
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
                .map(|&byte| byte as char)
                .collect::<String>(),
        };
        let converted = out_dir.join(format!("catalog-{lang}.po"));
        fs::write(&converted, text).expect("write converted catalog");
        let absolute = fs::canonicalize(&converted).expect("canonicalize catalog");
        lines.push_str(&format!(
            "    ({lang:?}, include_str!({:?})),\n",
            absolute.to_str().expect("catalog path")
        ));
    }

    fs::write(
        out_dir.join("catalogs.rs"),
        format!("pub static CATALOGS: &[(&str, &str)] = &[\n{lines}];\n"),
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
            return position as u8;
        }
        assert!(
            self.exprs.len() < usize::from(u8::MAX),
            "more than 255 distinct server targets"
        );
        self.exprs.push(expr);
        (self.exprs.len() - 1) as u8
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

fn write_addr_arrays(out: &mut String, name: &str, rows: &[AddrEntry], servers: usize) {
    writeln!(out, "pub static {name}_NET: &[u32] = &[").unwrap();
    for row in rows {
        writeln!(out, "    {},", row.0).unwrap();
    }
    out.push_str("];\n");

    writeln!(out, "pub static {name}_MASK: &[u8] = &[").unwrap();
    for row in rows {
        writeln!(out, "    {},", row.1).unwrap();
    }
    out.push_str("];\n");

    write_server_column(out, name, rows.iter().map(|row| row.2), servers);
}

fn write_asn_arrays(out: &mut String, rows: &[AsnEntry], servers: usize) {
    for (name, column) in [("ASN_FIRST", 0), ("ASN_LAST", 1)] {
        writeln!(out, "pub static {name}: &[u32] = &[").unwrap();
        for row in rows {
            writeln!(out, "    {},", if column == 0 { row.0 } else { row.1 }).unwrap();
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
    writeln!(out, "pub static {name}_SERVER: &[u8] = &[").unwrap();
    for id in ids {
        assert!((id as usize) < servers);
        writeln!(out, "    {id},").unwrap();
    }
    out.push_str("];\n\n");
}

fn generate_tables(out_dir: &std::path::Path) {
    let mut out = String::new();
    out.push_str("// generated by build.rs from data/*\n\n");

    out.push_str("pub static TLD_SERV: &[(&str, ServerTarget)] = &[\n");
    for line in clean_lines("data/tld_serv_list") {
        let Some((domain, rest)) = line.split_once(char::is_whitespace) else {
            panic!("tld_serv_list: cannot parse {line:?}");
        };
        // The Perl generator captures the name *after* the leading dot, and
        // in_domain() expects a dotless suffix.
        let domain = domain.strip_prefix('.').unwrap_or(domain);
        writeln!(out, "    ({domain:?}, {}),", tld_expr(rest.trim())).unwrap();
    }
    out.push_str("];\n\n");

    // The address tables are the bulk of the binary. Each entry is a network, a
    // prefix length and a server, so a tuple holding the 24-byte ServerTarget
    // enum wastes most of its space: the packed form uses 6 bytes per IPv4
    // entry and 9 per ASN range instead. Entry order is unchanged, which keeps
    // "most specific prefix first, first match wins" intact.
    let mut servers = ServerIds::default();

    let mut ipv4: Vec<AddrEntry> = Vec::new();
    for line in clean_lines("data/ip_del_recovered.h") {
        let Some(open) = line.find('{') else { continue };
        let Some(close) = line[open..].find('}').map(|index| index + open) else {
            panic!("ip_del_recovered.h: cannot parse {line:?}");
        };
        let fields: Vec<&str> = line[open + 1..close].split(',').map(str::trim).collect();
        if fields.len() != 3 {
            panic!("ip_del_recovered.h: cannot parse {line:?}");
        }
        let net = fields[0].trim_end_matches("UL").parse::<u32>().unwrap();
        let mask = fields[1].trim_end_matches("UL").parse::<u32>().unwrap();
        let server = fields[2].trim_matches('"');
        // Only contiguous masks are representable as a prefix length.
        let prefix = mask.leading_ones() as u8;
        assert_eq!(
            prefix_mask(prefix),
            mask,
            "ip_del_recovered.h: non-contiguous mask {mask:#010x} for {net:#010x}"
        );
        ipv4.push((net, prefix, servers.id(server_expr(server))));
    }
    for line in clean_lines("data/ip_del_list") {
        let (network, server) = line.split_once(char::is_whitespace).unwrap();
        let (address, prefix) = network.split_once('/').unwrap();
        let octets: Vec<u32> = address
            .split('.')
            .map(|part| part.parse::<u32>().unwrap())
            .collect();
        assert_eq!(octets.len(), 4, "bad IPv4 network {network}");
        let net = (octets[0] << 24) + (octets[1] << 16) + (octets[2] << 8) + octets[3];
        let prefix = prefix.parse::<u8>().unwrap();
        assert!(prefix <= 32, "bad IPv4 prefix in {network}");
        ipv4.push((net, prefix, servers.id(server_expr(server.trim()))));
    }
    write_addr_arrays(&mut out, "IPV4", &ipv4, servers.len());

    let mut ipv6: Vec<AddrEntry> = Vec::new();
    for line in clean_lines("data/ip6_del_list") {
        let (network, server) = line.split_once(char::is_whitespace).unwrap();
        let (address, prefix) = network.split_once("::/").unwrap();
        let (high, low) = address.split_once(':').unwrap();
        let net =
            (u32::from_str_radix(high, 16).unwrap() << 16) + u32::from_str_radix(low, 16).unwrap();
        let prefix = prefix.parse::<u8>().unwrap();
        assert!(prefix <= 32, "bad IPv6 prefix in {network}");
        ipv6.push((net, prefix, servers.id(server_expr(server.trim()))));
    }
    write_addr_arrays(&mut out, "IPV6", &ipv6, servers.len());

    let mut asn: Vec<AsnEntry> = Vec::new();
    let mut previous_last = 0u32;
    for line in clean_lines("data/as_del_list") {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() != 3 {
            panic!("as_del_list: cannot parse {line:?}");
        }
        let first = asn_number(fields[0]);
        let last = asn_number(fields[1]);
        if last < previous_last {
            panic!("as_del_list: ranges are not sorted by upper bound at {line:?}");
        }
        previous_last = last;
        asn.push((first, last, servers.id(server_expr(fields[2]))));
    }
    write_asn_arrays(&mut out, &asn, servers.len());

    out.push_str("/// Distinct server targets of the packed address tables.\n");
    out.push_str("pub static SERVER_TARGETS: &[ServerTarget] = &[\n");
    for expr in servers.exprs() {
        writeln!(out, "    {expr},").unwrap();
    }
    out.push_str("];\n\n");

    let gtlds = clean_lines("data/new_gtlds_list");
    out.push_str("pub static NEW_GTLDS: &[&str] = &[\n");
    for line in &gtlds {
        writeln!(out, "    {line:?},").unwrap();
    }
    out.push_str("];\n\n");

    out.push_str("pub static NEW_GTLD_HOSTS: &[(&str, &str)] = &[\n");
    for line in &gtlds {
        writeln!(out, "    ({line:?}, {:?}),", format!("whois.nic.{line}")).unwrap();
    }
    out.push_str("];\n\n");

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
        writeln!(out, "    ({prefix:?}, {server:?}),").unwrap();
    }
    out.push_str("];\n\n");

    out.push_str("pub static NIC_HANDLES_POST: &[(&str, &str)] = &[\n");
    for line in clean_lines("data/nic_handles_list") {
        let (prefix, server, _) = split3(&line);
        let server = server.unwrap_or_else(|| panic!("nic_handles_list: {line:?}"));
        writeln!(out, "    ({prefix:?}, {server:?}),").unwrap();
    }
    out.push_str("];\n\n");

    out.push_str("pub static RDAP_DEFAULTS: &[(&str, &str)] = &[\n");
    for line in clean_lines("data/rdap_defaults") {
        let (tld, base) = line
            .split_once(char::is_whitespace)
            .unwrap_or_else(|| panic!("rdap_defaults: cannot parse {line:?}"));
        let tld = tld.strip_prefix('.').unwrap_or(tld);
        writeln!(out, "    ({tld:?}, {base:?}),").unwrap();
    }
    out.push_str("];\n\n");

    out.push_str("pub static RDAP_BOOTSTRAP: &[(&str, &str)] = &[\n");
    for line in clean_lines("data/rdap_bootstrap.tsv") {
        let (tld, base) = line
            .split_once(char::is_whitespace)
            .unwrap_or_else(|| panic!("rdap_bootstrap.tsv: cannot parse {line:?}"));
        let tld = tld.strip_prefix('.').unwrap_or(tld);
        writeln!(out, "    ({tld:?}, {base:?}),").unwrap();
    }
    out.push_str("];\n\n");

    out.push_str("pub static SERVERS_CHARSET: &[CharsetSpec] = &[\n");
    for line in clean_lines("data/servers_charset_list") {
        let (name, charset, options) = split3(&line);
        let charset = charset.unwrap_or_else(|| panic!("servers_charset_list: {line:?}"));
        match options {
            Some(options) => writeln!(
                out,
                "    CharsetSpec {{ name: {name:?}, charset: {charset:?}, options: Some({options:?}) }},"
            )
            .unwrap(),
            None => writeln!(
                out,
                "    CharsetSpec {{ name: {name:?}, charset: {charset:?}, options: None }},"
            )
            .unwrap(),
        }
    }
    out.push_str("];\n");

    fs::write(out_dir.join("tables.rs"), out).expect("write tables.rs");
}

fn asn_number(token: &str) -> u32 {
    if let Some((high, low)) = token.split_once('.') {
        (high.parse::<u32>().unwrap() << 16) + low.parse::<u32>().unwrap()
    } else {
        token.parse::<u32>().unwrap()
    }
}
