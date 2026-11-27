// SPDX-License-Identifier: GPL-2.0-or-later
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    generate_version(&out_dir);
    generate_catalogs(&out_dir);
    detect_system_libs();

    let config_file = env::var("CONFIG_FILE").unwrap_or_else(|_| "/etc/whois.conf".to_string());
    println!("cargo:rustc-env=CONFIG_FILE={config_file}");
    println!("cargo:rerun-if-env-changed=CONFIG_FILE");
    println!("cargo:rerun-if-changed=data/debian-changelog");
    println!("cargo:rerun-if-changed=po");
    println!("cargo:rerun-if-changed=build.rs");
}

fn generate_version(out_dir: &Path) {
    let changelog = fs::read_to_string("data/debian-changelog").expect("read data/debian-changelog");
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
            "pub const VERSION: &str = {version:?};\npub const IDSTRING: &str = {:?};\n",
            format!("Md{version}")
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
    for (cfg, package) in [("have_libidn2", "libidn2"), ("have_libxcrypt", "libxcrypt")] {
        println!("cargo:rustc-check-cfg=cfg({cfg})");
        let found = Command::new("pkg-config")
            .args(["--exists", package])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if found {
            println!("cargo:rustc-cfg={cfg}");
        }
    }
}
