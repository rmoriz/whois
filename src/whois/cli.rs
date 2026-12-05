// SPDX-License-Identifier: GPL-2.0-or-later
//! The `whois` command line, ported from `main()` in `whois.c`.

use std::ffi::OsString;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;

use crate::getopt::{self, HasArg, OptDef, ParsedOpt};
use crate::i18n;
use crate::whois::normalize::{self, EmojiFallback};

const RIPEFLAGS: &[u8] = b"abBcdFGKlLmMrRx";
const RIPEFLAGSP: &[u8] = b"gisTtvq";

/// Which query protocol the user asked for.
#[expect(
    clippy::exhaustive_enums,
    reason = "the two protocols are the complete set and are constructed by the parser and tests"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryMode {
    /// Traditional WHOIS, the default when a server is known.
    Whois,
    /// RDAP, opt-in via `--rdap`.
    Rdap,
}

/// The parsed command line.
#[expect(
    clippy::struct_excessive_bools,
    reason = "the fields are independent command-line switches, not a state machine"
)]
#[derive(Debug)]
pub struct Cli {
    /// `-h`/`--host`: explicit server or RDAP base URL.
    pub server: Option<Vec<u8>>,
    /// `-p`/`--port`: explicit port for the first server.
    pub port: Option<Vec<u8>>,
    /// The normalized query string.
    pub query: Vec<u8>,
    /// RIPE flags collected from the short options.
    pub flags: Vec<u8>,
    /// `--no-parse`: leave the query arguments joined instead of normalizing.
    pub nopar: bool,
    /// `--verbose`: explain what is being done.
    pub verbose: bool,
    /// `--no-recursion`: do not follow registry-to-registrar referrals.
    pub no_recursion: bool,
    /// `-H`: hide the known legal disclaimers.
    pub hide_discl: bool,
    /// Client tag announced to RIPE-style servers.
    pub client_tag: Vec<u8>,
    /// Explicit protocol, when `--rdap` or `--whois` was given.
    pub mode: Option<QueryMode>,
    /// `--json`: print the raw RDAP response body.
    pub raw_json: bool,
    /// `--emoji`: allow the Punycode compatibility-emoji fallback.
    pub emoji: bool,
}

/// Converts a short-option byte to the `i32` code `getopt_long` returns.
#[expect(
    clippy::as_conversions,
    reason = "u8 to i32 is infallible, but From is not const-callable on the 1.85 MSRV"
)]
const fn opt_code(code: u8) -> i32 {
    code as i32
}

static LONGOPTS: &[OptDef] = &[
    OptDef {
        name: "version",
        has_arg: HasArg::No,
        val: 1,
    },
    OptDef {
        name: "verbose",
        has_arg: HasArg::No,
        val: 2,
    },
    OptDef {
        name: "help",
        has_arg: HasArg::No,
        val: 3,
    },
    OptDef {
        name: "no-recursion",
        has_arg: HasArg::No,
        val: 4,
    },
    OptDef {
        name: "server",
        has_arg: HasArg::Required,
        val: opt_code(b'h'),
    },
    OptDef {
        name: "host",
        has_arg: HasArg::Required,
        val: opt_code(b'h'),
    },
    OptDef {
        name: "port",
        has_arg: HasArg::Required,
        val: opt_code(b'p'),
    },
    OptDef {
        name: "exact",
        has_arg: HasArg::Required,
        val: opt_code(b'x'),
    },
    OptDef {
        name: "all-more",
        has_arg: HasArg::Required,
        val: opt_code(b'M'),
    },
    OptDef {
        name: "one-more",
        has_arg: HasArg::Required,
        val: opt_code(b'm'),
    },
    OptDef {
        name: "all-less",
        has_arg: HasArg::Required,
        val: opt_code(b'L'),
    },
    OptDef {
        name: "one-less",
        has_arg: HasArg::Required,
        val: opt_code(b'l'),
    },
    OptDef {
        name: "reverse-domain",
        has_arg: HasArg::Required,
        val: opt_code(b'd'),
    },
    OptDef {
        name: "irt",
        has_arg: HasArg::Required,
        val: opt_code(b'c'),
    },
    OptDef {
        name: "abuse-contact",
        has_arg: HasArg::No,
        val: opt_code(b'b'),
    },
    OptDef {
        name: "brief",
        has_arg: HasArg::No,
        val: opt_code(b'F'),
    },
    OptDef {
        name: "primary-keys",
        has_arg: HasArg::No,
        val: opt_code(b'K'),
    },
    OptDef {
        name: "persistent-connection",
        has_arg: HasArg::No,
        val: opt_code(b'k'),
    },
    OptDef {
        name: "no-referenced",
        has_arg: HasArg::No,
        val: opt_code(b'r'),
    },
    OptDef {
        name: "no-filtering",
        has_arg: HasArg::No,
        val: opt_code(b'B'),
    },
    OptDef {
        name: "no-grouping",
        has_arg: HasArg::No,
        val: opt_code(b'G'),
    },
    OptDef {
        name: "select-types",
        has_arg: HasArg::Required,
        val: opt_code(b'T'),
    },
    OptDef {
        name: "all-sources",
        has_arg: HasArg::No,
        val: opt_code(b'a'),
    },
    OptDef {
        name: "sources",
        has_arg: HasArg::Required,
        val: opt_code(b's'),
    },
    OptDef {
        name: "types",
        has_arg: HasArg::No,
        val: 12,
    },
    OptDef {
        name: "ripe-version",
        has_arg: HasArg::No,
        val: 12,
    },
    OptDef {
        name: "list-sources",
        has_arg: HasArg::No,
        val: 12,
    },
    OptDef {
        name: "template",
        has_arg: HasArg::Required,
        val: opt_code(b't'),
    },
    OptDef {
        name: "ripe-verbose",
        has_arg: HasArg::Required,
        val: opt_code(b'v'),
    },
    OptDef {
        name: "list-versions",
        has_arg: HasArg::No,
        val: 10,
    },
    OptDef {
        name: "diff-versions",
        has_arg: HasArg::Required,
        val: 11,
    },
    OptDef {
        name: "show-version",
        has_arg: HasArg::Required,
        val: 11,
    },
    OptDef {
        name: "resource",
        has_arg: HasArg::No,
        val: 10,
    },
    OptDef {
        name: "show-personal",
        has_arg: HasArg::No,
        val: 10,
    },
    OptDef {
        name: "no-personal",
        has_arg: HasArg::No,
        val: 10,
    },
    OptDef {
        name: "show-tag-info",
        has_arg: HasArg::No,
        val: 10,
    },
    OptDef {
        name: "no-tag-info",
        has_arg: HasArg::No,
        val: 10,
    },
    OptDef {
        name: "filter-tag-include",
        has_arg: HasArg::Required,
        val: 11,
    },
    OptDef {
        name: "filter-tag-exclude",
        has_arg: HasArg::Required,
        val: 11,
    },
    OptDef {
        name: "rdap",
        has_arg: HasArg::No,
        val: 20,
    },
    OptDef {
        name: "whois",
        has_arg: HasArg::No,
        val: 21,
    },
    OptDef {
        name: "json",
        has_arg: HasArg::No,
        val: 22,
    },
    OptDef {
        name: "emoji",
        has_arg: HasArg::No,
        val: 23,
    },
];

/// Parses the command line into a [`Cli`].
///
/// # Panics
///
/// Panics when an argument contains a NUL byte, which cannot be passed to the
/// C `getopt_long`.
pub fn parse_from(argv: Vec<OsString>) -> Cli {
    let argv = getopt::merge_args(std::env::var_os("WHOIS_OPTIONS").as_deref(), argv);
    let (options, rest) = getopt::parse(&argv, "abBcdFg:Gh:Hi:IKlLmMp:q:rRs:t:T:v:V:x", LONGOPTS);

    let mut cli = Cli {
        server: None,
        port: None,
        query: Vec::new(),
        flags: Vec::new(),
        nopar: false,
        verbose: false,
        no_recursion: false,
        hide_discl: false,
        client_tag: crate::IDSTRING.as_bytes().to_vec(),
        mode: None,
        raw_json: false,
        emoji: false,
    };

    for opt in options {
        handle_option(&mut cli, &opt);
    }

    if rest.is_empty() && !cli.nopar {
        usage(1);
    }

    if !cli.nopar {
        for (index, arg) in rest.iter().enumerate() {
            if index > 0 {
                cli.query.push(b' ');
            }
            cli.query.extend_from_slice(arg.as_bytes());
        }
    }

    if std::env::var_os("WHOIS_HIDE").is_some() {
        cli.hide_discl = true;
    }

    cli.query = normalize::normalize_domain_with(
        &cli.query,
        if cli.emoji {
            EmojiFallback::On
        } else {
            EmojiFallback::Off
        },
    );
    cli
}

fn handle_option(cli: &mut Cli, option: &ParsedOpt) {
    let code = option.code;

    if code == 10 || code == 11 || code == 12 {
        if code == 12 {
            cli.nopar = true;
        }
        let name = option.long_name.unwrap_or("");
        cli.flags.extend_from_slice(b"--");
        cli.flags.extend_from_slice(name.as_bytes());
        if code == 11 {
            if let Some(arg) = &option.arg {
                cli.flags.push(b' ');
                cli.flags.extend_from_slice(arg.as_bytes());
            }
        }
        cli.flags.push(b' ');
        return;
    }

    if let Ok(byte) = u8::try_from(code) {
        if RIPEFLAGS.contains(&byte) {
            cli.flags.push(b'-');
            cli.flags.push(byte);
            cli.flags.push(b' ');
            return;
        }
        if RIPEFLAGSP.contains(&byte) {
            cli.flags.push(b'-');
            cli.flags.push(byte);
            cli.flags.push(b' ');
            if let Some(arg) = &option.arg {
                cli.flags.extend_from_slice(arg.as_bytes());
            }
            cli.flags.push(b' ');
            if code == i32::from(b't') || code == i32::from(b'v') || code == i32::from(b'q') {
                cli.nopar = true;
            }
            return;
        }
    }

    match code {
        20 => cli.mode = Some(QueryMode::Rdap),
        21 => cli.mode = Some(QueryMode::Whois),
        22 => cli.raw_json = true,
        23 => cli.emoji = true,
        code if code == i32::from(b'h') => {
            if let Some(arg) = &option.arg {
                cli.server = Some(arg.as_bytes().to_vec());
            }
        }
        code if code == i32::from(b'V') => {
            if let Some(arg) = &option.arg {
                cli.client_tag = arg.as_bytes().to_vec();
            }
        }
        code if code == i32::from(b'H') => cli.hide_discl = true,
        code if code == i32::from(b'I') => cli.server = Some(vec![0x0e]),
        code if code == i32::from(b'p') => {
            if let Some(arg) = &option.arg {
                cli.port = Some(arg.as_bytes().to_vec());
            }
        }
        4 => cli.no_recursion = true,
        3 => usage(0),
        2 => cli.verbose = true,
        1 => {
            let rendered = format!(
                "whois/rmoriz {}\n\nBased on whois {} by Marco d'Itri.\n\nCopyright (C) 2026 Roland Moriz\nhttps://github.com/rmoriz/whois\n\nLicense GPL-2.0-or-later.\n",
                env!("CARGO_PKG_VERSION"),
                crate::BASE_VERSION
            );
            let stdout = std::io::stdout();
            let mut handle = stdout.lock();
            let _ = handle.write_all(rendered.as_bytes());
            let _ = handle.flush();
            std::process::exit(0);
        }
        _ => usage(1),
    }
}

/// Prints the `--help` text and exits with `error`.
pub fn usage(error: i32) -> ! {
    let chunks = [
        "Usage: whois [OPTION]... OBJECT...\n\n-h HOST, --host HOST   connect to server HOST\n-p PORT, --port PORT   connect to PORT\n-I                     query whois.iana.org and follow its referral\n-H                     hide legal disclaimers\n",
        "      --verbose        explain what is being done\n      --no-recursion   disable recursion from registry to registrar servers\n      --help           display this help and exit\n      --version        output version information and exit\n\n",
        "These flags are supported by whois.ripe.net and some RIPE-like servers:\n-l                     find the one level less specific match\n-L                     find all levels less specific matches\n-m                     find all one level more specific matches\n-M                     find all levels of more specific matches\n",
        "-c                     find the smallest match containing a mnt-irt attribute\n-x                     exact match\n-b                     return brief IP address ranges with abuse contact\n",
        "-B                     turn off object filtering (show email addresses)\n-G                     turn off grouping of associated objects\n-d                     return DNS reverse delegation objects too\n",
        "-i ATTR[,ATTR]...      do an inverse look-up for specified ATTRibutes\n-T TYPE[,TYPE]...      only look for objects of TYPE\n-K                     only primary keys are returned\n-r                     turn off recursive look-ups for contact information\n",
        "-R                     force to show local copy of the domain object even\n                       if it contains referral\n-a                     also search all the mirrored databases\n-s SOURCE[,SOURCE]...  search the database mirrored from SOURCE\n-g SOURCE:FIRST-LAST   find updates from SOURCE from serial FIRST to LAST\n",
        "-t TYPE                request template for object of TYPE\n-v TYPE                request verbose template for object of TYPE\n-q [version|sources|types]  query specified server info\n",
    ];

    let mut text = String::new();
    for chunk in chunks {
        text.push_str(&i18n::gettext(chunk));
    }

    if error == 0 {
        let stdout = std::io::stdout();
        let mut handle = stdout.lock();
        let _ = handle.write_all(text.as_bytes());
        let _ = handle.flush();
    } else {
        let stderr = std::io::stderr();
        let mut handle = stderr.lock();
        let _ = handle.write_all(text.as_bytes());
        let _ = handle.flush();
    }
    std::process::exit(error);
}
