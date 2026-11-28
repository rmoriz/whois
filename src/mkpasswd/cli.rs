// SPDX-License-Identifier: GPL-2.0-or-later
//! `mkpasswd` command line and main flow.

use std::ffi::{CStr, CString, OsString};
use std::io::Write;
use std::os::unix::ffi::OsStrExt;

use crate::crypt;
use crate::getopt::{self, HasArg, OptDef};
use crate::i18n;
use crate::mkpasswd::methods::{self, CryptMethod, SaltError};
use crate::printf::{self, Arg};

const BUG_ADDRESS: &str = "<md+whois@linux.it>";

static LONGOPTS: &[OptDef] = &[
    OptDef {
        name: "method",
        has_arg: HasArg::Optional,
        val: b'm' as i32,
    },
    OptDef {
        name: "hash",
        has_arg: HasArg::Optional,
        val: b'H' as i32,
    },
    OptDef {
        name: "help",
        has_arg: HasArg::No,
        val: b'h' as i32,
    },
    OptDef {
        name: "password-fd",
        has_arg: HasArg::Required,
        val: b'P' as i32,
    },
    OptDef {
        name: "stdin",
        has_arg: HasArg::No,
        val: b's' as i32,
    },
    OptDef {
        name: "salt",
        has_arg: HasArg::Required,
        val: b'S' as i32,
    },
    OptDef {
        name: "rounds",
        has_arg: HasArg::Required,
        val: b'R' as i32,
    },
    OptDef {
        name: "version",
        has_arg: HasArg::No,
        val: b'V' as i32,
    },
];

pub fn run(argv: Vec<OsString>) -> i32 {
    let argv = getopt::merge_args(std::env::var_os("MKPASSWD_OPTIONS").as_deref(), argv);
    let program = argv
        .first()
        .map(|value| value.to_string_lossy().into_owned())
        .unwrap_or_else(|| "mkpasswd".to_string());
    let (options, rest) = getopt::parse(argv, "hH:m:5P:R:sS:V", LONGOPTS);

    let mut rounds: u32 = 0;
    let mut password_fd: Option<i32> = None;
    let mut salt_arg: Option<Vec<u8>> = None;
    let mut prefix_override: Option<String> = None;
    let mut selected: Option<&'static CryptMethod> = None;
    let mut salt_given = false;

    for option in options {
        match option.code {
            code if code == b'5' as i32 || code == b'm' as i32 || code == b'H' as i32 => {
                let value = if code == b'5' as i32 {
                    Some(OsString::from("md5crypt"))
                } else {
                    option.arg.clone()
                };
                match value {
                    None => display_methods(),
                    Some(value) => {
                        let bytes = value.as_bytes();
                        if bytes.eq_ignore_ascii_case(b"help") {
                            display_methods();
                        }
                        if bytes.first() == Some(&b'$')
                            && bytes.len() > 2
                            && bytes.last() == Some(&b'$')
                        {
                            prefix_override = Some(String::from_utf8_lossy(bytes).into_owned());
                            selected = None;
                        } else {
                            let Some(method) = methods::find(bytes) else {
                                eprint!(
                                    "{}",
                                    printf::format(
                                        &i18n::gettext("Invalid method '%s'.\n"),
                                        &[Arg::Str(&String::from_utf8_lossy(bytes))]
                                    )
                                );
                                return 1;
                            };
                            selected = Some(method);
                            prefix_override = None;
                        }
                    }
                }
            }
            code if code == b'P' as i32 => {
                let Some(arg) = option.arg.as_ref() else {
                    continue;
                };
                match parse_number(arg.as_bytes()) {
                    Some(value) if value >= 0 && value <= i64::from(i32::MAX) => {
                        password_fd = Some(value as i32);
                    }
                    _ => {
                        eprint!(
                            "{}",
                            printf::format(
                                &i18n::gettext("Invalid number '%s'.\n"),
                                &[Arg::Str(&arg.to_string_lossy())]
                            )
                        );
                        return 1;
                    }
                }
            }
            code if code == b'R' as i32 => {
                let Some(arg) = option.arg.as_ref() else {
                    continue;
                };
                match parse_number(arg.as_bytes()) {
                    Some(value) if value >= 0 => rounds = value as u32,
                    _ => {
                        eprint!(
                            "{}",
                            printf::format(
                                &i18n::gettext("Invalid number '%s'.\n"),
                                &[Arg::Str(&arg.to_string_lossy())]
                            )
                        );
                        return 1;
                    }
                }
            }
            code if code == b's' as i32 => password_fd = Some(0),
            code if code == b'S' as i32 => {
                salt_arg = option.arg.as_ref().map(|arg| arg.as_bytes().to_vec());
                salt_given = true;
            }
            code if code == b'V' as i32 => display_version(),
            code if code == b'h' as i32 => display_help(0),
            _ => {
                eprint!(
                    "{}",
                    printf::format(
                        &i18n::gettext("Try '%s --help' for more information.\n"),
                        &[Arg::Str(&program)]
                    )
                );
                return 1;
            }
        }
    }

    let mut password: Option<Vec<u8>> = None;
    let mut positional_salt: Option<Vec<u8>> = None;
    match rest.len() {
        2 if !salt_given => {
            password = Some(rest[0].as_bytes().to_vec());
            positional_salt = Some(rest[1].as_bytes().to_vec());
        }
        1 => password = Some(rest[0].as_bytes().to_vec()),
        0 => {}
        _ => display_help(1),
    }
    if !salt_given {
        salt_arg = positional_salt;
    }

    let method = selected.unwrap_or_else(|| &methods::all()[0]);
    let effective_prefix = prefix_override.as_deref().or(method.prefix);

    let generate = salt_arg.as_deref().is_none_or(|salt| salt.is_empty());
    let salt = if generate {
        let mut entropy = [0u8; 64];
        let _ = getrandom::fill(&mut entropy);
        let gen_rounds = if method.rounds == methods::RoundsKind::Log2 {
            rounds.max(5)
        } else {
            rounds
        };
        match crypt::gensalt(effective_prefix, gen_rounds, &entropy) {
            Some(salt) => salt,
            None => {
                match methods::build_salt(method, prefix_override.as_deref(), rounds, None, None) {
                    Ok(salt) => salt,
                    Err(error) => salt_error(error),
                }
            }
        }
    } else {
        match methods::build_salt(
            method,
            prefix_override.as_deref(),
            rounds,
            salt_arg.as_deref(),
            None,
        ) {
            Ok(salt) => salt,
            Err(error) => salt_error(error),
        }
    };

    let password = match password {
        Some(password) => password,
        None => match password_fd {
            Some(fd) => read_password_fd(fd),
            None => read_password_tty(),
        },
    };

    let Some(result) = crypt::crypt(&password, &salt) else {
        crypt_failed();
    };
    if !result.starts_with(&salt) {
        eprint!("{}", i18n::gettext("Method not supported by crypt(3).\n"));
        return 2;
    }

    let stdout = std::io::stdout();
    let mut handle = stdout.lock();
    let _ = writeln!(handle, "{result}");
    let _ = handle.flush();
    0
}

fn parse_number(bytes: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(bytes).ok()?;
    let text = text.trim();
    if text.is_empty() {
        // C's strtol("") returns 0 with *endptr == '\0'.
        return Some(0);
    }
    text.parse::<i64>().ok()
}

fn read_password_fd(fd: i32) -> Vec<u8> {
    if unsafe { libc::isatty(fd) } == 1 {
        eprint!("{}", i18n::gettext("Password: "));
        let _ = std::io::stderr().flush();
    }
    let mut password = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let read = unsafe { libc::read(fd, byte.as_mut_ptr().cast(), 1) };
        if read < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            crate::error::err_sys_io("fgetc", &error);
        }
        if read == 0 {
            break;
        }
        if byte[0] == b'\n' || byte[0] == b'\r' {
            break;
        }
        password.push(byte[0]);
    }
    password
}

fn read_password_tty() -> Vec<u8> {
    extern "C" {
        fn getpass(prompt: *const libc::c_char) -> *mut libc::c_char;
    }
    let prompt_text = i18n::gettext("Password: ");
    let prompt = CString::new(prompt_text.as_bytes()).expect("prompt");
    let pointer = unsafe { getpass(prompt.as_ptr()) };
    if pointer.is_null() {
        crate::error::err_sys("getpass");
    }
    unsafe { CStr::from_ptr(pointer) }.to_bytes().to_vec()
}

fn salt_error(error: SaltError) -> ! {
    match error {
        SaltError::Length { actual, min, max } => {
            if min == max {
                let message = i18n::ngettext(
                    "Wrong salt length: %d byte when %d expected.\n",
                    "Wrong salt length: %d bytes when %d expected.\n",
                    actual as u64,
                );
                eprint!(
                    "{}",
                    printf::format(
                        &message,
                        &[Arg::Int(actual as i64), Arg::UInt(u64::from(max))]
                    )
                );
            } else {
                let message = i18n::ngettext(
                    "Wrong salt length: %d byte when %d <= n <= %d expected.\n",
                    "Wrong salt length: %d bytes when %d <= n <= %d expected.\n",
                    actual as u64,
                );
                eprint!(
                    "{}",
                    printf::format(
                        &message,
                        &[
                            Arg::Int(actual as i64),
                            Arg::UInt(u64::from(min)),
                            Arg::UInt(u64::from(max))
                        ]
                    )
                );
            }
        }
        SaltError::IllegalChar(character) => {
            let message = i18n::gettext("Illegal salt character '%c'.\n");
            let bytes = printf::format_bytes(&message, &[Arg::Byte(character)]);
            let stderr = std::io::stderr();
            let mut handle = stderr.lock();
            let _ = handle.write_all(&bytes);
            let _ = handle.flush();
        }
    }
    std::process::exit(1);
}

fn crypt_failed() -> ! {
    #[cfg(target_os = "linux")]
    crate::error::err_sys("crypt");
    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("crypt failed.");
        std::process::exit(2);
    }
}

fn display_help(error: i32) -> ! {
    let chunks = [
        "Usage: mkpasswd [OPTIONS]... [PASSWORD [SALT]]\nCrypts the PASSWORD using crypt(3).\n\n",
        "      -m, --method=TYPE     select method TYPE\n      -5                    like --method=md5crypt\n      -S, --salt=SALT       use the specified SALT\n",
        "      -R, --rounds=NUMBER   use the specified NUMBER of rounds\n      -P, --password-fd=NUM read the password from file descriptor NUM\n                            instead of /dev/tty\n      -s, --stdin           like --password-fd=0\n",
        "      -h, --help            display this help and exit\n      -V, --version         output version information and exit\n\nIf PASSWORD is missing then it is asked interactively.\nIf no SALT is specified, a random one is generated.\nIf TYPE is 'help', available methods are printed.\n\nReport bugs to %s.\n",
    ];
    let mut text = String::new();
    for chunk in chunks {
        text.push_str(&i18n::gettext(chunk));
    }
    // The final translated chunk still contains the %s placeholder.
    let text = printf::format(&text, &[Arg::Str(BUG_ADDRESS)]);
    write_and_exit(text.as_bytes(), error);
}

fn display_version() -> ! {
    let text = format!(
        "mkpasswd/rmoriz {}\n\nBased on mkpasswd from whois {} by Marco d'Itri.\n\nCopyright (C) 2026 Roland Moriz\nhttps://github.com/rmoriz/whois\n\nLicense GPL-2.0-or-later.\n",
        env!("CARGO_PKG_VERSION"),
        crate::BASE_VERSION
    );
    write_and_exit(text.as_bytes(), 0);
}

fn display_methods() -> ! {
    let mut text = i18n::gettext("Available methods:\n").into_owned();
    for method in methods::all() {
        if let Some(description) = method.desc {
            text.push_str(&format!("{:<15} {}\n", method.name, description));
        }
    }
    write_and_exit(text.as_bytes(), 0);
}

fn write_and_exit(text: &[u8], code: i32) -> ! {
    if code == 0 {
        let stdout = std::io::stdout();
        let mut handle = stdout.lock();
        let _ = handle.write_all(text);
        let _ = handle.flush();
    } else {
        let stderr = std::io::stderr();
        let mut handle = stderr.lock();
        let _ = handle.write_all(text);
        let _ = handle.flush();
    }
    std::process::exit(code);
}
