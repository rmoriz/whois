// SPDX-License-Identifier: GPL-2.0-or-later
//! `mkpasswd` command line and main flow.

use std::ffi::{CStr, CString, OsString};
use std::fmt::Write as _;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;

use crate::crypt;
use crate::getopt::{self, HasArg, OptDef, ParsedOpt};
use crate::i18n;
use crate::mkpasswd::methods::{self, CryptMethod, SaltError};
use crate::printf::{self, Arg};

const BUG_ADDRESS: &str = "<md+whois@linux.it>";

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
        name: "method",
        has_arg: HasArg::Optional,
        val: opt_code(b'm'),
    },
    OptDef {
        name: "hash",
        has_arg: HasArg::Optional,
        val: opt_code(b'H'),
    },
    OptDef {
        name: "help",
        has_arg: HasArg::No,
        val: opt_code(b'h'),
    },
    OptDef {
        name: "password-fd",
        has_arg: HasArg::Required,
        val: opt_code(b'P'),
    },
    OptDef {
        name: "stdin",
        has_arg: HasArg::No,
        val: opt_code(b's'),
    },
    OptDef {
        name: "salt",
        has_arg: HasArg::Required,
        val: opt_code(b'S'),
    },
    OptDef {
        name: "rounds",
        has_arg: HasArg::Required,
        val: opt_code(b'R'),
    },
    OptDef {
        name: "version",
        has_arg: HasArg::No,
        val: opt_code(b'V'),
    },
];

/// Parsed option state, filled by [`handle_option`].
#[derive(Default)]
struct Settings {
    rounds: u32,
    password_fd: Option<i32>,
    salt_arg: Option<Vec<u8>>,
    prefix_override: Option<String>,
    selected: Option<&'static CryptMethod>,
    salt_given: bool,
}

/// Runs `mkpasswd` and returns the process exit status.
pub fn run(argv: Vec<OsString>) -> i32 {
    let argv = getopt::merge_args(std::env::var_os("MKPASSWD_OPTIONS").as_deref(), argv);
    let program = argv.first().map_or_else(
        || "mkpasswd".to_string(),
        |value| value.to_string_lossy().into_owned(),
    );
    let (options, rest) = getopt::parse(&argv, "hH:m:5P:R:sS:V", LONGOPTS);

    let mut settings = Settings::default();
    for option in options {
        if let Some(code) = handle_option(&mut settings, &option, &program) {
            return code;
        }
    }

    let mut password: Option<Vec<u8>> = None;
    let mut positional_salt: Option<Vec<u8>> = None;
    match rest.len() {
        2 if !settings.salt_given => {
            password = Some(rest[0].as_bytes().to_vec());
            positional_salt = Some(rest[1].as_bytes().to_vec());
        }
        1 => password = Some(rest[0].as_bytes().to_vec()),
        0 => {}
        _ => display_help(1),
    }
    if !settings.salt_given {
        settings.salt_arg = positional_salt;
    }

    let method = settings.selected.unwrap_or_else(|| &methods::all()[0]);
    let salt = make_salt(
        method,
        settings.prefix_override.as_deref(),
        settings.rounds,
        settings.salt_arg.as_deref(),
    );

    let password = match password {
        Some(password) => password,
        None => match settings.password_fd {
            Some(fd) => read_password_fd(fd),
            None => read_password_tty(),
        },
    };

    let Some(result) = crypt::crypt(&password, &salt) else {
        crypt_failed();
    };
    if !result.starts_with(&salt) {
        print_stderr(i18n::gettext("Method not supported by crypt(3).\n").as_bytes());
        return 2;
    }

    let stdout = std::io::stdout();
    let mut handle = stdout.lock();
    let _ = writeln!(handle, "{result}");
    let _ = handle.flush();
    0
}

/// Builds the salt, generating entropy unless the user supplied one.
fn make_salt(
    method: &CryptMethod,
    prefix_override: Option<&str>,
    rounds: u32,
    salt_arg: Option<&[u8]>,
) -> String {
    let generate = salt_arg.is_none_or(<[u8]>::is_empty);
    if generate {
        let mut entropy = [0u8; 64];
        methods::fill_entropy(&mut entropy);
        let gen_rounds = if method.rounds == methods::RoundsKind::Log2 {
            rounds.max(5)
        } else {
            rounds
        };
        if let Some(salt) = crypt::gensalt(prefix_override.or(method.prefix), gen_rounds, &entropy)
        {
            return salt;
        }
    }
    let salt_arg = if generate { None } else { salt_arg };
    match methods::build_salt(method, prefix_override, rounds, salt_arg, None) {
        Ok(salt) => salt,
        Err(error) => salt_error(error),
    }
}

/// Applies one parsed option. Returns an exit code for invalid input.
fn handle_option(settings: &mut Settings, option: &ParsedOpt, program: &str) -> Option<i32> {
    let code = option.code;
    if code == opt_code(b'5') || code == opt_code(b'm') || code == opt_code(b'H') {
        return handle_method(settings, option, code);
    }
    if code == opt_code(b'P') {
        return handle_password_fd(settings, option);
    }
    if code == opt_code(b'R') {
        return handle_rounds(settings, option);
    }
    if code == opt_code(b's') {
        settings.password_fd = Some(0);
    } else if code == opt_code(b'S') {
        settings.salt_arg = option.arg.as_ref().map(|arg| arg.as_bytes().to_vec());
        settings.salt_given = true;
    } else if code == opt_code(b'V') {
        display_version();
    } else if code == opt_code(b'h') {
        display_help(0);
    } else {
        print_stderr(
            printf::format(
                &i18n::gettext("Try '%s --help' for more information.\n"),
                &[Arg::Str(program)],
            )
            .as_bytes(),
        );
        return Some(1);
    }
    None
}

fn handle_method(settings: &mut Settings, option: &ParsedOpt, code: i32) -> Option<i32> {
    let value = if code == opt_code(b'5') {
        Some(OsString::from("md5crypt"))
    } else {
        option.arg.clone()
    };
    let Some(value) = value else {
        display_methods();
    };
    let bytes = value.as_bytes();
    if bytes.eq_ignore_ascii_case(b"help") {
        display_methods();
    }
    if bytes.first() == Some(&b'$') && bytes.len() > 2 && bytes.last() == Some(&b'$') {
        settings.prefix_override = Some(String::from_utf8_lossy(bytes).into_owned());
        settings.selected = None;
        return None;
    }
    let Some(method) = methods::find(bytes) else {
        print_stderr(
            printf::format(
                &i18n::gettext("Invalid method '%s'.\n"),
                &[Arg::Str(&String::from_utf8_lossy(bytes))],
            )
            .as_bytes(),
        );
        return Some(1);
    };
    settings.selected = Some(method);
    settings.prefix_override = None;
    None
}

fn handle_password_fd(settings: &mut Settings, option: &ParsedOpt) -> Option<i32> {
    let arg = option.arg.as_ref()?;
    match parse_number(arg.as_bytes()) {
        Some(value) if (0..=i64::from(i32::MAX)).contains(&value) => {
            settings.password_fd = Some(i32::try_from(value).expect("checked i32 range"));
            None
        }
        _ => {
            print_invalid_number(arg);
            Some(1)
        }
    }
}

fn handle_rounds(settings: &mut Settings, option: &ParsedOpt) -> Option<i32> {
    let arg = option.arg.as_ref()?;
    match parse_number(arg.as_bytes()) {
        Some(value) if value >= 0 => {
            settings.rounds = u32::try_from(value & i64::from(u32::MAX)).expect("masked to u32");
            None
        }
        _ => {
            print_invalid_number(arg);
            Some(1)
        }
    }
}

fn print_invalid_number(arg: &OsString) {
    print_stderr(
        printf::format(
            &i18n::gettext("Invalid number '%s'.\n"),
            &[Arg::Str(&arg.to_string_lossy())],
        )
        .as_bytes(),
    );
}

/// Writes bytes to stderr.
fn print_stderr(bytes: &[u8]) {
    let stderr = std::io::stderr();
    let mut handle = stderr.lock();
    let _ = handle.write_all(bytes);
    let _ = handle.flush();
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
    // SAFETY: isatty only inspects the descriptor number.
    if unsafe { libc::isatty(fd) } == 1 {
        print_stderr(i18n::gettext("Password: ").as_bytes());
    }
    let mut password = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        // SAFETY: `byte` is a live one-byte buffer and `fd` is the caller's
        // open descriptor.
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
    // SAFETY: the prompt is a live NUL-terminated CString.
    let pointer = unsafe { getpass(prompt.as_ptr()) };
    if pointer.is_null() {
        crate::error::err_sys("getpass");
    }
    // SAFETY: getpass returned a non-NULL NUL-terminated password buffer.
    unsafe { CStr::from_ptr(pointer) }.to_bytes().to_vec()
}

fn salt_error(error: SaltError) -> ! {
    match error {
        SaltError::Length { actual, min, max } => {
            if min == max {
                let message = i18n::ngettext(
                    "Wrong salt length: %d byte when %d expected.\n",
                    "Wrong salt length: %d bytes when %d expected.\n",
                    u64::try_from(actual).expect("usize fits u64"),
                );
                print_stderr(
                    printf::format(
                        &message,
                        &[
                            Arg::Int(i64::try_from(actual).expect("usize fits i64")),
                            Arg::UInt(u64::from(max)),
                        ],
                    )
                    .as_bytes(),
                );
            } else {
                let message = i18n::ngettext(
                    "Wrong salt length: %d byte when %d <= n <= %d expected.\n",
                    "Wrong salt length: %d bytes when %d <= n <= %d expected.\n",
                    u64::try_from(actual).expect("usize fits u64"),
                );
                print_stderr(
                    printf::format(
                        &message,
                        &[
                            Arg::Int(i64::try_from(actual).expect("usize fits i64")),
                            Arg::UInt(u64::from(min)),
                            Arg::UInt(u64::from(max)),
                        ],
                    )
                    .as_bytes(),
                );
            }
        }
        SaltError::IllegalChar(character) => {
            let message = i18n::gettext("Illegal salt character '%c'.\n");
            let bytes = printf::format_bytes(&message, &[Arg::Byte(character)]);
            print_stderr(&bytes);
        }
    }
    std::process::exit(1);
}

fn crypt_failed() -> ! {
    #[cfg(target_os = "linux")]
    crate::error::err_sys("crypt");
    #[cfg(not(target_os = "linux"))]
    {
        print_stderr(b"crypt failed.\n");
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
            writeln!(text, "{:<15} {}", method.name, description).expect("write method list");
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
