// SPDX-License-Identifier: GPL-2.0-or-later
//! Query orchestration, ported from `handle_query()` and the query helpers.

use std::io::Write;
use std::os::unix::ffi::OsStrExt;

use crate::error;
use crate::i18n;
use crate::printf::{self, Arg};
use crate::whois::cli::{self, Cli, QueryMode};
use crate::whois::config;
use crate::whois::guess;
use crate::whois::hide::DisclaimerFilter;
use crate::whois::ipmath;
use crate::whois::net::{self, Connection};
use crate::whois::normalize;
use crate::whois::queryformat::{queryformat, PreparedQuery};
use crate::whois::rdap;
use crate::whois::recode::Recoder;
use crate::whois::referral::{self, HandlerKind};
use crate::whois::session::Session;
use crate::whois::target::{self, CharsetSpec, ServerTarget};

const DEFAULT_SERVER: &str = "whois.arin.net";
const IANA_SERVER: &[u8] = b"whois.iana.org";

/// Where a query goes and how it is formatted.
#[expect(
    clippy::exhaustive_enums,
    reason = "the constructors and tests match the full set of query targets"
)]
#[derive(Debug)]
pub enum QueryTarget {
    /// A server target decoded from the upstream tables.
    Encoded(ServerTarget),
    /// An explicit host and optional port.
    Host {
        /// Host name or address.
        host: Vec<u8>,
        /// Port from `-p` or from an embedded `host:port`.
        port: Option<Vec<u8>>,
    },
}

/// Runs the client from `std::env::args_os` and returns the exit status.
pub fn run_from_env() -> i32 {
    i18n::set_locale();
    let argv: Vec<std::ffi::OsString> = std::env::args_os().collect();
    let cli = cli::parse_from(argv);
    run(&cli)
}

/// Runs one query for the parsed command line and returns the exit status.
pub fn run(cli: &Cli) -> i32 {
    net::install_signal_handlers();
    let mut session = Session::new(cli);
    let query = cli.query.clone();
    let flags = &cli.flags;

    let config_match = if cli.server.is_none() && cli.mode != Some(QueryMode::Rdap) {
        config::match_config_file(&query)
    } else {
        None
    };

    match select_rdap(
        cli,
        &query,
        config_match.as_deref(),
        target::rdap_defaults(),
        target::rdap_bootstrap(),
    ) {
        RdapSelection::Base(base) => {
            let options = rdap::Options {
                verbose: cli.verbose,
                raw_json: cli.raw_json,
                no_recursion: cli.no_recursion,
            };
            return rdap::run(&base, &query, options);
        }
        RdapSelection::Missing => {
            print_stderr(b"rdap: no RDAP server known for this query\n");
            print_stderr(b"hint: use -h BASE_URL or add the TLD to data/rdap_defaults\n");
            return 1;
        }
        RdapSelection::Whois => {}
    }

    let target = if let Some(server) = cli.server.clone() {
        if server == [0x0e] {
            QueryTarget::Encoded(ServerTarget::Iana)
        } else if cli.port.is_some() {
            QueryTarget::Host {
                host: server,
                port: cli.port.clone(),
            }
        } else {
            let (host, port) = normalize::split_server_port(&server);
            QueryTarget::Host { host, port }
        }
    } else if query.is_empty() || !flags.is_empty() {
        QueryTarget::Host {
            host: b"whois.ripe.net".to_vec(),
            port: None,
        }
    } else if let Some(server) = config_match {
        if cli.port.is_some() {
            QueryTarget::Host {
                host: server,
                port: cli.port.clone(),
            }
        } else {
            let (host, port) = normalize::split_server_port(&server);
            QueryTarget::Host { host, port }
        }
    } else {
        QueryTarget::Encoded(guess::guess_server(&query))
    };

    handle_query_inner(&mut session, target, query, flags)
}

/// Handles one query against an explicit target.
pub fn handle_query(session: &mut Session, target: QueryTarget, query: &[u8], flags: &[u8]) -> i32 {
    handle_query_inner(session, target, query.to_vec(), flags)
}

/// Prints the C explanation for a target that has no queryable server.
fn report_unusable(target: ServerTarget) -> i32 {
    match target {
        ServerTarget::Web(url) => {
            puts(&i18n::gettext(
                "This TLD has no whois server, but you can access the whois database at",
            ));
            puts(url);
        }
        ServerTarget::NoServer => puts(&i18n::gettext("This TLD has no whois server.")),
        ServerTarget::UnknownObject => puts(&i18n::gettext(
            "No whois server is known for this kind of object.",
        )),
        ServerTarget::UnknownAllocation => puts(&i18n::gettext(
            "Unknown AS number or IP network. Please upgrade this program.",
        )),
        _ => {}
    }
    1
}

fn handle_query_inner(
    session: &mut Session,
    mut target: QueryTarget,
    mut query: Vec<u8>,
    flags: &[u8],
) -> i32 {
    loop {
        match target {
            QueryTarget::Host { host, port } => {
                let port = resolve_port(session, port.as_deref());
                return run_host(session, &host, port.as_deref(), &query, flags, None);
            }
            QueryTarget::Encoded(encoded) => match encoded {
                ServerTarget::Host(host) => {
                    let (host, port) = normalize::split_server_port(host.as_bytes());
                    let port = resolve_port(session, port.as_deref());
                    return run_host(session, &host, port.as_deref(), &query, flags, None);
                }
                ServerTarget::Verisign(host) => {
                    if session.verbose {
                        print_using(host.as_bytes());
                    }
                    let referral = query_verisign(session, host.as_bytes(), &query);
                    if session.no_recursion {
                        return referral_exit(referral.as_deref());
                    }
                    return continue_with(session, referral, &query, flags);
                }
                ServerTarget::Recursive(host) => {
                    let (host, _) = normalize::split_server_port(host.as_bytes());
                    if session.verbose {
                        print_using(&host);
                    }
                    // C sends the raw query to a recursive registry server.
                    let prepared = raw_query(&query);
                    let referral = query_server(
                        session,
                        &host,
                        None,
                        &prepared.bytes,
                        prepared.charset,
                        Some(HandlerKind::Recursive),
                    );
                    if session.no_recursion {
                        return referral_exit(referral.as_deref());
                    }
                    return continue_with(session, referral, &query, flags);
                }
                ServerTarget::Web(_)
                | ServerTarget::NoServer
                | ServerTarget::UnknownObject
                | ServerTarget::UnknownAllocation => return report_unusable(encoded),
                ServerTarget::SixToFour => {
                    let converted = ipmath::convert_6to4(&query);
                    print_translated(
                        "\nQuerying for the IPv4 endpoint %s of a 6to4 IPv6 address.\n\n",
                        &[Arg::Bytes(&converted)],
                    );
                    target = QueryTarget::Encoded(guess::guess_server(&converted));
                    query = converted;
                }
                ServerTarget::Teredo => {
                    let converted = ipmath::convert_teredo(&query);
                    print_translated(
                        "\nQuerying for the IPv4 endpoint %s of a Teredo IPv6 address.\n\n",
                        &[Arg::Bytes(&converted)],
                    );
                    target = QueryTarget::Encoded(guess::guess_server(&converted));
                    query = converted;
                }
                ServerTarget::InAddrArpa => {
                    let converted = ipmath::convert_inaddr(&query);
                    target = QueryTarget::Encoded(guess::guess_server(&converted));
                    query = converted;
                }
                ServerTarget::Ip6Arpa => {
                    let converted = ipmath::convert_in6arpa(&query);
                    target = QueryTarget::Encoded(guess::guess_server(&converted));
                    query = converted;
                }
                ServerTarget::Iana => {
                    if session.verbose {
                        print_using(IANA_SERVER);
                    }
                    let referral = query_server(
                        session,
                        IANA_SERVER,
                        None,
                        &query,
                        None,
                        Some(HandlerKind::Iana),
                    );
                    return continue_with(session, referral, &query, flags);
                }
                ServerTarget::Default => {
                    let host = std::env::var_os("WHOIS_SERVER").map_or_else(
                        || DEFAULT_SERVER.as_bytes().to_vec(),
                        |value| value.as_bytes().to_vec(),
                    );
                    let (host, port) = normalize::split_server_port(&host);
                    let port = resolve_port(session, port.as_deref());
                    return run_host(session, &host, port.as_deref(), &query, flags, None);
                }
            },
        }
    }
}

/// The RDAP-vs-WHOIS decision for one query.
#[derive(Debug, PartialEq, Eq)]
enum RdapSelection {
    /// Use WHOIS.
    Whois,
    /// Use RDAP with this base URL.
    Base(String),
    /// RDAP was requested but no server is known.
    Missing,
}

/// Decides whether this query goes to RDAP instead of WHOIS.
fn select_rdap(
    cli: &Cli,
    query: &[u8],
    config_match: Option<&[u8]>,
    defaults: &'static [(&'static str, &'static str)],
    bootstrap: &'static [(&'static str, &'static str)],
) -> RdapSelection {
    if cli.mode == Some(QueryMode::Rdap) {
        let base = cli
            .server
            .as_ref()
            .filter(|server| server.first().is_some_and(|byte| *byte >= b' '))
            .map(|server| String::from_utf8_lossy(server).into_owned())
            .or_else(|| rdap::lookup_base_in(defaults, query).map(str::to_string))
            .or_else(|| rdap::lookup_base_in(bootstrap, query).map(str::to_string));
        return base.map_or(RdapSelection::Missing, RdapSelection::Base);
    }
    if cli.mode == Some(QueryMode::Whois)
        || cli.server.is_some()
        || cli.port.is_some()
        || !cli.flags.is_empty()
        || config_match.is_some()
    {
        return RdapSelection::Whois;
    }
    rdap::lookup_base_in(defaults, query)
        .or_else(|| rdap::lookup_base_in(bootstrap, query))
        .map_or(RdapSelection::Whois, |base| {
            RdapSelection::Base(base.to_string())
        })
}

/// `-p` applies to the first server; referrals only use their own port when
/// the target came with one (C drops the CLI port on recursion).
fn resolve_port(session: &Session, explicit: Option<&[u8]>) -> Option<Vec<u8>> {
    explicit
        .map(<[u8]>::to_vec)
        .or_else(|| session.port.clone())
}

fn referral_exit(referral: Option<&[u8]>) -> i32 {
    // C: `if (!server) return 1; if (*server == '\0') return 0;`
    i32::from(referral.is_none())
}

fn continue_with(
    session: &mut Session,
    referral: Option<Vec<u8>>,
    query: &[u8],
    flags: &[u8],
) -> i32 {
    match referral {
        None => 1,
        Some(server) if server.is_empty() => 0,
        Some(server) => {
            let (host, embedded_port) = normalize::split_server_port(&server);
            let port = resolve_port(session, embedded_port.as_deref());
            run_host(session, &host, port.as_deref(), query, flags, None)
        }
    }
}

fn run_host(
    session: &mut Session,
    host: &[u8],
    port: Option<&[u8]>,
    query: &[u8],
    flags: &[u8],
    kind: Option<HandlerKind>,
) -> i32 {
    let host = if host.is_empty() {
        std::env::var_os("WHOIS_SERVER").map_or_else(
            || DEFAULT_SERVER.as_bytes().to_vec(),
            |value| value.as_bytes().to_vec(),
        )
    } else {
        host.to_vec()
    };
    let (host, port) = if port.is_some() {
        (host, port.map(<[u8]>::to_vec))
    } else {
        let (host, port) = normalize::split_server_port(&host);
        (host, port)
    };

    let prepared = queryformat(&host, flags, query, &session.client_tag);
    if prepared.warning {
        puts(&i18n::gettext(
            "Warning: RIPE flags used with a traditional server.",
        ));
    }
    if session.verbose {
        print_using(&host);
        print_query(&prepared);
    }

    let referral = query_server(
        session,
        &host,
        port.as_deref(),
        &prepared.bytes,
        prepared.charset,
        kind,
    );

    if !session.no_recursion && !query.contains(&b' ') {
        if let Some(server) = referral {
            if server.is_empty() {
                return 0;
            }
            print_translated("\n\nFound a referral to %s.\n\n", &[Arg::Bytes(&server)]);
            let (next_host, next_port) = normalize::split_server_port(&server);
            return run_host(
                session,
                &next_host,
                next_port.as_deref(),
                query,
                flags,
                None,
            );
        }
    }

    0
}

/// Sends the query untouched, as C does for recursive registry servers.
fn raw_query(query: &[u8]) -> PreparedQuery {
    PreparedQuery {
        bytes: query.to_vec(),
        charset: None,
        warning: false,
    }
}

#[expect(
    clippy::naive_bytecount,
    reason = "counts one needle in a short query; a bytecount dependency is not worth it"
)]
fn query_verisign(session: &mut Session, server: &[u8], query: &[u8]) -> Option<Vec<u8>> {
    let dots = query.iter().filter(|&&byte| byte == b'.').count();
    let special = query
        .iter()
        .any(|&byte| byte == b'=' || byte == b'~' || byte == b' ');
    let mut temp = Vec::new();
    if dots == 1 && !special {
        temp.extend_from_slice(b"domain ");
    }
    temp.extend_from_slice(query);
    query_server(
        session,
        server,
        None,
        &temp,
        None,
        Some(HandlerKind::Verisign),
    )
}

fn query_server(
    session: &mut Session,
    host: &[u8],
    port: Option<&[u8]>,
    query: &[u8],
    charset: Option<CharsetSpec>,
    kind: Option<HandlerKind>,
) -> Option<Vec<u8>> {
    let mut connection = match Connection::open(host, port) {
        Ok(connection) => connection,
        Err(error) => error::err_quit_bytes(error.as_bytes()),
    };

    let mut request = query.to_vec();
    request.extend_from_slice(b"\r\n");
    if let Err(error) = connection.write_all(&request) {
        error::err_sys_io("write", &error);
    }

    let mut recoder = charset.map(|spec| {
        Recoder::open(&i18n::codeset(), spec.charset).unwrap_or_else(|error| {
            error::err_sys_io("iconv_open", &error);
        })
    });

    let mut hide = if session.hide_enabled {
        DisclaimerFilter::new()
    } else {
        DisclaimerFilter::disabled()
    };
    let kind = kind.or_else(|| referral::handler_for_host(host));
    let mut scan = session.referral.scan(kind);

    loop {
        let mut line = Vec::new();
        match connection.read_line(&mut line) {
            Ok(false) => break,
            Ok(true) => {}
            Err(error) => error::err_sys_io("fgets", &error),
        }
        let stop = line
            .iter()
            .position(|&byte| byte == b'\r' || byte == b'\n')
            .unwrap_or(line.len());
        line.truncate(stop);

        scan.feed(&line);
        if hide.hide_line(&line) {
            continue;
        }

        let rendered = match recoder.as_mut() {
            Some(recoder) => recoder.recode(&line),
            None => line,
        };
        write_stdout(&rendered);
        write_stdout(b"\n");
    }

    if !hide.verified() {
        error::err_quit(&i18n::gettext(
            "Catastrophic error: disclaimer text has been changed.\nPlease upgrade this program.\n",
        ));
    }

    scan.finish(host)
}

fn print_using(host: &[u8]) {
    print_translated("Using server %s.\n", &[Arg::Bytes(host)]);
}

fn print_query(prepared: &PreparedQuery) {
    print_translated("Query string: \"%s\"\n\n", &[Arg::Bytes(&prepared.bytes)]);
}

fn print_translated(message: &str, args: &[Arg<'_>]) {
    let translated = i18n::gettext(message);
    let rendered = printf::format_bytes(&translated, args);
    write_stdout(&rendered);
}

fn puts(bytes: &str) {
    write_stdout(bytes.as_bytes());
    write_stdout(b"\n");
}

fn write_stdout(bytes: &[u8]) {
    let stdout = std::io::stdout();
    let mut handle = stdout.lock();
    let _ = handle.write_all(bytes);
    let _ = handle.flush();
}

fn print_stderr(bytes: &[u8]) {
    let stderr = std::io::stderr();
    let mut handle = stderr.lock();
    let _ = handle.write_all(bytes);
    let _ = handle.flush();
}

#[cfg(test)]
mod tests {
    use super::{raw_query, referral_exit, select_rdap, RdapSelection};
    use crate::whois::cli::{Cli, QueryMode};

    const TABLE: &[(&str, &str)] = &[("de", "https://rdap.example/")];
    const BOOTSTRAP: &[(&str, &str)] = &[("com", "https://rdap.example/com/")];

    fn cli(mode: Option<QueryMode>) -> Cli {
        Cli {
            server: None,
            port: None,
            query: b"example.de".to_vec(),
            flags: Vec::new(),
            nopar: false,
            verbose: false,
            no_recursion: false,
            hide_discl: false,
            client_tag: Vec::new(),
            mode,
            raw_json: false,
            emoji: false,
        }
    }

    #[test]
    fn per_tld_default_selects_rdap() {
        assert_eq!(
            select_rdap(&cli(None), b"example.de", None, TABLE, BOOTSTRAP),
            RdapSelection::Base("https://rdap.example/".to_string())
        );
        assert_eq!(
            select_rdap(&cli(None), b"example.org", None, TABLE, BOOTSTRAP),
            RdapSelection::Whois
        );
    }

    #[test]
    fn explicit_whois_inputs_win_over_the_default() {
        let mut explicit = cli(None);
        explicit.server = Some(b"whois.example".to_vec());
        assert_eq!(
            select_rdap(&explicit, b"example.de", None, TABLE, BOOTSTRAP),
            RdapSelection::Whois
        );
        assert_eq!(
            select_rdap(
                &cli(None),
                b"example.de",
                Some(b"whois.example"),
                TABLE,
                BOOTSTRAP
            ),
            RdapSelection::Whois
        );
        assert_eq!(
            select_rdap(
                &cli(Some(QueryMode::Whois)),
                b"example.de",
                None,
                TABLE,
                BOOTSTRAP
            ),
            RdapSelection::Whois
        );
    }

    #[test]
    fn explicit_rdap_falls_back_to_the_iana_bootstrap() {
        assert_eq!(
            select_rdap(
                &cli(Some(QueryMode::Rdap)),
                b"example.com",
                None,
                TABLE,
                BOOTSTRAP
            ),
            RdapSelection::Base("https://rdap.example/com/".to_string())
        );
        // Opt-in defaults win over the bootstrap.
        assert_eq!(
            select_rdap(
                &cli(Some(QueryMode::Rdap)),
                b"example.de",
                None,
                TABLE,
                BOOTSTRAP
            ),
            RdapSelection::Base("https://rdap.example/".to_string())
        );
    }

    #[test]
    fn explicit_rdap_uses_host_as_base_or_fails() {
        assert_eq!(
            select_rdap(
                &cli(Some(QueryMode::Rdap)),
                b"example.de",
                None,
                TABLE,
                BOOTSTRAP
            ),
            RdapSelection::Base("https://rdap.example/".to_string())
        );
        assert_eq!(
            select_rdap(
                &cli(Some(QueryMode::Rdap)),
                b"example.org",
                None,
                TABLE,
                BOOTSTRAP
            ),
            RdapSelection::Missing
        );
        let mut custom = cli(Some(QueryMode::Rdap));
        custom.server = Some(b"http://127.0.0.1:8080".to_vec());
        assert_eq!(
            select_rdap(&custom, b"example.org", None, TABLE, BOOTSTRAP),
            RdapSelection::Base("http://127.0.0.1:8080".to_string())
        );
    }

    #[test]
    fn recursive_queries_are_sent_raw() {
        assert_eq!(raw_query(b"example.me").bytes, b"example.me".to_vec());
    }

    #[test]
    fn no_recursion_without_referral_exits_one() {
        assert_eq!(referral_exit(None), 1);
    }

    #[test]
    fn no_recursion_with_referral_exits_zero() {
        assert_eq!(referral_exit(Some(b"")), 0);
        assert_eq!(referral_exit(Some(b"whois.example")), 0);
    }
}
