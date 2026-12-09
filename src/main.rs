use std::process;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use clap::{ArgAction, Parser};

use pqc::analyzer::analyze;
use pqc::models::Analysis;
use pqc::reporter::{report_json, report_json_multi, report_text};
use pqc::scanner::{scan, scan_ssh, ssl_backend_info, STARTTLS_PROTOCOLS};

const VERSION: &str = env!("CARGO_PKG_VERSION");

// ---------------------------------------------------------------------------
// CLI definition
// ---------------------------------------------------------------------------

#[derive(Parser)]
#[command(
    name = "pqc",
    version = VERSION,
    about = "Post-Quantum Cryptography analyzer for TLS and SSH services",
    long_about = None,
    after_help = "TARGETS:\n  host[:port]            TLS, port 443 by default\n  ssh://host[:port]      SSH algorithm probe, port 22\n  smtp:// imap:// pop3:// ftp:// ldap:// postgres://host[:port]\n                         TLS after the protocol's STARTTLS upgrade\n\nEXIT STATUS:\n  0  scan completed and no --fail-on condition matched\n  1  a --fail-on condition matched\n  2  usage error",
)]
struct Cli {
    /// Target(s) to scan: HOST[:PORT], or SCHEME://HOST[:PORT] (see below).
    #[arg(value_name = "TARGET", num_args = 0..)]
    targets: Vec<String>,

    /// Read more targets from a file, one per line; blank lines and lines
    /// starting with '#' are ignored. Use '-' for standard input.
    #[arg(short = 'f', long, value_name = "FILE")]
    targets_file: Option<String>,

    /// Number of targets scanned at the same time.
    #[arg(short = 'j', long, default_value = "4", value_name = "N")]
    jobs: usize,

    /// Exit with status 1 when a condition is met on any target. Comma-separated:
    /// kex (no post-quantum key exchange), legacy (a weakness exploitable
    /// today), unreachable (no handshake completed).
    #[arg(long, value_name = "CONDITIONS", value_delimiter = ',', value_parser = ["kex", "legacy", "unreachable"])]
    fail_on: Vec<String>,

    /// Enumerate all accepted cipher suites (slower; makes many connections).
    #[arg(long)]
    full: bool,

    /// Output results as JSON.
    #[arg(long = "json", action = ArgAction::SetTrue)]
    json_output: bool,

    /// Disable coloured output.
    #[arg(long)]
    no_color: bool,

    /// Connection timeout in seconds.
    #[arg(long, default_value = "10", value_name = "SEC")]
    timeout: f64,

    /// Use STARTTLS for the given application protocol before the TLS
    /// handshake, for targets given without a scheme.
    #[arg(long, value_name = "PROTO", value_parser = ["smtp", "imap", "pop3", "ftp", "ldap", "postgres"])]
    starttls: Option<String>,

    /// Print the OpenSSL backend version and exit.
    #[arg(long)]
    show_backend: bool,
}

// ---------------------------------------------------------------------------
// Target parsing
// ---------------------------------------------------------------------------

/// What to do with one target.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Target {
    host: String,
    port: u16,
    /// `true` for an SSH probe, `false` for TLS.
    ssh: bool,
    /// STARTTLS protocol to speak before the TLS handshake, if any.
    starttls: Option<String>,
}

/// Default port for a URL scheme, or `None` if the scheme is not supported.
fn scheme_default_port(scheme: &str) -> Option<u16> {
    Some(match scheme {
        "tls" | "https" => 443,
        "ssh" => 22,
        "smtp" => 25,
        "imap" => 143,
        "pop3" => 110,
        "ftp" => 21,
        "ldap" => 389,
        "postgres" => 5432,
        _ => return None,
    })
}

/// Parse `HOST[:PORT]` or `SCHEME://HOST[:PORT]`. `default_starttls` applies
/// only to targets given without a scheme.
fn parse_target_spec(spec: &str, default_starttls: Option<&str>) -> Result<Target, String> {
    let spec = spec.trim();
    let (scheme, rest) = match spec.split_once("://") {
        Some((s, r)) => (Some(s.to_ascii_lowercase()), r.trim_end_matches('/')),
        None => (None, spec),
    };
    if rest.is_empty() {
        return Err(format!("missing host in '{}'", spec));
    }

    let Some(scheme) = scheme else {
        let (host, port) = parse_target(rest)?;
        return Ok(Target {
            host,
            port,
            ssh: false,
            starttls: default_starttls.map(str::to_string),
        });
    };

    let default_port = scheme_default_port(&scheme)
        .ok_or_else(|| format!("unsupported scheme '{}' in '{}'", scheme, spec))?;
    let has_port = if rest.starts_with('[') {
        rest.contains("]:")
    } else {
        rest.matches(':').count() == 1
    };
    let (host, parsed_port) = parse_target(rest)?;
    Ok(Target {
        host,
        port: if has_port { parsed_port } else { default_port },
        ssh: scheme == "ssh",
        starttls: STARTTLS_PROTOCOLS
            .contains(&scheme.as_str())
            .then(|| scheme.clone()),
    })
}

/// Targets from a file's text: one per line, '#' starts a comment.
fn parse_targets_text(text: &str) -> Vec<String> {
    text.lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect()
}

/// True if `analysis` meets any of the `--fail-on` conditions.
fn fails(analysis: &Analysis, conditions: &[String]) -> bool {
    conditions.iter().any(|c| match c.as_str() {
        "kex" => analysis.key_exchange.pq_kex_supported == Some(false),
        "legacy" => !analysis.legacy.is_empty(),
        "unreachable" => !analysis.reachable(),
        _ => false,
    })
}

fn parse_target(target: &str) -> Result<(String, u16), String> {
    // IPv6 literal: [::1] or [::1]:8443
    if let Some(rest) = target.strip_prefix('[') {
        let bracket_end = rest
            .find(']')
            .ok_or_else(|| format!("invalid IPv6 target: {}", target))?;
        let host = &rest[..bracket_end];
        let after = &rest[bracket_end + 1..];
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| format!("invalid port in '{}'", target))?
        } else {
            443
        };
        return Ok((host.to_string(), port));
    }

    // hostname:port or bare hostname
    let colon_count = target.chars().filter(|&c| c == ':').count();
    if colon_count == 1 {
        let (host, port_str) = target.split_once(':').unwrap();
        let port = port_str
            .parse::<u16>()
            .map_err(|_| format!("invalid port in '{}'", target))?;
        return Ok((host.to_string(), port));
    }

    Ok((target.to_string(), 443))
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_bare_hostname() {
        let (host, port) = parse_target("example.com").unwrap();
        assert_eq!(host, "example.com");
        assert_eq!(port, 443);
    }

    #[test]
    fn parse_hostname_with_port() {
        let (host, port) = parse_target("example.com:8443").unwrap();
        assert_eq!(host, "example.com");
        assert_eq!(port, 8443);
    }

    #[test]
    fn parse_ipv4() {
        let (host, port) = parse_target("192.168.1.1").unwrap();
        assert_eq!(host, "192.168.1.1");
        assert_eq!(port, 443);
    }

    #[test]
    fn parse_ipv4_with_port() {
        let (host, port) = parse_target("192.168.1.1:8443").unwrap();
        assert_eq!(host, "192.168.1.1");
        assert_eq!(port, 8443);
    }

    #[test]
    fn parse_ipv6_bare() {
        let (host, port) = parse_target("[::1]").unwrap();
        assert_eq!(host, "::1");
        assert_eq!(port, 443);
    }

    #[test]
    fn parse_ipv6_with_port() {
        let (host, port) = parse_target("[::1]:8443").unwrap();
        assert_eq!(host, "::1");
        assert_eq!(port, 8443);
    }

    #[test]
    fn parse_ipv6_full() {
        let (host, port) = parse_target("[2001:db8::1]:443").unwrap();
        assert_eq!(host, "2001:db8::1");
        assert_eq!(port, 443);
    }

    #[test]
    fn parse_invalid_port_hostname() {
        assert!(parse_target("example.com:notaport").is_err());
    }

    #[test]
    fn parse_invalid_port_ipv6() {
        assert!(parse_target("[::1]:notaport").is_err());
    }

    #[test]
    fn parse_invalid_ipv6_no_close_bracket() {
        assert!(parse_target("[::1").is_err());
    }

    #[test]
    fn parse_port_1() {
        let (_, port) = parse_target("host:1").unwrap();
        assert_eq!(port, 1);
    }

    #[test]
    fn parse_port_65535() {
        let (_, port) = parse_target("host:65535").unwrap();
        assert_eq!(port, 65535);
    }

    #[test]
    fn parse_port_overflow() {
        assert!(parse_target("host:99999").is_err());
    }

    #[test]
    fn parse_subdomain() {
        let (host, port) = parse_target("mail.example.co.uk").unwrap();
        assert_eq!(host, "mail.example.co.uk");
        assert_eq!(port, 443);
    }

    #[test]
    fn parse_subdomain_with_port() {
        let (host, port) = parse_target("mail.example.co.uk:587").unwrap();
        assert_eq!(host, "mail.example.co.uk");
        assert_eq!(port, 587);
    }

    fn spec(s: &str) -> Target {
        parse_target_spec(s, None).unwrap()
    }

    #[test]
    fn spec_without_scheme_is_tls_443() {
        let t = spec("example.com");
        assert_eq!((t.host.as_str(), t.port, t.ssh, t.starttls), ("example.com", 443, false, None));
    }

    #[test]
    fn spec_without_scheme_takes_default_starttls() {
        let t = parse_target_spec("mail.example.com:587", Some("smtp")).unwrap();
        assert_eq!(t.port, 587);
        assert_eq!(t.starttls.as_deref(), Some("smtp"));
    }

    #[test]
    fn spec_ssh_scheme() {
        let t = spec("ssh://host.example");
        assert!(t.ssh);
        assert_eq!(t.port, 22);
        assert_eq!(spec("ssh://host.example:2222").port, 2222);
    }

    #[test]
    fn spec_starttls_schemes_set_port_and_protocol() {
        for (s, port, proto) in [
            ("smtp://mx.example", 25, "smtp"),
            ("imap://mx.example", 143, "imap"),
            ("pop3://mx.example", 110, "pop3"),
            ("ftp://files.example", 21, "ftp"),
            ("ldap://dc.example", 389, "ldap"),
            ("postgres://db.example", 5432, "postgres"),
        ] {
            let t = spec(s);
            assert_eq!(t.port, port, "{}", s);
            assert_eq!(t.starttls.as_deref(), Some(proto), "{}", s);
            assert!(!t.ssh);
        }
    }

    #[test]
    fn spec_scheme_overrides_default_starttls() {
        let t = parse_target_spec("https://example.com/", Some("smtp")).unwrap();
        assert_eq!(t.port, 443);
        assert_eq!(t.starttls, None);
    }

    #[test]
    fn spec_ipv6_with_scheme() {
        let t = spec("ssh://[2001:db8::1]");
        assert_eq!((t.host.as_str(), t.port), ("2001:db8::1", 22));
        assert_eq!(spec("ssh://[2001:db8::1]:2200").port, 2200);
    }

    #[test]
    fn spec_rejects_unknown_scheme_and_empty_host() {
        assert!(parse_target_spec("gopher://example.com", None).is_err());
        assert!(parse_target_spec("ssh://", None).is_err());
    }

    #[test]
    fn targets_text_skips_comments_and_blanks() {
        let text = "# fleet\nexample.com\n\n  ssh://bastion.example  # jump host\n#disabled.example\n";
        assert_eq!(parse_targets_text(text), vec!["example.com", "ssh://bastion.example"]);
    }

    fn analysis_with(pq: Option<bool>, legacy: &[&str], reachable: bool) -> Analysis {
        let sr = pqc::models::ScanResult {
            host: "h".into(),
            port: 443,
            ..Default::default()
        };
        let mut a = analyze(&sr);
        a.key_exchange.pq_kex_supported = pq;
        a.legacy = legacy.iter().map(|s| s.to_string()).collect();
        a.overall_risk = reachable.then_some(pqc::models::Risk::Crit);
        a
    }

    #[test]
    fn fail_on_conditions() {
        let kex = vec!["kex".to_string()];
        assert!(fails(&analysis_with(Some(false), &[], true), &kex));
        assert!(!fails(&analysis_with(Some(true), &[], true), &kex));
        assert!(!fails(&analysis_with(None, &[], false), &kex));

        let legacy = vec!["legacy".to_string()];
        assert!(fails(&analysis_with(Some(true), &["TLSv1 enabled"], true), &legacy));
        assert!(!fails(&analysis_with(Some(true), &[], true), &legacy));

        let unreachable = vec!["unreachable".to_string()];
        assert!(fails(&analysis_with(None, &[], false), &unreachable));
        assert!(!fails(&analysis_with(Some(false), &[], true), &unreachable));

        assert!(!fails(&analysis_with(Some(false), &["x"], false), &[]));
    }
}

fn main() {
    // On Windows, reconfigure stdout/stderr to UTF-8 if possible
    #[cfg(windows)]
    configure_windows_stdio();

    let cli = Cli::parse();

    if cli.show_backend {
        println!("SSL backend: {}", ssl_backend_info());
        return;
    }

    let mut specs = cli.targets.clone();
    if let Some(path) = &cli.targets_file {
        let text = if path == "-" {
            std::io::read_to_string(std::io::stdin())
        } else {
            std::fs::read_to_string(path)
        };
        match text {
            Ok(t) => specs.extend(parse_targets_text(&t)),
            Err(e) => {
                eprintln!("error: cannot read targets file '{}': {}", path, e);
                process::exit(2);
            }
        }
    }

    if specs.is_empty() {
        eprintln!("error: at least one target is required");
        eprintln!("       Run `pqc --help` for usage.");
        process::exit(2);
    }

    let mut targets = Vec::new();
    for spec in &specs {
        match parse_target_spec(spec, cli.starttls.as_deref()) {
            Ok(t) => targets.push(t),
            Err(e) => eprintln!("Error: {}", e),
        }
    }

    let use_color: Option<bool> = if cli.no_color || cli.json_output {
        Some(false)
    } else {
        None // auto-detect
    };

    let timeout = Duration::from_secs_f64(cli.timeout);
    let full = cli.full;
    let quiet = cli.json_output;

    // Workers take the next target index from a shared counter and store the
    // result in its slot, so the output order matches the input order.
    let next = AtomicUsize::new(0);
    let slots: Vec<Mutex<Option<Analysis>>> = targets.iter().map(|_| Mutex::new(None)).collect();
    let workers = cli.jobs.clamp(1, targets.len().max(1));

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some(t) = targets.get(i) else { break };
                if !quiet {
                    eprintln!("Scanning {}:{}...", t.host, t.port);
                }
                let scanned = std::panic::catch_unwind(|| {
                    if t.ssh {
                        scan_ssh(&t.host, t.port, timeout)
                    } else {
                        scan(&t.host, t.port, timeout, full, t.starttls.as_deref())
                    }
                });
                match scanned {
                    Ok(result) => {
                        for err in &result.errors {
                            eprintln!("  Warning: {}:{}: {}", t.host, t.port, err);
                        }
                        *slots[i].lock().unwrap() = Some(analyze(&result));
                    }
                    Err(_) => eprintln!("Error: scan panicked for {}:{}", t.host, t.port),
                }
            });
        }
    });

    let analyses: Vec<Analysis> = slots
        .into_iter()
        .filter_map(|slot| slot.into_inner().unwrap())
        .collect();

    if cli.json_output {
        match analyses.len() {
            0 => {}
            1 => println!("{}", report_json(&analyses[0])),
            _ => println!("{}", report_json_multi(&analyses)),
        }
    } else {
        for analysis in &analyses {
            print!("{}", report_text(analysis, use_color));
        }
    }

    let failed: Vec<&Analysis> = analyses.iter().filter(|a| fails(a, &cli.fail_on)).collect();
    if !failed.is_empty() {
        eprintln!(
            "pqc: {} of {} target(s) matched --fail-on {}:",
            failed.len(),
            analyses.len(),
            cli.fail_on.join(",")
        );
        for a in failed {
            eprintln!("  {}:{}", a.host, a.port);
        }
        process::exit(1);
    }
}

// ---------------------------------------------------------------------------
// Platform helpers
// ---------------------------------------------------------------------------

#[cfg(windows)]
fn configure_windows_stdio() {
    // Attempt to set the console output code page to UTF-8 (65001)
    extern "system" {
        fn SetConsoleOutputCP(wCodePageID: u32) -> i32;
    }
    unsafe {
        SetConsoleOutputCP(65001);
    }
}
