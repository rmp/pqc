mod analyzer;
mod knowledge;
mod models;
mod reporter;
mod scanner;

use std::process;
use std::time::Duration;

use clap::{ArgAction, Parser};

use analyzer::analyze;
use reporter::{report_json, report_json_multi, report_text};
use scanner::{scan, ssl_backend_info};

const VERSION: &str = env!("CARGO_PKG_VERSION");

// ---------------------------------------------------------------------------
// CLI definition
// ---------------------------------------------------------------------------

#[derive(Parser)]
#[command(
    name = "pqc",
    version = VERSION,
    about = "Post-Quantum Cryptography analyzer for TLS/SSL services",
    long_about = None,
)]
struct Cli {
    /// Target host(s) to scan, each in HOST[:PORT] form (default port: 443).
    #[arg(value_name = "HOST[:PORT]", num_args = 0..)]
    targets: Vec<String>,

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

    /// Use STARTTLS for the given application protocol before the TLS handshake.
    #[arg(long, value_name = "PROTO", value_parser = ["smtp", "imap", "pop3", "ftp"])]
    starttls: Option<String>,

    /// Print the OpenSSL backend version and exit.
    #[arg(long)]
    show_backend: bool,
}

// ---------------------------------------------------------------------------
// Target parsing
// ---------------------------------------------------------------------------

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

fn main() {
    // On Windows, reconfigure stdout/stderr to UTF-8 if possible
    #[cfg(windows)]
    configure_windows_stdio();

    let cli = Cli::parse();

    if cli.show_backend {
        println!("SSL backend: {}", ssl_backend_info());
        return;
    }

    if cli.targets.is_empty() {
        eprintln!("error: at least one HOST[:PORT] target is required");
        eprintln!("       Run `pqc --help` for usage.");
        process::exit(2);
    }

    let use_color: Option<bool> = if cli.no_color || cli.json_output {
        Some(false)
    } else {
        None // auto-detect
    };

    let timeout = Duration::from_secs_f64(cli.timeout);
    let starttls = cli.starttls.as_deref();
    let mut analyses = Vec::new();

    for target_str in &cli.targets {
        let (host, port) = match parse_target(target_str) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("Error: {}", e);
                continue;
            }
        };

        if !cli.json_output {
            eprint!("Scanning {}:{}...", host, port);
            // Flush stderr so the user sees the message immediately
            use std::io::Write;
            let _ = std::io::stderr().flush();
            eprintln!();
        }

        let scan_result = match std::panic::catch_unwind(|| {
            scan(&host, port, timeout, cli.full, starttls)
        }) {
            Ok(r) => r,
            Err(_) => {
                eprintln!("Error: scan panicked for {}:{}", host, port);
                continue;
            }
        };

        for err in &scan_result.errors {
            eprintln!("  Warning: {}", err);
        }

        let analysis = analyze(&scan_result);

        if cli.json_output {
            analyses.push(analysis);
        } else {
            print!("{}", report_text(&analysis, use_color));
        }
    }

    if cli.json_output {
        match analyses.len() {
            0 => {}
            1 => println!("{}", report_json(&analyses[0])),
            _ => println!("{}", report_json_multi(&analyses)),
        }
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
