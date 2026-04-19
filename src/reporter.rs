//! Format analysis results for terminal and JSON output.

use std::io::IsTerminal;

use crate::models::{Analysis, CertAnalysis, CipherAnalysis, ComponentRisk, ProtocolRisk, Risk};

// ---------------------------------------------------------------------------
// Terminal capability detection
// ---------------------------------------------------------------------------

#[cfg(windows)]
fn enable_windows_ansi() -> bool {
    use winapi::um::consoleapi::{GetConsoleMode, SetConsoleMode};
    use winapi::um::handleapi::INVALID_HANDLE_VALUE;
    use winapi::um::processenv::GetStdHandle;
    use winapi::um::winbase::STD_OUTPUT_HANDLE;
    use winapi::um::wincon::ENABLE_VIRTUAL_TERMINAL_PROCESSING;
    unsafe {
        let handle = GetStdHandle(STD_OUTPUT_HANDLE);
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return false;
        }
        let mut mode: u32 = 0;
        if GetConsoleMode(handle, &mut mode) == 0 {
            return false;
        }
        SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0
    }
}

pub fn supports_color() -> bool {
    if std::env::var("NO_COLOR").is_ok() {
        return false;
    }
    if std::env::var("FORCE_COLOR").is_ok() {
        return true;
    }
    if !std::io::stdout().is_terminal() {
        return false;
    }
    #[cfg(windows)]
    {
        if std::env::var("WT_SESSION").is_ok() {
            return true;
        }
        enable_windows_ansi()
    }
    #[cfg(not(windows))]
    true
}

fn supports_unicode() -> bool {
    #[cfg(windows)]
    {
        // Windows Terminal sets WT_SESSION; VS Code terminal sets TERM_PROGRAM
        std::env::var("WT_SESSION").is_ok()
            || std::env::var("TERM_PROGRAM")
                .map_or(false, |v| v.to_lowercase().contains("vscode"))
    }
    #[cfg(not(windows))]
    {
        let lang = std::env::var("LANG")
            .or_else(|_| std::env::var("LC_ALL"))
            .or_else(|_| std::env::var("LC_CTYPE"))
            .unwrap_or_default();
        lang.to_uppercase().contains("UTF")
    }
}

// ---------------------------------------------------------------------------
// ANSI colour helpers
// ---------------------------------------------------------------------------

const RED_BOLD: &str = "\x1b[1;31m";
const RED: &str = "\x1b[31m";
const YELLOW: &str = "\x1b[33m";
const BLUE: &str = "\x1b[34m";
const GREEN: &str = "\x1b[32m";
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";
const RESET: &str = "\x1b[0m";

fn risk_color(level: Risk) -> &'static str {
    match level {
        Risk::Crit => RED_BOLD,
        Risk::High => RED,
        Risk::Med => YELLOW,
        Risk::Low => BLUE,
        Risk::Safe => GREEN,
    }
}

// ---------------------------------------------------------------------------
// Palette — wraps color/unicode capability flags
// ---------------------------------------------------------------------------

struct Palette {
    color: bool,
    unicode: bool,
}

impl Palette {
    fn new(color: bool, unicode: bool) -> Self {
        Self { color, unicode }
    }

    fn auto() -> Self {
        Self::new(supports_color(), supports_unicode())
    }

    fn risk_escape(&self, level: Risk) -> &'static str {
        if self.color { risk_color(level) } else { "" }
    }

    fn bold(&self) -> &'static str {
        if self.color { BOLD } else { "" }
    }

    fn dim(&self) -> &'static str {
        if self.color { DIM } else { "" }
    }

    fn reset(&self) -> &'static str {
        if self.color { RESET } else { "" }
    }

    fn risk_tag(&self, level: Risk) -> String {
        format!("{}{:4}{}", self.risk_escape(level), level.label(), self.reset())
    }

    fn risk_icon(&self, level: Risk) -> &'static str {
        if self.unicode {
            match level {
                Risk::Crit => "\u{2717}", // ✗
                Risk::High => "!",
                Risk::Med => "~",
                Risk::Low => "\u{25cb}", // ○
                Risk::Safe => "\u{2713}", // ✓
            }
        } else {
            match level {
                Risk::Crit => "X",
                Risk::High => "!",
                Risk::Med => "~",
                Risk::Low => "o",
                Risk::Safe => "V",
            }
        }
    }

    fn rule(&self, width: usize) -> String {
        let ch = if self.unicode { "\u{2500}" } else { "-" }; // ─ or -
        ch.repeat(width)
    }
}

// ---------------------------------------------------------------------------
// Section renderers
// ---------------------------------------------------------------------------

fn render_header(pal: &Palette, analysis: &Analysis) -> String {
    let overall = match analysis.overall_risk {
        Some(r) => format!("{} {}", pal.risk_tag(r), pal.risk_icon(r)),
        None => "N/A (connection failed)".to_string(),
    };
    format!(
        "\n{}pqc - Post-Quantum Cryptography Analyzer{}\n{}\n\n  Target:  {}:{}\n  Scanned: {}\n  Overall: {}\n",
        pal.bold(),
        pal.reset(),
        "=".repeat(50),
        analysis.host,
        analysis.port,
        analysis.scan_time,
        overall,
    )
}

fn render_section(pal: &Palette, title: &str) -> String {
    format!("{}{}{}\n{}", pal.bold(), title, pal.reset(), pal.rule(50))
}

fn render_protocols(pal: &Palette, protocols: &[ProtocolRisk]) -> String {
    let mut lines = vec![render_section(pal, "PROTOCOLS")];
    for p in protocols {
        if p.supported {
            let a = p.assessment.unwrap();
            lines.push(format!(
                "  {:<8} supported    {} {} {}",
                p.protocol,
                pal.risk_tag(a.level),
                pal.risk_icon(a.level),
                a.reason,
            ));
        } else {
            lines.push(format!(
                "  {}{:<8} not offered{}",
                pal.dim(),
                p.protocol,
                pal.reset()
            ));
        }
    }
    lines.join("\n")
}

fn render_component(pal: &Palette, comp: &ComponentRisk) -> String {
    let value = if comp.value.len() > 28 {
        &comp.value[..28]
    } else {
        &comp.value
    };
    format!(
        "    {:<16}{:<30}{} {} {}",
        comp.component,
        value,
        pal.risk_tag(comp.assessment.level),
        pal.risk_icon(comp.assessment.level),
        comp.assessment.reason,
    )
}

fn render_ciphers(pal: &Palette, ciphers: &[CipherAnalysis]) -> String {
    let mut lines = vec![render_section(pal, "CIPHER SUITES")];
    for ca in ciphers {
        let marker = if ca.is_negotiated { " [negotiated]" } else { "" };
        lines.push(format!(
            "\n  {}{}{} ({}, {} bits){}",
            pal.bold(),
            ca.name,
            pal.reset(),
            ca.protocol,
            ca.bits,
            marker,
        ));
        lines.push(render_component(pal, &ca.key_exchange));
        lines.push(render_component(pal, &ca.authentication));
        lines.push(render_component(pal, &ca.encryption));
        lines.push(render_component(pal, &ca.mac));
    }
    lines.join("\n")
}

fn render_certificate(pal: &Palette, cert: &CertAnalysis) -> String {
    let mut lines = vec![
        render_section(pal, "CERTIFICATE"),
        format!("  Subject:   {}", cert.subject),
        format!("  Issuer:    {}", cert.issuer),
        format!("  Valid:     {} to {}", cert.not_before, cert.not_after),
    ];
    if !cert.san.is_empty() {
        let shown: Vec<&str> = cert.san.iter().take(5).map(String::as_str).collect();
        lines.push(format!("  SANs:      {}", shown.join(", ")));
        if cert.san.len() > 5 {
            lines.push(format!("             ... and {} more", cert.san.len() - 5));
        }
    }
    lines.push(format!("  {}", render_component(pal, &cert.key_risk).trim_start()));
    lines.push(format!("  {}", render_component(pal, &cert.sig_risk).trim_start()));
    lines.join("\n")
}

fn render_summary(pal: &Palette, analysis: &Analysis) -> String {
    let mut counts = [0usize; 5]; // indexed by Risk::severity()

    let bump = |counts: &mut [usize; 5], r: Risk| counts[r.severity() as usize] += 1;

    for p in &analysis.protocols {
        if let Some(a) = p.assessment {
            bump(&mut counts, a.level);
        }
    }
    for ca in &analysis.cipher_analyses {
        bump(&mut counts, ca.key_exchange.assessment.level);
        bump(&mut counts, ca.authentication.assessment.level);
        bump(&mut counts, ca.encryption.assessment.level);
        bump(&mut counts, ca.mac.assessment.level);
    }
    if let Some(cert) = &analysis.cert_analysis {
        bump(&mut counts, cert.key_risk.assessment.level);
        bump(&mut counts, cert.sig_risk.assessment.level);
    }

    let parts: Vec<String> = Risk::iter()
        .iter()
        .map(|&r| format!("{} {}", pal.risk_tag(r), counts[r.severity() as usize]))
        .collect();

    format!("{}\n  {}", render_section(pal, "RISK SUMMARY"), parts.join("   "))
}

fn render_recommendations(
    pal: &Palette,
    recs: &[crate::models::RiskAssessment],
) -> String {
    let mut lines = vec![render_section(pal, "RECOMMENDATIONS")];
    if recs.is_empty() {
        lines.push(format!(
            "  {}No recommendations \u{2014} all components quantum-safe!{}",
            pal.risk_escape(Risk::Safe),
            pal.reset()
        ));
    } else {
        for r in recs {
            if let Some(rec) = r.recommendation {
                lines.push(format!("  {}  {}", pal.risk_tag(r.level), rec));
            }
        }
    }
    lines.join("\n")
}

// ---------------------------------------------------------------------------
// Public report functions
// ---------------------------------------------------------------------------

/// Produce a human-readable terminal report.
pub fn report_text(analysis: &Analysis, color: Option<bool>) -> String {
    let pal = match color {
        Some(c) => Palette::new(c, supports_unicode()),
        None => Palette::auto(),
    };

    let mut sections: Vec<String> = vec![render_header(&pal, analysis)];

    if analysis.protocols.is_empty() && analysis.cipher_analyses.is_empty() {
        sections.push(format!(
            "{}\n  {}Could not establish any TLS connection to the target.{}",
            render_section(&pal, "CONNECTION FAILED"),
            pal.risk_escape(Risk::Crit),
            pal.reset()
        ));
        sections.push(String::new());
        return sections.join("\n\n");
    }

    if !analysis.protocols.is_empty() {
        sections.push(render_protocols(&pal, &analysis.protocols));
    }
    if !analysis.cipher_analyses.is_empty() {
        sections.push(render_ciphers(&pal, &analysis.cipher_analyses));
    }
    if let Some(cert) = &analysis.cert_analysis {
        sections.push(render_certificate(&pal, cert));
    }
    sections.push(render_summary(&pal, analysis));
    sections.push(render_recommendations(&pal, &analysis.recommendations));
    sections.push(String::new());

    sections.join("\n\n")
}

/// Produce a JSON report.
pub fn report_json(analysis: &Analysis) -> String {
    serde_json::to_string_pretty(analysis).expect("serialization cannot fail")
}

/// Produce a JSON array report for multiple targets.
pub fn report_json_multi(analyses: &[Analysis]) -> String {
    serde_json::to_string_pretty(analyses).expect("serialization cannot fail")
}
