//! Format analysis results for terminal and JSON output.

use std::io::IsTerminal;

use crate::models::{
    Analysis, CertAnalysis, CipherAnalysis, ComponentRisk, KexAnalysis, ProtocolRisk, Risk,
    SshAnalysis,
};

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
    let verdict = |r: Option<Risk>, note: &str| match r {
        Some(r) => format!("{} {} {}", pal.risk_tag(r), pal.risk_icon(r), note),
        None => "N/A".to_string(),
    };
    let kex_note = match analysis.kex_verdict {
        Some(Risk::Safe) => "post-quantum key exchange available",
        Some(_) => "recorded traffic can be decrypted later; fixable today",
        None => "",
    };
    let auth_note = match analysis.auth_verdict {
        Some(Risk::Safe) => "post-quantum signatures",
        Some(_) if analysis.service == "ssh" => "classical host keys; replace when the server offers a post-quantum one",
        Some(_) => "classical signatures; replace when post-quantum certificates are issued",
        None => "",
    };
    let overall = match analysis.overall_risk {
        Some(r) => format!("{} {}", pal.risk_tag(r), pal.risk_icon(r)),
        None => "N/A (connection failed)".to_string(),
    };
    format!(
        "\n{}pqc - Post-Quantum Cryptography Analyzer{}\n{}\n\n  Target:  {}:{} ({})\n  Scanned: {}\n\n  Key exchange: {}\n  Signatures:   {}\n  Overall: {}\n",
        pal.bold(),
        pal.reset(),
        "=".repeat(50),
        analysis.host,
        analysis.port,
        analysis.service,
        analysis.scan_time,
        verdict(analysis.kex_verdict, kex_note),
        verdict(analysis.auth_verdict, auth_note),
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

fn render_key_exchange(pal: &Palette, kex: &KexAnalysis) -> String {
    let mut lines = vec![render_section(pal, "KEY EXCHANGE (TLS 1.3 GROUPS)")];
    if let Some(neg) = &kex.negotiated {
        lines.push(render_component(pal, neg));
    }
    if !kex.pq_groups_probed.is_empty() {
        let accepted = if kex.pq_groups_accepted.is_empty() {
            format!("none of {} offered", kex.pq_groups_probed.len())
        } else {
            kex.pq_groups_accepted.join(", ")
        };
        lines.push(format!("    {:<16}{}", "PQ accepted", accepted));
    }
    match kex.pq_kex_supported {
        Some(true) => lines.push(format!(
            "    {:<16}{} {} Server completes a post-quantum key exchange",
            "PQ key exchange",
            pal.risk_tag(Risk::Safe),
            pal.risk_icon(Risk::Safe),
        )),
        Some(false) => lines.push(format!(
            "    {:<16}{} {} No ML-KEM group accepted \u{2014} harvest-now-decrypt-later exposure",
            "PQ key exchange",
            pal.risk_tag(Risk::Crit),
            pal.risk_icon(Risk::Crit),
        )),
        None => {}
    }
    lines.join("\n")
}

fn render_chain(pal: &Palette, chain: &[CertAnalysis]) -> String {
    let mut lines = vec![render_section(pal, "CERTIFICATE CHAIN")];
    for (i, cert) in chain.iter().enumerate() {
        lines.push(format!("\n  [{}] {}", i + 1, cert.subject));
        lines.push(format!("      Issuer:  {}", cert.issuer));
        lines.push(format!("      Expires: {}", cert.not_after));
        lines.push(render_component(pal, &cert.key_risk));
        lines.push(render_component(pal, &cert.sig_risk));
    }
    lines.join("\n")
}

fn render_ssh(pal: &Palette, ssh: &SshAnalysis) -> String {
    let mut lines = vec![
        render_section(pal, "SSH ALGORITHMS"),
        format!("  Server:    {}", ssh.banner),
    ];
    for (title, items) in [
        ("Key exchange (the client picks the first it shares)", &ssh.kex),
        ("Host keys", &ssh.host_keys),
        ("Encryption", &ssh.ciphers),
    ] {
        lines.push(format!("\n  {}{}{}", pal.bold(), title, pal.reset()));
        for c in items {
            lines.push(format!(
                "    {:<46}{} {} {}",
                c.value,
                pal.risk_tag(c.assessment.level),
                pal.risk_icon(c.assessment.level),
                c.assessment.reason,
            ));
        }
    }
    lines.join("\n")
}

fn render_legacy(pal: &Palette, legacy: &[String]) -> String {
    let mut lines = vec![render_section(pal, "WEAK TODAY (NOT ONLY AGAINST QUANTUM)")];
    for item in legacy {
        lines.push(format!(
            "  {} {} {}",
            pal.risk_tag(Risk::High),
            pal.risk_icon(Risk::High),
            item
        ));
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
    for cert in analysis.cert_analysis.iter().chain(&analysis.chain) {
        bump(&mut counts, cert.key_risk.assessment.level);
        bump(&mut counts, cert.sig_risk.assessment.level);
    }
    if let Some(sig) = &analysis.handshake_signature {
        bump(&mut counts, sig.assessment.level);
    }
    if let Some(ssh) = &analysis.ssh {
        for c in ssh.kex.iter().chain(&ssh.host_keys).chain(&ssh.ciphers) {
            bump(&mut counts, c.assessment.level);
        }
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

    if analysis.protocols.is_empty() && analysis.cipher_analyses.is_empty() && analysis.ssh.is_none() {
        sections.push(format!(
            "{}\n  {}Could not establish any {} connection to the target.{}",
            render_section(&pal, "CONNECTION FAILED"),
            pal.risk_escape(Risk::Crit),
            if analysis.service == "ssh" { "SSH" } else { "TLS" },
            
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
    if analysis.key_exchange.pq_kex_supported.is_some() && analysis.ssh.is_none() {
        sections.push(render_key_exchange(&pal, &analysis.key_exchange));
    }
    if let Some(ssh) = &analysis.ssh {
        sections.push(render_ssh(&pal, ssh));
    }
    if let Some(cert) = &analysis.cert_analysis {
        let mut section = render_certificate(&pal, cert);
        if let Some(sig) = &analysis.handshake_signature {
            section.push_str(&format!("\n  {}", render_component(&pal, sig).trim_start()));
        }
        sections.push(section);
    }
    if !analysis.chain.is_empty() {
        sections.push(render_chain(&pal, &analysis.chain));
    }
    if !analysis.legacy.is_empty() {
        sections.push(render_legacy(&pal, &analysis.legacy));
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{ComponentRisk, RiskAssessment};

    fn make_analysis(
        host: &str,
        port: u16,
        overall: Option<Risk>,
        protocols: Vec<ProtocolRisk>,
        cipher_analyses: Vec<CipherAnalysis>,
        cert_analysis: Option<CertAnalysis>,
        recommendations: Vec<RiskAssessment>,
    ) -> Analysis {
        Analysis {
            host: host.to_string(),
            port,
            scan_time: "2024-01-01 00:00:00 UTC".to_string(),
            protocols,
            cipher_analyses,
            service: "tls".to_string(),
            key_exchange: Default::default(),
            cert_analysis,
            chain: vec![],
            handshake_signature: None,
            ssh: None,
            legacy: vec![],
            recommendations,
            kex_verdict: None,
            auth_verdict: None,
            overall_risk: overall,
        }
    }

    fn make_component(
        component: &'static str,
        value: &str,
        level: Risk,
        reason: &'static str,
    ) -> ComponentRisk {
        ComponentRisk {
            component,
            value: value.to_string(),
            assessment: RiskAssessment {
                level,
                reason,
                recommendation: None,
            },
        }
    }

    fn make_cipher_analysis(name: &str, protocol: &str, bits: u32, is_negotiated: bool) -> CipherAnalysis {
        CipherAnalysis {
            name: name.to_string(),
            protocol: protocol.to_string(),
            bits,
            key_exchange: make_component("Key Exchange", "ECDHE", Risk::Crit, "test"),
            authentication: make_component("Authentication", "RSA", Risk::Crit, "test"),
            encryption: make_component("Encryption", "AES-256", Risk::Safe, "test"),
            mac: make_component("MAC/Hash", "AEAD", Risk::Safe, "test"),
            is_negotiated,
        }
    }

    // -- report_text --

    #[test]
    fn text_report_contains_header() {
        let a = make_analysis("example.com", 443, Some(Risk::Crit), vec![], vec![], None, vec![]);
        let text = report_text(&a, Some(false));
        assert!(text.contains("pqc - Post-Quantum Cryptography Analyzer"));
        assert!(text.contains("example.com:443"));
    }

    #[test]
    fn text_report_connection_failed() {
        let a = make_analysis("dead.host", 443, None, vec![], vec![], None, vec![]);
        let text = report_text(&a, Some(false));
        assert!(text.contains("CONNECTION FAILED"));
        assert!(text.contains("Could not establish any TLS connection"));
    }

    #[test]
    fn text_report_no_color() {
        let protos = vec![ProtocolRisk {
            protocol: "TLSv1.3".to_string(),
            supported: true,
            assessment: Some(RiskAssessment {
                level: Risk::Safe,
                reason: "Current best protocol",
                recommendation: None,
            }),
        }];
        let ciphers = vec![make_cipher_analysis("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256, true)];
        let a = make_analysis("example.com", 443, Some(Risk::Crit), protos, ciphers, None, vec![]);
        let text = report_text(&a, Some(false));
        assert!(!text.contains("\x1b["), "no-color output should have no ANSI escapes");
    }

    #[test]
    fn text_report_with_color() {
        let protos = vec![ProtocolRisk {
            protocol: "TLSv1.3".to_string(),
            supported: true,
            assessment: Some(RiskAssessment {
                level: Risk::Safe,
                reason: "Current best protocol",
                recommendation: None,
            }),
        }];
        let ciphers = vec![make_cipher_analysis("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256, true)];
        let a = make_analysis("example.com", 443, Some(Risk::Crit), protos, ciphers, None, vec![]);
        let text = report_text(&a, Some(true));
        assert!(text.contains("\x1b["), "color output should have ANSI escapes");
    }

    #[test]
    fn text_report_protocols_section() {
        let protos = vec![
            ProtocolRisk {
                protocol: "TLSv1.3".to_string(),
                supported: true,
                assessment: Some(RiskAssessment {
                    level: Risk::Safe,
                    reason: "Current best protocol",
                    recommendation: None,
                }),
            },
            ProtocolRisk {
                protocol: "TLSv1.2".to_string(),
                supported: false,
                assessment: None,
            },
        ];
        let ciphers = vec![make_cipher_analysis("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256, true)];
        let a = make_analysis("example.com", 443, Some(Risk::Safe), protos, ciphers, None, vec![]);
        let text = report_text(&a, Some(false));
        assert!(text.contains("PROTOCOLS"));
        assert!(text.contains("TLSv1.3"));
        assert!(text.contains("supported"));
        assert!(text.contains("not offered"));
    }

    #[test]
    fn text_report_cipher_negotiated_marker() {
        let ciphers = vec![
            make_cipher_analysis("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256, true),
            make_cipher_analysis("ECDHE-RSA-AES128-SHA256", "TLSv1.2", 128, false),
        ];
        let a = make_analysis("example.com", 443, Some(Risk::Crit), vec![], ciphers, None, vec![]);
        let text = report_text(&a, Some(false));
        assert!(text.contains("[negotiated]"));
    }

    #[test]
    fn text_report_certificate_section() {
        let cert = CertAnalysis {
            subject: "CN=example.com".to_string(),
            issuer: "CN=Test CA".to_string(),
            not_before: "2024-01-01T00:00:00Z".to_string(),
            not_after: "2025-01-01T00:00:00Z".to_string(),
            san: vec!["example.com".to_string(), "*.example.com".to_string()],
            key_risk: make_component("Public Key", "RSA 2048-bit", Risk::Crit, "quantum-vulnerable"),
            sig_risk: make_component("Signature", "sha256WithRSA", Risk::Crit, "quantum-vulnerable"),
        };
        let ciphers = vec![make_cipher_analysis("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256, true)];
        let a = make_analysis("example.com", 443, Some(Risk::Crit), vec![], ciphers, Some(cert), vec![]);
        let text = report_text(&a, Some(false));
        assert!(text.contains("CERTIFICATE"));
        assert!(text.contains("CN=example.com"));
        assert!(text.contains("CN=Test CA"));
    }

    #[test]
    fn text_report_many_sans_truncated() {
        let sans: Vec<String> = (0..10).map(|i| format!("host{}.example.com", i)).collect();
        let cert = CertAnalysis {
            subject: "CN=example.com".to_string(),
            issuer: "CN=CA".to_string(),
            not_before: "2024-01-01T00:00:00Z".to_string(),
            not_after: "2025-01-01T00:00:00Z".to_string(),
            san: sans,
            key_risk: make_component("Public Key", "RSA 2048", Risk::Crit, "test"),
            sig_risk: make_component("Signature", "sha256WithRSA", Risk::Crit, "test"),
        };
        let ciphers = vec![make_cipher_analysis("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256, true)];
        let a = make_analysis("example.com", 443, Some(Risk::Crit), vec![], ciphers, Some(cert), vec![]);
        let text = report_text(&a, Some(false));
        assert!(text.contains("and 5 more"));
    }

    #[test]
    fn text_report_recommendations_section() {
        let recs = vec![RiskAssessment {
            level: Risk::Crit,
            reason: "test",
            recommendation: Some("Use PQC algorithms"),
        }];
        let ciphers = vec![make_cipher_analysis("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256, true)];
        let a = make_analysis("example.com", 443, Some(Risk::Crit), vec![], ciphers, None, recs);
        let text = report_text(&a, Some(false));
        assert!(text.contains("RECOMMENDATIONS"));
        assert!(text.contains("Use PQC algorithms"));
    }

    #[test]
    fn text_report_empty_recommendations() {
        let protos = vec![ProtocolRisk {
            protocol: "TLSv1.3".to_string(),
            supported: true,
            assessment: Some(RiskAssessment {
                level: Risk::Safe,
                reason: "best",
                recommendation: None,
            }),
        }];
        let ciphers = vec![make_cipher_analysis("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256, true)];
        let a = make_analysis("example.com", 443, Some(Risk::Safe), protos, ciphers, None, vec![]);
        let text = report_text(&a, Some(false));
        assert!(text.contains("No recommendations"));
    }

    #[test]
    fn text_report_risk_summary() {
        let protos = vec![ProtocolRisk {
            protocol: "TLSv1.3".to_string(),
            supported: true,
            assessment: Some(RiskAssessment {
                level: Risk::Safe,
                reason: "best",
                recommendation: None,
            }),
        }];
        let ciphers = vec![make_cipher_analysis("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256, true)];
        let a = make_analysis("example.com", 443, Some(Risk::Safe), protos, ciphers, None, vec![]);
        let text = report_text(&a, Some(false));
        assert!(text.contains("RISK SUMMARY"));
    }

    // -- report_json --

    #[test]
    fn json_report_valid() {
        let a = make_analysis("example.com", 443, Some(Risk::Crit), vec![], vec![], None, vec![]);
        let json_str = report_json(&a);
        let parsed: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(parsed["host"], "example.com");
        assert_eq!(parsed["port"], 443);
        assert_eq!(parsed["overall_risk"], "CRIT");
    }

    #[test]
    fn json_report_null_overall_risk() {
        let a = make_analysis("example.com", 443, None, vec![], vec![], None, vec![]);
        let json_str = report_json(&a);
        let parsed: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert!(parsed["overall_risk"].is_null());
    }

    #[test]
    fn json_report_ciphers_present() {
        let ciphers = vec![make_cipher_analysis("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256, true)];
        let a = make_analysis("example.com", 443, Some(Risk::Crit), vec![], ciphers, None, vec![]);
        let json_str = report_json(&a);
        let parsed: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        let cas = parsed["cipher_analyses"].as_array().unwrap();
        assert_eq!(cas.len(), 1);
        assert_eq!(cas[0]["name"], "TLS_AES_256_GCM_SHA384");
        assert!(cas[0]["is_negotiated"].as_bool().unwrap());
    }

    // -- report_json_multi --

    #[test]
    fn json_multi_report_valid_array() {
        let a1 = make_analysis("host1.com", 443, Some(Risk::Safe), vec![], vec![], None, vec![]);
        let a2 = make_analysis("host2.com", 8443, Some(Risk::Crit), vec![], vec![], None, vec![]);
        let json_str = report_json_multi(&[a1, a2]);
        let parsed: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        let arr = parsed.as_array().unwrap();
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0]["host"], "host1.com");
        assert_eq!(arr[1]["host"], "host2.com");
    }

    #[test]
    fn json_multi_empty() {
        let json_str = report_json_multi(&[]);
        let parsed: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert!(parsed.as_array().unwrap().is_empty());
    }

    // -- Palette --

    #[test]
    fn palette_no_color_empty_escapes() {
        let pal = Palette::new(false, false);
        assert_eq!(pal.bold(), "");
        assert_eq!(pal.dim(), "");
        assert_eq!(pal.reset(), "");
        assert_eq!(pal.risk_escape(Risk::Crit), "");
    }

    #[test]
    fn palette_color_has_escapes() {
        let pal = Palette::new(true, true);
        assert!(!pal.bold().is_empty());
        assert!(!pal.dim().is_empty());
        assert!(!pal.reset().is_empty());
        assert!(!pal.risk_escape(Risk::Crit).is_empty());
    }

    #[test]
    fn palette_risk_tag_no_color() {
        let pal = Palette::new(false, false);
        let tag = pal.risk_tag(Risk::Crit);
        assert!(tag.contains("CRIT"));
        assert!(!tag.contains("\x1b["));
    }

    #[test]
    fn palette_risk_icons_unicode() {
        let pal = Palette::new(false, true);
        assert_eq!(pal.risk_icon(Risk::Crit), "\u{2717}");
        assert_eq!(pal.risk_icon(Risk::Safe), "\u{2713}");
    }

    #[test]
    fn palette_risk_icons_ascii() {
        let pal = Palette::new(false, false);
        assert_eq!(pal.risk_icon(Risk::Crit), "X");
        assert_eq!(pal.risk_icon(Risk::High), "!");
        assert_eq!(pal.risk_icon(Risk::Med), "~");
        assert_eq!(pal.risk_icon(Risk::Low), "o");
        assert_eq!(pal.risk_icon(Risk::Safe), "V");
    }

    #[test]
    fn palette_rule_unicode() {
        let pal = Palette::new(false, true);
        let rule = pal.rule(5);
        assert_eq!(rule.chars().count(), 5);
        assert!(rule.contains('\u{2500}'));
    }

    #[test]
    fn palette_rule_ascii() {
        let pal = Palette::new(false, false);
        let rule = pal.rule(5);
        assert_eq!(rule, "-----");
    }

    // -- risk_color --

    #[test]
    fn risk_color_all_variants() {
        assert_eq!(risk_color(Risk::Crit), RED_BOLD);
        assert_eq!(risk_color(Risk::High), RED);
        assert_eq!(risk_color(Risk::Med), YELLOW);
        assert_eq!(risk_color(Risk::Low), BLUE);
        assert_eq!(risk_color(Risk::Safe), GREEN);
    }
}
