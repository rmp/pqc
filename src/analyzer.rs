//! Analyze scan results against the PQC knowledge base.

use std::collections::HashSet;

use crate::knowledge;
use crate::models::{
    Analysis, CertAnalysis, CipherAnalysis, CipherInfo, ComponentRisk, ProtocolRisk, Risk,
    RiskAssessment, ScanResult,
};

// ---------------------------------------------------------------------------
// Cipher suite component extraction
// ---------------------------------------------------------------------------

fn extract_kex(name: &str) -> &'static str {
    const KEX_PREFIXES: &[(&str, &str)] = &[
        ("ECDHE-", "ECDHE"),
        ("ECDHE_", "ECDHE"),
        ("DHE-", "DHE"),
        ("DHE_", "DHE"),
        ("EDH-", "DHE"),
        ("ECDH-", "ECDH"),
        ("ECDH_", "ECDH"),
        ("DH-", "DH"),
        ("DH_", "DH"),
        ("PSK-", "PSK"),
        ("PSK_", "PSK"),
        ("SRP-", "SRP"),
    ];

    for &(prefix, kex) in KEX_PREFIXES {
        if name.starts_with(prefix) {
            return kex;
        }
    }

    let upper = name.to_uppercase();
    if name.starts_with("TLS_") {
        if upper.contains("MLKEM") || upper.contains("ML_KEM") {
            return "ML-KEM";
        }
        return "TLS1.3";
    }

    "RSA"
}

fn extract_auth(name: &str) -> &'static str {
    const AUTH_NAMES: &[&str] = &["RSA", "ECDSA", "DSS", "aNULL", "PSK"];
    const KEX_STRIP_PREFIXES: &[&str] = &[
        "ECDHE-", "DHE-", "EDH-", "ECDH-", "DH-", "PSK-", "SRP-",
    ];

    if name.starts_with("TLS_") {
        return "TLS1.3";
    }

    // Strip KEX prefix and check the next token
    for prefix in KEX_STRIP_PREFIXES {
        if let Some(rest) = name.strip_prefix(prefix) {
            let token = rest.split('-').next().unwrap_or("");
            if AUTH_NAMES.contains(&token) {
                return match token {
                    "aNULL" => "NULL",
                    other => {
                        // Return a 'static str from our known set
                        match other {
                            "RSA" => "RSA",
                            "ECDSA" => "ECDSA",
                            "DSS" => "DSS",
                            "PSK" => "PSK",
                            _ => "RSA",
                        }
                    }
                };
            }
        }
    }

    if name.contains("aNULL") {
        return "NULL";
    }

    "RSA"
}

fn extract_cipher(name: &str, bits: u32) -> (&'static str, &'static str) {
    let upper = name.to_uppercase();

    if upper.contains("CHACHA20") {
        return ("CHACHA20", "POLY1305");
    }

    if (upper.contains("NULL") && upper.contains("ENC")) || name.starts_with("TLS_NULL") {
        return ("NULL", "NONE");
    }

    // AES / CAMELLIA / ARIA — determine mode from cipher name
    for &prefix in &["AES", "CAMELLIA", "ARIA"] {
        if upper.contains(prefix) {
            let mode = if upper.contains("GCM") {
                "GCM"
            } else if upper.contains("CCM") {
                "CCM"
            } else {
                "CBC"
            };
            // The key label uses the bit count from the negotiated strength
            return (cipher_label(prefix, bits), mode);
        }
    }

    if upper.contains("3DES") || upper.contains("DES-CBC3") || upper.contains("DES_CBC3") {
        return ("3DES", "CBC");
    }
    if upper.contains("DES") {
        return ("DES", "CBC");
    }
    if upper.contains("RC4") {
        return ("RC4", "STREAM");
    }
    if upper.contains("RC2") {
        return ("RC2", "CBC");
    }
    if upper.contains("IDEA") {
        return ("IDEA", "CBC");
    }
    if upper.contains("SEED") {
        return ("SEED", "CBC");
    }

    ("UNKNOWN", "UNKNOWN")
}

/// Map a cipher family + bit count to a `&'static str` key used in the knowledge base.
fn cipher_label(prefix: &str, bits: u32) -> &'static str {
    match (prefix, bits) {
        ("AES", 128) => "AES-128",
        ("AES", 192) => "AES-192",
        ("AES", 256) => "AES-256",
        ("CAMELLIA", 128) => "CAMELLIA-128",
        ("CAMELLIA", 256) => "CAMELLIA-256",
        ("ARIA", 128) => "ARIA-128",
        ("ARIA", 256) => "ARIA-256",
        // Fallback: pick by bits
        ("AES", b) if b <= 128 => "AES-128",
        ("AES", _) => "AES-256",
        ("CAMELLIA", b) if b <= 128 => "CAMELLIA-128",
        ("CAMELLIA", _) => "CAMELLIA-256",
        ("ARIA", b) if b <= 128 => "ARIA-128",
        ("ARIA", _) => "ARIA-256",
        _ => "UNKNOWN",
    }
}

fn extract_mac(name: &str) -> &'static str {
    let upper = name.to_uppercase();

    if upper.contains("POLY1305") {
        return "POLY1305";
    }
    if upper.contains("GCM") || upper.contains("CCM") {
        return "AEAD";
    }

    // Scan tokens right-to-left for a hash name
    let normalized = name.replace('_', "-");
    let tokens: Vec<&str> = normalized.split('-').collect();
    for token in tokens.iter().rev() {
        match token.to_uppercase().as_str() {
            "SHA384" | "SHA512" => return if token.to_uppercase() == "SHA384" { "SHA384" } else { "SHA512" },
            "SHA256" => return "SHA256",
            "SHA" => return "SHA1",
            "MD5" => return "MD5",
            _ => {}
        }
    }

    "UNKNOWN"
}

// ---------------------------------------------------------------------------
// Risk assessment helpers
// ---------------------------------------------------------------------------

fn analyze_cipher(cipher: &CipherInfo, is_negotiated: bool) -> CipherAnalysis {
    let kex_name = extract_kex(&cipher.name);
    let auth_name = extract_auth(&cipher.name);
    let (cipher_name, _mode_name) = extract_cipher(&cipher.name, cipher.bits);
    let mac_name = extract_mac(&cipher.name);

    let kex_risk = if kex_name == "TLS1.3" {
        RiskAssessment {
            level: Risk::Crit,
            reason: "TLS 1.3 uses ECDHE/X25519 by default \u{2014} vulnerable to Shor's",
            recommendation: Some("Enable hybrid PQC key exchange (X25519+ML-KEM-768)"),
        }
    } else {
        knowledge::kex_risk(kex_name)
    };

    let auth_risk = if auth_name == "TLS1.3" {
        RiskAssessment {
            level: Risk::Crit,
            reason: "Authentication via certificate (typically ECDSA/RSA) \u{2014} quantum-vulnerable",
            recommendation: Some("Deploy ML-DSA (FIPS 204) certificates"),
        }
    } else {
        knowledge::auth_risk(auth_name)
    };

    CipherAnalysis {
        name: cipher.name.clone(),
        protocol: cipher.protocol.clone(),
        bits: cipher.bits,
        key_exchange: ComponentRisk {
            component: "Key Exchange",
            value: kex_name.to_string(),
            assessment: kex_risk,
        },
        authentication: ComponentRisk {
            component: "Authentication",
            value: auth_name.to_string(),
            assessment: auth_risk,
        },
        encryption: ComponentRisk {
            component: "Encryption",
            value: cipher_name.to_string(),
            assessment: knowledge::cipher_risk(cipher_name),
        },
        mac: ComponentRisk {
            component: "MAC/Hash",
            value: mac_name.to_string(),
            assessment: knowledge::hash_risk(mac_name),
        },
        is_negotiated,
    }
}

fn analyze_cert(cert: &crate::models::CertInfo) -> CertAnalysis {
    // Look up exact OID name first, fall back to substring matching
    let sig_risk = knowledge::cert_sig_risk(&cert.sig_algorithm).unwrap_or_else(|| {
        let upper = cert.sig_algorithm.to_uppercase();
        if upper.contains("RSA") {
            RiskAssessment {
                level: Risk::Crit,
                reason: "RSA-based signature; quantum-vulnerable",
                recommendation: Some("Re-issue with ML-DSA (FIPS 204)"),
            }
        } else if upper.contains("ECDSA") || upper.contains("EC") {
            RiskAssessment {
                level: Risk::Crit,
                reason: "ECDSA-based signature; quantum-vulnerable",
                recommendation: Some("Re-issue with ML-DSA (FIPS 204)"),
            }
        } else {
            knowledge::UNKNOWN
        }
    });

    let key_risk = knowledge::cert_key_risk(&cert.key_type);

    CertAnalysis {
        subject: cert.subject.clone(),
        issuer: cert.issuer.clone(),
        not_before: cert.not_before.clone(),
        not_after: cert.not_after.clone(),
        san: cert.san.clone(),
        key_risk: ComponentRisk {
            component: "Public Key",
            value: format!("{} {}-bit", cert.key_type, cert.key_size),
            assessment: key_risk,
        },
        sig_risk: ComponentRisk {
            component: "Signature",
            value: cert.sig_algorithm.clone(),
            assessment: sig_risk,
        },
    }
}

// ---------------------------------------------------------------------------
// Recommendation deduplication
// ---------------------------------------------------------------------------

fn collect_recommendations(
    protocols: &[ProtocolRisk],
    cipher_analyses: &[CipherAnalysis],
    cert_analysis: Option<&CertAnalysis>,
) -> Vec<RiskAssessment> {
    let mut seen: HashSet<&'static str> = HashSet::new();
    let mut recs: Vec<RiskAssessment> = Vec::new();

    // Collect all assessments in display order
    let mut all: Vec<RiskAssessment> = Vec::new();
    for p in protocols {
        if let Some(a) = p.assessment {
            all.push(a);
        }
    }
    for ca in cipher_analyses {
        all.push(ca.key_exchange.assessment);
        all.push(ca.authentication.assessment);
        all.push(ca.encryption.assessment);
        all.push(ca.mac.assessment);
    }
    if let Some(cert) = cert_analysis {
        all.push(cert.key_risk.assessment);
        all.push(cert.sig_risk.assessment);
    }

    for a in all {
        if let Some(rec) = a.recommendation {
            if seen.insert(rec) {
                recs.push(a);
            }
        }
    }

    recs.sort_by_key(|r| r.level);
    recs
}

// ---------------------------------------------------------------------------
// Main analysis entry point
// ---------------------------------------------------------------------------

pub fn analyze(scan_result: &ScanResult) -> Analysis {
    let any_supported = scan_result.protocols.values().any(|&v| v);

    // Protocol risk table
    let mut protocols: Vec<ProtocolRisk> = Vec::new();
    if any_supported {
        for &name in &["TLSv1.3", "TLSv1.2", "TLSv1.1", "TLSv1"] {
            let supported = *scan_result.protocols.get(name).unwrap_or(&false);
            let assessment = if supported {
                knowledge::protocol_risk(name)
            } else {
                None
            };
            protocols.push(ProtocolRisk {
                protocol: name.to_string(),
                supported,
                assessment,
            });
        }
    }

    // Cipher analyses
    let negotiated_name = scan_result.negotiated.as_ref().map(|c| c.name.as_str());
    let cipher_analyses: Vec<CipherAnalysis> = if !scan_result.ciphers.is_empty() {
        scan_result
            .ciphers
            .iter()
            .map(|c| analyze_cipher(c, Some(c.name.as_str()) == negotiated_name))
            .collect()
    } else if let Some(neg) = &scan_result.negotiated {
        vec![analyze_cipher(neg, true)]
    } else {
        vec![]
    };

    // Certificate analysis
    let cert_analysis = scan_result.certificate.as_ref().map(|c| analyze_cert(c));

    // Recommendations
    let recommendations =
        collect_recommendations(&protocols, &cipher_analyses, cert_analysis.as_ref());

    // Overall risk = minimum (worst) risk across all components
    let mut all_risks: Vec<Risk> = Vec::new();
    for p in &protocols {
        if let Some(a) = p.assessment {
            all_risks.push(a.level);
        }
    }
    for ca in &cipher_analyses {
        all_risks.push(ca.key_exchange.assessment.level);
        all_risks.push(ca.authentication.assessment.level);
        all_risks.push(ca.encryption.assessment.level);
        all_risks.push(ca.mac.assessment.level);
    }
    if let Some(cert) = &cert_analysis {
        all_risks.push(cert.key_risk.assessment.level);
        all_risks.push(cert.sig_risk.assessment.level);
    }
    let overall_risk = all_risks.iter().copied().min();

    Analysis {
        host: scan_result.host.clone(),
        port: scan_result.port,
        scan_time: chrono::Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string(),
        protocols,
        cipher_analyses,
        cert_analysis,
        recommendations,
        overall_risk,
    }
}
