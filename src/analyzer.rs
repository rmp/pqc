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

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    // -----------------------------------------------------------------------
    // extract_kex
    // -----------------------------------------------------------------------

    #[test]
    fn kex_ecdhe_prefix() {
        assert_eq!(extract_kex("ECDHE-RSA-AES128-GCM-SHA256"), "ECDHE");
        assert_eq!(extract_kex("ECDHE_RSA_AES_128_GCM_SHA256"), "ECDHE");
    }

    #[test]
    fn kex_dhe_prefix() {
        assert_eq!(extract_kex("DHE-RSA-AES256-SHA256"), "DHE");
        assert_eq!(extract_kex("DHE_RSA_AES_256_SHA256"), "DHE");
        assert_eq!(extract_kex("EDH-RSA-DES-CBC3-SHA"), "DHE");
    }

    #[test]
    fn kex_ecdh_prefix() {
        assert_eq!(extract_kex("ECDH-ECDSA-AES128-SHA"), "ECDH");
        assert_eq!(extract_kex("ECDH_ECDSA_AES_128_SHA"), "ECDH");
    }

    #[test]
    fn kex_dh_prefix() {
        assert_eq!(extract_kex("DH-RSA-AES256-SHA"), "DH");
        assert_eq!(extract_kex("DH_RSA_AES_256_SHA"), "DH");
    }

    #[test]
    fn kex_psk_prefix() {
        assert_eq!(extract_kex("PSK-AES128-CBC-SHA"), "PSK");
    }

    #[test]
    fn kex_srp_prefix() {
        assert_eq!(extract_kex("SRP-RSA-AES-128-CBC-SHA"), "SRP");
    }

    #[test]
    fn kex_tls13_default() {
        assert_eq!(extract_kex("TLS_AES_256_GCM_SHA384"), "TLS1.3");
        assert_eq!(extract_kex("TLS_CHACHA20_POLY1305_SHA256"), "TLS1.3");
    }

    #[test]
    fn kex_tls13_mlkem() {
        assert_eq!(extract_kex("TLS_MLKEM768_AES_256_GCM_SHA384"), "ML-KEM");
        assert_eq!(extract_kex("TLS_ML_KEM_768"), "ML-KEM");
    }

    #[test]
    fn kex_bare_cipher_defaults_rsa() {
        assert_eq!(extract_kex("AES128-SHA"), "RSA");
        assert_eq!(extract_kex("DES-CBC3-SHA"), "RSA");
    }

    // -----------------------------------------------------------------------
    // extract_auth
    // -----------------------------------------------------------------------

    #[test]
    fn auth_ecdhe_rsa() {
        assert_eq!(extract_auth("ECDHE-RSA-AES128-GCM-SHA256"), "RSA");
    }

    #[test]
    fn auth_ecdhe_ecdsa() {
        assert_eq!(extract_auth("ECDHE-ECDSA-AES256-GCM-SHA384"), "ECDSA");
    }

    #[test]
    fn auth_dhe_dss() {
        assert_eq!(extract_auth("DHE-DSS-AES128-SHA"), "DSS");
    }

    #[test]
    fn auth_anull() {
        assert_eq!(extract_auth("ECDHE-aNULL-AES128"), "NULL");
        assert_eq!(extract_auth("ADH-aNULL-RC4"), "NULL");
    }

    #[test]
    fn auth_tls13() {
        assert_eq!(extract_auth("TLS_AES_256_GCM_SHA384"), "TLS1.3");
    }

    #[test]
    fn auth_bare_defaults_rsa() {
        assert_eq!(extract_auth("AES128-SHA"), "RSA");
    }

    // -----------------------------------------------------------------------
    // extract_cipher
    // -----------------------------------------------------------------------

    #[test]
    fn cipher_chacha20() {
        let (cipher, mode) = extract_cipher("ECDHE-RSA-CHACHA20-POLY1305", 256);
        assert_eq!(cipher, "CHACHA20");
        assert_eq!(mode, "POLY1305");
    }

    #[test]
    fn cipher_aes256_gcm() {
        let (cipher, mode) = extract_cipher("ECDHE-RSA-AES256-GCM-SHA384", 256);
        assert_eq!(cipher, "AES-256");
        assert_eq!(mode, "GCM");
    }

    #[test]
    fn cipher_aes128_cbc() {
        let (cipher, mode) = extract_cipher("ECDHE-RSA-AES128-SHA256", 128);
        assert_eq!(cipher, "AES-128");
        assert_eq!(mode, "CBC");
    }

    #[test]
    fn cipher_aes128_gcm() {
        let (cipher, mode) = extract_cipher("TLS_AES_128_GCM_SHA256", 128);
        assert_eq!(cipher, "AES-128");
        assert_eq!(mode, "GCM");
    }

    #[test]
    fn cipher_aes256_ccm() {
        let (cipher, mode) = extract_cipher("TLS_AES_256_CCM_SHA384", 256);
        assert_eq!(cipher, "AES-256");
        assert_eq!(mode, "CCM");
    }

    #[test]
    fn cipher_3des() {
        let (cipher, mode) = extract_cipher("DES-CBC3-SHA", 112);
        assert_eq!(cipher, "3DES");
        assert_eq!(mode, "CBC");
    }

    #[test]
    fn cipher_des() {
        let (cipher, mode) = extract_cipher("DES-CBC-SHA", 56);
        assert_eq!(cipher, "DES");
        assert_eq!(mode, "CBC");
    }

    #[test]
    fn cipher_rc4() {
        let (cipher, mode) = extract_cipher("RC4-SHA", 128);
        assert_eq!(cipher, "RC4");
        assert_eq!(mode, "STREAM");
    }

    #[test]
    fn cipher_rc2() {
        let (cipher, mode) = extract_cipher("EXP-RC2-CBC-MD5", 40);
        assert_eq!(cipher, "RC2");
        assert_eq!(mode, "CBC");
    }

    #[test]
    fn cipher_idea() {
        let (cipher, mode) = extract_cipher("IDEA-CBC-SHA", 128);
        assert_eq!(cipher, "IDEA");
        assert_eq!(mode, "CBC");
    }

    #[test]
    fn cipher_seed() {
        let (cipher, mode) = extract_cipher("SEED-SHA", 128);
        assert_eq!(cipher, "SEED");
        assert_eq!(mode, "CBC");
    }

    #[test]
    fn cipher_camellia128() {
        let (cipher, mode) = extract_cipher("CAMELLIA128-SHA", 128);
        assert_eq!(cipher, "CAMELLIA-128");
        assert_eq!(mode, "CBC");
    }

    #[test]
    fn cipher_camellia256() {
        let (cipher, mode) = extract_cipher("CAMELLIA256-SHA", 256);
        assert_eq!(cipher, "CAMELLIA-256");
        assert_eq!(mode, "CBC");
    }

    #[test]
    fn cipher_aria128_gcm() {
        let (cipher, mode) = extract_cipher("ARIA128-GCM-SHA256", 128);
        assert_eq!(cipher, "ARIA-128");
        assert_eq!(mode, "GCM");
    }

    #[test]
    fn cipher_null_enc() {
        let (cipher, mode) = extract_cipher("NULL-ENC-SHA256", 0);
        assert_eq!(cipher, "NULL");
        assert_eq!(mode, "NONE");
    }

    #[test]
    fn cipher_tls_null() {
        let (cipher, mode) = extract_cipher("TLS_NULL_WITH_NULL_NULL", 0);
        assert_eq!(cipher, "NULL");
        assert_eq!(mode, "NONE");
    }

    #[test]
    fn cipher_unknown_returns_unknown() {
        let (cipher, mode) = extract_cipher("TOTALLY_UNKNOWN_THING", 128);
        assert_eq!(cipher, "UNKNOWN");
        assert_eq!(mode, "UNKNOWN");
    }

    // -----------------------------------------------------------------------
    // cipher_label
    // -----------------------------------------------------------------------

    #[test]
    fn cipher_label_aes_exact() {
        assert_eq!(cipher_label("AES", 128), "AES-128");
        assert_eq!(cipher_label("AES", 192), "AES-192");
        assert_eq!(cipher_label("AES", 256), "AES-256");
    }

    #[test]
    fn cipher_label_aes_fallback() {
        assert_eq!(cipher_label("AES", 64), "AES-128");
        assert_eq!(cipher_label("AES", 512), "AES-256");
    }

    #[test]
    fn cipher_label_camellia() {
        assert_eq!(cipher_label("CAMELLIA", 128), "CAMELLIA-128");
        assert_eq!(cipher_label("CAMELLIA", 256), "CAMELLIA-256");
        assert_eq!(cipher_label("CAMELLIA", 64), "CAMELLIA-128");
        assert_eq!(cipher_label("CAMELLIA", 512), "CAMELLIA-256");
    }

    #[test]
    fn cipher_label_aria() {
        assert_eq!(cipher_label("ARIA", 128), "ARIA-128");
        assert_eq!(cipher_label("ARIA", 256), "ARIA-256");
    }

    #[test]
    fn cipher_label_unknown_prefix() {
        assert_eq!(cipher_label("BLOWFISH", 128), "UNKNOWN");
    }

    // -----------------------------------------------------------------------
    // extract_mac
    // -----------------------------------------------------------------------

    #[test]
    fn mac_poly1305() {
        assert_eq!(extract_mac("ECDHE-RSA-CHACHA20-POLY1305"), "POLY1305");
    }

    #[test]
    fn mac_aead_gcm() {
        assert_eq!(extract_mac("ECDHE-RSA-AES256-GCM-SHA384"), "AEAD");
    }

    #[test]
    fn mac_aead_ccm() {
        assert_eq!(extract_mac("TLS_AES_128_CCM_SHA256"), "AEAD");
    }

    #[test]
    fn mac_sha384_suffix() {
        assert_eq!(extract_mac("ECDHE-RSA-AES256-SHA384"), "SHA384");
    }

    #[test]
    fn mac_sha256_suffix() {
        assert_eq!(extract_mac("ECDHE-RSA-AES128-SHA256"), "SHA256");
    }

    #[test]
    fn mac_sha1_as_sha() {
        assert_eq!(extract_mac("AES128-SHA"), "SHA1");
        assert_eq!(extract_mac("DES-CBC3-SHA"), "SHA1");
    }

    #[test]
    fn mac_md5() {
        assert_eq!(extract_mac("DES-CBC-MD5"), "MD5");
    }

    #[test]
    fn mac_sha512() {
        assert_eq!(extract_mac("SOME-CIPHER-SHA512"), "SHA512");
    }

    #[test]
    fn mac_unknown() {
        assert_eq!(extract_mac("UNKNOWN-CIPHER"), "UNKNOWN");
    }

    // -----------------------------------------------------------------------
    // analyze_cipher (integration of extraction + risk lookup)
    // -----------------------------------------------------------------------

    fn make_cipher(name: &str, protocol: &str, bits: u32) -> CipherInfo {
        CipherInfo {
            name: name.to_string(),
            protocol: protocol.to_string(),
            bits,
        }
    }

    #[test]
    fn analyze_cipher_tls13_aes256() {
        let ci = make_cipher("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256);
        let ca = analyze_cipher(&ci, true);
        assert!(ca.is_negotiated);
        assert_eq!(ca.key_exchange.value, "TLS1.3");
        assert_eq!(ca.key_exchange.assessment.level, Risk::Crit);
        assert_eq!(ca.authentication.value, "TLS1.3");
        assert_eq!(ca.encryption.value, "AES-256");
        assert_eq!(ca.encryption.assessment.level, Risk::Safe);
        assert_eq!(ca.mac.value, "AEAD");
        assert_eq!(ca.mac.assessment.level, Risk::Safe);
    }

    #[test]
    fn analyze_cipher_ecdhe_rsa_aes128_cbc() {
        let ci = make_cipher("ECDHE-RSA-AES128-SHA256", "TLSv1.2", 128);
        let ca = analyze_cipher(&ci, false);
        assert!(!ca.is_negotiated);
        assert_eq!(ca.key_exchange.value, "ECDHE");
        assert_eq!(ca.key_exchange.assessment.level, Risk::Crit);
        assert_eq!(ca.authentication.value, "RSA");
        assert_eq!(ca.authentication.assessment.level, Risk::Crit);
        assert_eq!(ca.encryption.value, "AES-128");
        assert_eq!(ca.encryption.assessment.level, Risk::Med);
        assert_eq!(ca.mac.value, "SHA256");
        assert_eq!(ca.mac.assessment.level, Risk::Low);
    }

    #[test]
    fn analyze_cipher_chacha20() {
        let ci = make_cipher("ECDHE-ECDSA-CHACHA20-POLY1305", "TLSv1.2", 256);
        let ca = analyze_cipher(&ci, false);
        assert_eq!(ca.encryption.value, "CHACHA20");
        assert_eq!(ca.encryption.assessment.level, Risk::Safe);
        assert_eq!(ca.mac.value, "POLY1305");
        assert_eq!(ca.mac.assessment.level, Risk::Safe);
    }

    #[test]
    fn analyze_cipher_rc4() {
        let ci = make_cipher("RC4-SHA", "SSLv3", 128);
        let ca = analyze_cipher(&ci, false);
        assert_eq!(ca.key_exchange.value, "RSA");
        assert_eq!(ca.encryption.value, "RC4");
        assert_eq!(ca.encryption.assessment.level, Risk::Crit);
        assert_eq!(ca.mac.value, "SHA1");
        assert_eq!(ca.mac.assessment.level, Risk::High);
    }

    #[test]
    fn analyze_cipher_3des() {
        let ci = make_cipher("DES-CBC3-SHA", "TLSv1", 112);
        let ca = analyze_cipher(&ci, false);
        assert_eq!(ca.encryption.value, "3DES");
        assert_eq!(ca.encryption.assessment.level, Risk::High);
    }

    // -----------------------------------------------------------------------
    // analyze_cert
    // -----------------------------------------------------------------------

    fn make_cert(sig_algorithm: &str, key_type: &str, key_size: u32) -> crate::models::CertInfo {
        crate::models::CertInfo {
            subject: "CN=test.com".to_string(),
            issuer: "CN=Test CA".to_string(),
            not_before: "2024-01-01T00:00:00Z".to_string(),
            not_after: "2025-01-01T00:00:00Z".to_string(),
            sig_algorithm: sig_algorithm.to_string(),
            key_type: key_type.to_string(),
            key_size,
            san: vec!["test.com".to_string()],
        }
    }

    #[test]
    fn analyze_cert_rsa_sha256() {
        let cert = make_cert("sha256WithRSAEncryption", "RSA", 2048);
        let ca = analyze_cert(&cert);
        assert_eq!(ca.key_risk.assessment.level, Risk::Crit);
        assert_eq!(ca.sig_risk.assessment.level, Risk::Crit);
        assert!(ca.key_risk.value.contains("RSA"));
        assert!(ca.key_risk.value.contains("2048"));
    }

    #[test]
    fn analyze_cert_ec_ecdsa() {
        let cert = make_cert("ecdsa-with-SHA256", "EC", 256);
        let ca = analyze_cert(&cert);
        assert_eq!(ca.key_risk.assessment.level, Risk::Crit);
        assert_eq!(ca.sig_risk.assessment.level, Risk::Crit);
    }

    #[test]
    fn analyze_cert_pqc() {
        let cert = make_cert("ml-dsa-65", "ML-DSA", 2048);
        let ca = analyze_cert(&cert);
        assert_eq!(ca.key_risk.assessment.level, Risk::Safe);
        // sig falls through to UNKNOWN since ml-dsa-65 isn't in cert_sig_risk
        assert_eq!(ca.sig_risk.assessment.level, Risk::Med);
    }

    #[test]
    fn analyze_cert_unknown_rsa_sig_fallback() {
        let cert = make_cert("rsaEncryption", "RSA", 4096);
        let ca = analyze_cert(&cert);
        assert_eq!(ca.sig_risk.assessment.level, Risk::Crit);
    }

    #[test]
    fn analyze_cert_unknown_ec_sig_fallback() {
        let cert = make_cert("ecPublicKey", "EC", 384);
        let ca = analyze_cert(&cert);
        assert_eq!(ca.sig_risk.assessment.level, Risk::Crit);
    }

    #[test]
    fn analyze_cert_preserves_metadata() {
        let cert = make_cert("sha256WithRSAEncryption", "RSA", 2048);
        let ca = analyze_cert(&cert);
        assert_eq!(ca.subject, "CN=test.com");
        assert_eq!(ca.issuer, "CN=Test CA");
        assert_eq!(ca.san, vec!["test.com"]);
    }

    // -----------------------------------------------------------------------
    // collect_recommendations
    // -----------------------------------------------------------------------

    #[test]
    fn recommendations_deduped() {
        let ci = make_cipher("ECDHE-RSA-AES128-SHA256", "TLSv1.2", 128);
        let ca1 = analyze_cipher(&ci, true);
        let ca2 = analyze_cipher(&ci, false);

        let recs = collect_recommendations(&[], &[ca1, ca2], None);
        let rec_texts: Vec<&str> = recs.iter().filter_map(|r| r.recommendation).collect();
        let unique: HashSet<&str> = rec_texts.iter().copied().collect();
        assert_eq!(rec_texts.len(), unique.len(), "recommendations should be unique");
    }

    #[test]
    fn recommendations_sorted_by_severity() {
        let ciphers = vec![
            analyze_cipher(&make_cipher("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256), true),
            analyze_cipher(&make_cipher("RC4-SHA", "SSLv3", 128), false),
        ];
        let recs = collect_recommendations(&[], &ciphers, None);
        for window in recs.windows(2) {
            assert!(
                window[0].level <= window[1].level,
                "recommendations not sorted: {:?} > {:?}",
                window[0].level,
                window[1].level
            );
        }
    }

    #[test]
    fn recommendations_empty_for_safe() {
        let recs = collect_recommendations(&[], &[], None);
        assert!(recs.is_empty());
    }

    // -----------------------------------------------------------------------
    // analyze (full pipeline)
    // -----------------------------------------------------------------------

    fn make_scan_result(
        host: &str,
        port: u16,
        protocols: HashMap<String, bool>,
        negotiated: Option<CipherInfo>,
        ciphers: Vec<CipherInfo>,
        certificate: Option<crate::models::CertInfo>,
    ) -> ScanResult {
        ScanResult {
            host: host.to_string(),
            port,
            protocols,
            negotiated,
            ciphers,
            certificate,
            errors: vec![],
        }
    }

    #[test]
    fn analyze_empty_scan() {
        let sr = ScanResult::default();
        let analysis = analyze(&sr);
        assert!(analysis.protocols.is_empty());
        assert!(analysis.cipher_analyses.is_empty());
        assert!(analysis.cert_analysis.is_none());
        assert!(analysis.overall_risk.is_none());
        assert!(analysis.recommendations.is_empty());
    }

    #[test]
    fn analyze_no_protocols_supported() {
        let mut protocols = HashMap::new();
        protocols.insert("TLSv1.3".to_string(), false);
        protocols.insert("TLSv1.2".to_string(), false);
        let sr = make_scan_result("example.com", 443, protocols, None, vec![], None);
        let analysis = analyze(&sr);
        assert!(analysis.protocols.is_empty());
    }

    #[test]
    fn analyze_tls13_only() {
        let mut protocols = HashMap::new();
        protocols.insert("TLSv1.3".to_string(), true);
        protocols.insert("TLSv1.2".to_string(), false);
        let neg = Some(make_cipher("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256));
        let sr = make_scan_result("example.com", 443, protocols, neg, vec![], None);
        let analysis = analyze(&sr);

        assert!(!analysis.protocols.is_empty());
        let tls13 = analysis.protocols.iter().find(|p| p.protocol == "TLSv1.3").unwrap();
        assert!(tls13.supported);
        assert_eq!(tls13.assessment.unwrap().level, Risk::Safe);

        assert_eq!(analysis.cipher_analyses.len(), 1);
        assert!(analysis.cipher_analyses[0].is_negotiated);
        assert!(analysis.overall_risk.is_some());
    }

    #[test]
    fn analyze_with_full_ciphers() {
        let mut protocols = HashMap::new();
        protocols.insert("TLSv1.3".to_string(), true);
        protocols.insert("TLSv1.2".to_string(), true);
        let neg = Some(make_cipher("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256));
        let ciphers = vec![
            make_cipher("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256),
            make_cipher("ECDHE-RSA-AES128-GCM-SHA256", "TLSv1.2", 128),
        ];
        let sr = make_scan_result("example.com", 443, protocols, neg, ciphers, None);
        let analysis = analyze(&sr);

        assert_eq!(analysis.cipher_analyses.len(), 2);
        assert!(analysis.cipher_analyses[0].is_negotiated);
        assert!(!analysis.cipher_analyses[1].is_negotiated);
    }

    #[test]
    fn analyze_with_certificate() {
        let mut protocols = HashMap::new();
        protocols.insert("TLSv1.3".to_string(), true);
        let neg = Some(make_cipher("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256));
        let cert = Some(make_cert("sha256WithRSAEncryption", "RSA", 2048));
        let sr = make_scan_result("example.com", 443, protocols, neg, vec![], cert);
        let analysis = analyze(&sr);

        assert!(analysis.cert_analysis.is_some());
        let ca = analysis.cert_analysis.as_ref().unwrap();
        assert_eq!(ca.key_risk.assessment.level, Risk::Crit);
    }

    #[test]
    fn analyze_overall_risk_is_worst() {
        let mut protocols = HashMap::new();
        protocols.insert("TLSv1.3".to_string(), true);
        protocols.insert("TLSv1".to_string(), true);
        let neg = Some(make_cipher("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256));
        let sr = make_scan_result("example.com", 443, protocols, neg, vec![], None);
        let analysis = analyze(&sr);

        assert_eq!(analysis.overall_risk, Some(Risk::Crit));
    }

    #[test]
    fn analyze_host_and_port_preserved() {
        let sr = make_scan_result("test.io", 8443, HashMap::new(), None, vec![], None);
        let analysis = analyze(&sr);
        assert_eq!(analysis.host, "test.io");
        assert_eq!(analysis.port, 8443);
    }

    #[test]
    fn analyze_deprecated_protocols_flagged() {
        let mut protocols = HashMap::new();
        protocols.insert("TLSv1.3".to_string(), true);
        protocols.insert("TLSv1.2".to_string(), true);
        protocols.insert("TLSv1.1".to_string(), true);
        protocols.insert("TLSv1".to_string(), true);
        let neg = Some(make_cipher("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256));
        let sr = make_scan_result("example.com", 443, protocols, neg, vec![], None);
        let analysis = analyze(&sr);

        let tls11 = analysis.protocols.iter().find(|p| p.protocol == "TLSv1.1").unwrap();
        assert_eq!(tls11.assessment.unwrap().level, Risk::High);

        let tls10 = analysis.protocols.iter().find(|p| p.protocol == "TLSv1").unwrap();
        assert_eq!(tls10.assessment.unwrap().level, Risk::High);
    }

    #[test]
    fn analyze_unsupported_protocol_no_assessment() {
        let mut protocols = HashMap::new();
        protocols.insert("TLSv1.3".to_string(), true);
        protocols.insert("TLSv1.2".to_string(), false);
        let neg = Some(make_cipher("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256));
        let sr = make_scan_result("example.com", 443, protocols, neg, vec![], None);
        let analysis = analyze(&sr);

        let tls12 = analysis.protocols.iter().find(|p| p.protocol == "TLSv1.2").unwrap();
        assert!(!tls12.supported);
        assert!(tls12.assessment.is_none());
    }
}
