use std::collections::HashMap;

use pqc::analyzer::analyze;
use pqc::models::{CertInfo, CipherInfo, Risk, ScanResult};
use pqc::reporter::{report_json, report_json_multi, report_text};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn cipher(name: &str, protocol: &str, bits: u32) -> CipherInfo {
    CipherInfo {
        name: name.to_string(),
        protocol: protocol.to_string(),
        bits,
    }
}

fn cert(sig: &str, key_type: &str, key_size: u32) -> CertInfo {
    CertInfo {
        subject: "CN=example.com".to_string(),
        issuer: "CN=Test CA".to_string(),
        not_before: "2024-01-01T00:00:00Z".to_string(),
        not_after: "2025-01-01T00:00:00Z".to_string(),
        sig_algorithm: sig.to_string(),
        key_type: key_type.to_string(),
        key_size,
        san: vec!["example.com".to_string(), "*.example.com".to_string()],
    }
}

fn protocols_map(supported: &[&str]) -> HashMap<String, bool> {
    let mut map = HashMap::new();
    for &name in &["TLSv1.3", "TLSv1.2", "TLSv1.1", "TLSv1"] {
        map.insert(name.to_string(), supported.contains(&name));
    }
    map
}

fn scan_result(
    host: &str,
    protos: &[&str],
    negotiated: Option<CipherInfo>,
    ciphers: Vec<CipherInfo>,
    certificate: Option<CertInfo>,
) -> ScanResult {
    ScanResult {
        host: host.to_string(),
        port: 443,
        protocols: protocols_map(protos),
        negotiated,
        ciphers,
        certificate,
        ..Default::default()
    }
}

// ---------------------------------------------------------------------------
// End-to-end: scan result -> analyze -> report
// ---------------------------------------------------------------------------

#[test]
fn e2e_modern_tls13_only() {
    let sr = scan_result(
        "modern.example.com",
        &["TLSv1.3"],
        Some(cipher("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)),
        vec![],
        Some(cert("sha256WithRSAEncryption", "RSA", 2048)),
    );

    let analysis = analyze(&sr);

    assert_eq!(analysis.host, "modern.example.com");
    assert_eq!(analysis.port, 443);
    assert_eq!(analysis.overall_risk, Some(Risk::Crit));
    assert_eq!(analysis.cipher_analyses.len(), 1);
    assert!(analysis.cipher_analyses[0].is_negotiated);
    assert!(analysis.cert_analysis.is_some());
    assert!(!analysis.recommendations.is_empty());

    let text = report_text(&analysis, Some(false));
    assert!(text.contains("modern.example.com"));
    assert!(text.contains("CRIT"));
    assert!(text.contains("RECOMMENDATIONS"));

    let json_str = report_json(&analysis);
    let json: serde_json::Value = serde_json::from_str(&json_str).unwrap();
    assert_eq!(json["host"], "modern.example.com");
    assert_eq!(json["overall_risk"], "CRIT");
}

#[test]
fn e2e_legacy_server_all_protocols() {
    let sr = scan_result(
        "legacy.example.com",
        &["TLSv1.3", "TLSv1.2", "TLSv1.1", "TLSv1"],
        Some(cipher("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)),
        vec![
            cipher("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256),
            cipher("TLS_CHACHA20_POLY1305_SHA256", "TLSv1.3", 256),
            cipher("ECDHE-RSA-AES256-GCM-SHA384", "TLSv1.2", 256),
            cipher("ECDHE-RSA-AES128-SHA256", "TLSv1.2", 128),
            cipher("DES-CBC3-SHA", "TLSv1", 112),
        ],
        Some(cert("sha256WithRSAEncryption", "RSA", 2048)),
    );

    let analysis = analyze(&sr);

    assert_eq!(analysis.overall_risk, Some(Risk::Crit));
    assert_eq!(analysis.cipher_analyses.len(), 5);
    assert_eq!(analysis.protocols.len(), 4);

    let tls10 = analysis.protocols.iter().find(|p| p.protocol == "TLSv1").unwrap();
    assert!(tls10.supported);
    assert_eq!(tls10.assessment.unwrap().level, Risk::High);

    let tls11 = analysis.protocols.iter().find(|p| p.protocol == "TLSv1.1").unwrap();
    assert!(tls11.supported);

    let negotiated_count = analysis.cipher_analyses.iter().filter(|c| c.is_negotiated).count();
    assert_eq!(negotiated_count, 1);

    let text = report_text(&analysis, Some(false));
    assert!(text.contains("[negotiated]"));
    assert!(text.contains("PROTOCOLS"));
    assert!(text.contains("CIPHER SUITES"));
    assert!(text.contains("CERTIFICATE"));
    assert!(text.contains("RISK SUMMARY"));
}

#[test]
fn e2e_connection_failed() {
    let sr = ScanResult::default();
    let analysis = analyze(&sr);

    assert!(analysis.overall_risk.is_none());
    assert!(analysis.protocols.is_empty());
    assert!(analysis.cipher_analyses.is_empty());

    let text = report_text(&analysis, Some(false));
    assert!(text.contains("CONNECTION FAILED"));

    let json_str = report_json(&analysis);
    let json: serde_json::Value = serde_json::from_str(&json_str).unwrap();
    assert!(json["overall_risk"].is_null());
}

#[test]
fn e2e_weak_cipher_suite() {
    let sr = scan_result(
        "weak.example.com",
        &["TLSv1"],
        Some(cipher("RC4-SHA", "SSLv3", 128)),
        vec![],
        None,
    );

    let analysis = analyze(&sr);

    assert_eq!(analysis.overall_risk, Some(Risk::Crit));
    let ca = &analysis.cipher_analyses[0];
    assert_eq!(ca.encryption.assessment.level, Risk::Crit);
    assert_eq!(ca.mac.assessment.level, Risk::High);
}

#[test]
fn e2e_3des_cipher() {
    let sr = scan_result(
        "old.example.com",
        &["TLSv1.2"],
        Some(cipher("DES-CBC3-SHA", "TLSv1.2", 112)),
        vec![],
        None,
    );

    let analysis = analyze(&sr);
    let ca = &analysis.cipher_analyses[0];
    assert_eq!(ca.encryption.value, "3DES");
    assert_eq!(ca.encryption.assessment.level, Risk::High);
}

#[test]
fn e2e_chacha20_cipher() {
    let sr = scan_result(
        "fast.example.com",
        &["TLSv1.2"],
        Some(cipher("ECDHE-ECDSA-CHACHA20-POLY1305", "TLSv1.2", 256)),
        vec![],
        None,
    );

    let analysis = analyze(&sr);
    let ca = &analysis.cipher_analyses[0];
    assert_eq!(ca.encryption.value, "CHACHA20");
    assert_eq!(ca.encryption.assessment.level, Risk::Safe);
    assert_eq!(ca.mac.value, "POLY1305");
    assert_eq!(ca.mac.assessment.level, Risk::Safe);
}

#[test]
fn e2e_ec_certificate() {
    let sr = scan_result(
        "ec.example.com",
        &["TLSv1.3"],
        Some(cipher("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)),
        vec![],
        Some(cert("ecdsa-with-SHA384", "EC", 384)),
    );

    let analysis = analyze(&sr);
    let ca = analysis.cert_analysis.as_ref().unwrap();
    assert_eq!(ca.key_risk.assessment.level, Risk::Crit);
    assert_eq!(ca.sig_risk.assessment.level, Risk::Crit);
}

#[test]
fn e2e_pqc_certificate() {
    let sr = scan_result(
        "pqc.example.com",
        &["TLSv1.3"],
        Some(cipher("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)),
        vec![],
        Some(cert("ml-dsa-65", "ML-DSA", 2048)),
    );

    let analysis = analyze(&sr);
    let ca = analysis.cert_analysis.as_ref().unwrap();
    assert_eq!(ca.key_risk.assessment.level, Risk::Safe);
}

// ---------------------------------------------------------------------------
// JSON round-trip tests
// ---------------------------------------------------------------------------

#[test]
fn json_roundtrip_preserves_structure() {
    let sr = scan_result(
        "test.com",
        &["TLSv1.3", "TLSv1.2"],
        Some(cipher("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)),
        vec![
            cipher("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256),
            cipher("ECDHE-RSA-AES256-GCM-SHA384", "TLSv1.2", 256),
        ],
        Some(cert("sha256WithRSAEncryption", "RSA", 4096)),
    );

    let analysis = analyze(&sr);
    let json_str = report_json(&analysis);
    let json: serde_json::Value = serde_json::from_str(&json_str).unwrap();

    assert_eq!(json["host"], "test.com");
    assert_eq!(json["port"], 443);
    assert!(json["scan_time"].is_string());
    assert!(json["protocols"].is_array());
    assert!(json["cipher_analyses"].is_array());
    assert!(json["cert_analysis"].is_object());
    assert!(json["recommendations"].is_array());
    assert!(json["overall_risk"].is_string());

    let protos = json["protocols"].as_array().unwrap();
    assert_eq!(protos.len(), 4);
    for p in protos {
        assert!(p["protocol"].is_string());
        assert!(p["supported"].is_boolean());
    }

    let cas = json["cipher_analyses"].as_array().unwrap();
    assert_eq!(cas.len(), 2);
    for ca in cas {
        assert!(ca["name"].is_string());
        assert!(ca["bits"].is_number());
        assert!(ca["key_exchange"]["component"].is_string());
        assert!(ca["key_exchange"]["assessment"]["level"].is_string());
    }

    let cert_json = &json["cert_analysis"];
    assert_eq!(cert_json["subject"], "CN=example.com");
    assert!(cert_json["key_risk"]["assessment"]["level"].is_string());
    assert!(cert_json["sig_risk"]["assessment"]["level"].is_string());
}

#[test]
fn json_multi_targets() {
    let sr1 = scan_result(
        "host1.com",
        &["TLSv1.3"],
        Some(cipher("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)),
        vec![],
        None,
    );
    let sr2 = scan_result(
        "host2.com",
        &["TLSv1.2"],
        Some(cipher("ECDHE-RSA-AES128-GCM-SHA256", "TLSv1.2", 128)),
        vec![],
        None,
    );

    let a1 = analyze(&sr1);
    let a2 = analyze(&sr2);
    let json_str = report_json_multi(&[a1, a2]);
    let json: serde_json::Value = serde_json::from_str(&json_str).unwrap();

    let arr = json.as_array().unwrap();
    assert_eq!(arr.len(), 2);
    assert_eq!(arr[0]["host"], "host1.com");
    assert_eq!(arr[1]["host"], "host2.com");
}

// ---------------------------------------------------------------------------
// Recommendations pipeline
// ---------------------------------------------------------------------------

#[test]
fn recommendations_cover_all_weak_components() {
    let sr = scan_result(
        "full.example.com",
        &["TLSv1.3", "TLSv1.2", "TLSv1.1", "TLSv1"],
        Some(cipher("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)),
        vec![
            cipher("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256),
            cipher("ECDHE-RSA-AES128-SHA256", "TLSv1.2", 128),
            cipher("RC4-SHA", "TLSv1", 128),
        ],
        Some(cert("sha256WithRSAEncryption", "RSA", 2048)),
    );

    let analysis = analyze(&sr);

    assert!(!analysis.recommendations.is_empty());
    let rec_texts: Vec<&str> = analysis
        .recommendations
        .iter()
        .filter_map(|r| r.recommendation)
        .collect();

    assert!(rec_texts.iter().any(|r| r.contains("ML-KEM") || r.contains("key exchange")));
    assert!(rec_texts.iter().any(|r| r.contains("ML-DSA") || r.contains("certificate") || r.contains("signature")));
}

#[test]
fn recommendations_sorted_worst_first() {
    let sr = scan_result(
        "mixed.example.com",
        &["TLSv1.3", "TLSv1.2", "TLSv1"],
        Some(cipher("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)),
        vec![
            cipher("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256),
            cipher("RC4-SHA", "TLSv1", 128),
        ],
        None,
    );

    let analysis = analyze(&sr);
    for pair in analysis.recommendations.windows(2) {
        assert!(pair[0].level <= pair[1].level);
    }
}

// ---------------------------------------------------------------------------
// Text report format checks
// ---------------------------------------------------------------------------

#[test]
fn text_report_overall_risk_displayed() {
    let sr = scan_result(
        "display.example.com",
        &["TLSv1.3"],
        Some(cipher("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)),
        vec![],
        None,
    );
    let analysis = analyze(&sr);
    let text = report_text(&analysis, Some(false));

    assert!(text.contains("Overall:"));
    assert!(text.contains("CRIT"));
}

#[test]
fn text_report_no_color_mode_clean() {
    let sr = scan_result(
        "clean.example.com",
        &["TLSv1.3"],
        Some(cipher("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)),
        vec![],
        Some(cert("sha256WithRSAEncryption", "RSA", 2048)),
    );
    let analysis = analyze(&sr);
    let text = report_text(&analysis, Some(false));

    assert!(!text.contains("\x1b["));
}

#[test]
fn text_report_colored_mode_has_escapes() {
    let sr = scan_result(
        "color.example.com",
        &["TLSv1.3"],
        Some(cipher("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)),
        vec![],
        None,
    );
    let analysis = analyze(&sr);
    let text = report_text(&analysis, Some(true));

    assert!(text.contains("\x1b["));
}

// ---------------------------------------------------------------------------
// Edge cases
// ---------------------------------------------------------------------------

#[test]
fn analyze_negotiated_only_no_full_scan() {
    let sr = scan_result(
        "quick.example.com",
        &["TLSv1.3"],
        Some(cipher("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)),
        vec![],
        None,
    );

    let analysis = analyze(&sr);
    assert_eq!(analysis.cipher_analyses.len(), 1);
    assert!(analysis.cipher_analyses[0].is_negotiated);
}

#[test]
fn analyze_ciphers_override_negotiated() {
    let neg = cipher("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256);
    let ciphers = vec![
        cipher("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256),
        cipher("TLS_AES_128_GCM_SHA256", "TLSv1.3", 128),
    ];
    let sr = scan_result(
        "full.example.com",
        &["TLSv1.3"],
        Some(neg),
        ciphers,
        None,
    );

    let analysis = analyze(&sr);
    assert_eq!(analysis.cipher_analyses.len(), 2);
    assert!(analysis.cipher_analyses[0].is_negotiated);
    assert!(!analysis.cipher_analyses[1].is_negotiated);
}

#[test]
fn analyze_no_negotiated_no_ciphers() {
    let sr = scan_result("bare.example.com", &["TLSv1.3"], None, vec![], None);
    let analysis = analyze(&sr);
    assert!(analysis.cipher_analyses.is_empty());
}

#[test]
fn analyze_scan_errors_dont_affect_analysis() {
    let mut sr = scan_result(
        "errors.example.com",
        &["TLSv1.3"],
        Some(cipher("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)),
        vec![],
        None,
    );
    sr.errors.push("some warning".to_string());
    let analysis = analyze(&sr);
    assert_eq!(analysis.cipher_analyses.len(), 1);
}

// ---------------------------------------------------------------------------
// SSH and verdict reporting
// ---------------------------------------------------------------------------

fn ssh_result() -> ScanResult {
    ScanResult {
        host: "ssh.example".to_string(),
        port: 22,
        service: "ssh".to_string(),
        ssh: Some(pqc::models::SshInfo {
            banner: "SSH-2.0-OpenSSH_10.0".to_string(),
            kex_algorithms: vec!["mlkem768x25519-sha256".to_string(), "curve25519-sha256".to_string()],
            host_key_algorithms: vec!["ssh-ed25519".to_string()],
            ciphers: vec!["aes256-gcm@openssh.com".to_string()],
            macs: vec![],
        }),
        ..Default::default()
    }
}

#[test]
fn ssh_text_report_lists_algorithms_and_verdicts() {
    let text = report_text(&analyze(&ssh_result()), Some(false));
    assert!(text.contains("ssh.example:22 (ssh)"));
    assert!(text.contains("SSH ALGORITHMS"));
    assert!(text.contains("mlkem768x25519-sha256"));
    assert!(text.contains("Key exchange: SAFE"));
    assert!(text.contains("Signatures:   CRIT"));
    assert!(!text.contains("TLS 1.3 GROUPS"));
}

#[test]
fn ssh_json_report_has_service_and_verdicts() {
    let parsed: serde_json::Value = serde_json::from_str(&report_json(&analyze(&ssh_result()))).unwrap();
    assert_eq!(parsed["service"], "ssh");
    assert_eq!(parsed["kex_verdict"], "SAFE");
    assert_eq!(parsed["auth_verdict"], "CRIT");
    assert_eq!(parsed["ssh"]["kex"][0]["value"], "mlkem768x25519-sha256");
    assert_eq!(parsed["key_exchange"]["pq_kex_supported"], true);
}

#[test]
fn tls_report_shows_chain_and_legacy_sections() {
    let mut sr = scan_result(
        "old.example",
        &["TLSv1.2", "TLSv1"],
        Some(cipher("AES256-SHA", "TLSv1.2", 256)),
        vec![],
        Some(cert("sha256WithRSAEncryption", "RSA", 2048)),
    );
    sr.chain = vec![cert("sha384WithRSAEncryption", "RSA", 4096)];
    let analysis = analyze(&sr);
    let text = report_text(&analysis, Some(false));
    assert!(text.contains("CERTIFICATE CHAIN"));
    assert!(text.contains("RSA 4096-bit"));
    assert!(text.contains("WEAK TODAY"));
    assert!(text.contains("TLSv1 enabled"));
    assert_eq!(analysis.kex_verdict, Some(Risk::Crit));
}
