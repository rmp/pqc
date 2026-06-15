//! Post-quantum cryptography risk database.
//!
//! Maps TLS protocols, cipher components, and certificate properties to risk
//! levels based on their vulnerability to quantum computing attacks (primarily
//! Shor's algorithm for asymmetric crypto, Grover's for symmetric).

use crate::models::{Risk, RiskAssessment};

pub const UNKNOWN: RiskAssessment = RiskAssessment {
    level: Risk::Med,
    reason: "Unknown component; manual review needed",
    recommendation: None,
};

// ---------------------------------------------------------------------------
// Protocol risks
// ---------------------------------------------------------------------------

pub fn protocol_risk(proto: &str) -> Option<RiskAssessment> {
    Some(match proto {
        "SSLv2" => RiskAssessment {
            level: Risk::Crit,
            reason: "Broken protocol with known exploits",
            recommendation: Some("Disable immediately; use TLS 1.3"),
        },
        "SSLv3" => RiskAssessment {
            level: Risk::Crit,
            reason: "Broken protocol (POODLE)",
            recommendation: Some("Disable immediately; use TLS 1.3"),
        },
        "TLSv1" => RiskAssessment {
            level: Risk::High,
            reason: "Deprecated protocol (BEAST, CRIME)",
            recommendation: Some("Disable; upgrade to TLS 1.2+ minimum"),
        },
        "TLSv1.1" => RiskAssessment {
            level: Risk::High,
            reason: "Deprecated protocol",
            recommendation: Some("Disable; upgrade to TLS 1.2+ minimum"),
        },
        "TLSv1.2" => RiskAssessment {
            level: Risk::Low,
            reason: "Acceptable but lacks TLS 1.3 PQC extensions",
            recommendation: Some("Migrate to TLS 1.3 for PQC key exchange support"),
        },
        "TLSv1.3" => RiskAssessment {
            level: Risk::Safe,
            reason: "Current best protocol; supports PQC extensions",
            recommendation: None,
        },
        _ => return None,
    })
}

// ---------------------------------------------------------------------------
// Key exchange — Shor's algorithm breaks all classical asymmetric schemes
// ---------------------------------------------------------------------------

pub fn kex_risk(key: &str) -> RiskAssessment {
    match key {
        "RSA" => RiskAssessment {
            level: Risk::Crit,
            reason: "Vulnerable to Shor's algorithm; no forward secrecy",
            recommendation: Some("Replace with ML-KEM (FIPS 203) hybrid key exchange"),
        },
        "DH" => RiskAssessment {
            level: Risk::Crit,
            reason: "Vulnerable to Shor's algorithm",
            recommendation: Some("Replace with ML-KEM (FIPS 203) hybrid key exchange"),
        },
        "DHE" => RiskAssessment {
            level: Risk::Crit,
            reason: "Vulnerable to Shor's algorithm",
            recommendation: Some("Replace with ML-KEM (FIPS 203) hybrid key exchange"),
        },
        "ECDH" => RiskAssessment {
            level: Risk::Crit,
            reason: "Vulnerable to Shor's on elliptic curves",
            recommendation: Some("Replace with ML-KEM (FIPS 203) hybrid key exchange"),
        },
        "ECDHE" => RiskAssessment {
            level: Risk::Crit,
            reason: "Vulnerable to Shor's on elliptic curves",
            recommendation: Some("Replace with ML-KEM (FIPS 203) hybrid key exchange"),
        },
        "X25519" => RiskAssessment {
            level: Risk::Crit,
            reason: "Vulnerable to Shor's algorithm",
            recommendation: Some("Replace with X25519+ML-KEM-768 hybrid"),
        },
        "X448" => RiskAssessment {
            level: Risk::Crit,
            reason: "Vulnerable to Shor's algorithm",
            recommendation: Some("Replace with ML-KEM (FIPS 203) hybrid key exchange"),
        },
        "PSK" => RiskAssessment {
            level: Risk::Med,
            reason: "Pre-shared key; symmetric but lacks PQC KEM properties",
            recommendation: Some("Combine with ML-KEM for post-quantum hybrid"),
        },
        "ML-KEM" => RiskAssessment {
            level: Risk::Safe,
            reason: "NIST PQC standard KEM (FIPS 203)",
            recommendation: None,
        },
        "X25519MLKEM768" => RiskAssessment {
            level: Risk::Safe,
            reason: "Hybrid classical + PQC key exchange",
            recommendation: None,
        },
        _ => UNKNOWN,
    }
}

// ---------------------------------------------------------------------------
// Authentication / signatures — Shor's algorithm again
// ---------------------------------------------------------------------------

pub fn auth_risk(key: &str) -> RiskAssessment {
    match key {
        "RSA" => RiskAssessment {
            level: Risk::Crit,
            reason: "Vulnerable to Shor's algorithm",
            recommendation: Some("Replace with ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)"),
        },
        "ECDSA" => RiskAssessment {
            level: Risk::Crit,
            reason: "Vulnerable to Shor's on elliptic curves",
            recommendation: Some("Replace with ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)"),
        },
        "DSS" => RiskAssessment {
            level: Risk::Crit,
            reason: "Vulnerable to Shor's algorithm",
            recommendation: Some("Replace with ML-DSA (FIPS 204)"),
        },
        "EdDSA" => RiskAssessment {
            level: Risk::Crit,
            reason: "Vulnerable to Shor's algorithm",
            recommendation: Some("Replace with ML-DSA (FIPS 204)"),
        },
        "NULL" => RiskAssessment {
            level: Risk::Crit,
            reason: "No authentication",
            recommendation: Some("Enable authentication; use ML-DSA (FIPS 204)"),
        },
        "ML-DSA" => RiskAssessment {
            level: Risk::Safe,
            reason: "NIST PQC standard signature (FIPS 204)",
            recommendation: None,
        },
        "SLH-DSA" => RiskAssessment {
            level: Risk::Safe,
            reason: "NIST hash-based PQC signature (FIPS 205)",
            recommendation: None,
        },
        "FN-DSA" => RiskAssessment {
            level: Risk::Safe,
            reason: "NIST lattice-based PQC signature (FIPS 206)",
            recommendation: None,
        },
        _ => UNKNOWN,
    }
}

// ---------------------------------------------------------------------------
// Symmetric ciphers — Grover's algorithm halves effective key length
// ---------------------------------------------------------------------------

pub fn cipher_risk(key: &str) -> RiskAssessment {
    match key {
        "NULL" => RiskAssessment {
            level: Risk::Crit,
            reason: "No encryption",
            recommendation: Some("Enable encryption with AES-256-GCM"),
        },
        "DES" => RiskAssessment {
            level: Risk::Crit,
            reason: "56-bit key; trivially broken",
            recommendation: Some("Replace with AES-256-GCM"),
        },
        "3DES" => RiskAssessment {
            level: Risk::High,
            reason: "112-bit effective; 56-bit under Grover's",
            recommendation: Some("Replace with AES-256-GCM"),
        },
        "RC4" => RiskAssessment {
            level: Risk::Crit,
            reason: "Broken stream cipher with known biases",
            recommendation: Some("Replace with AES-256-GCM or ChaCha20-Poly1305"),
        },
        "RC2" => RiskAssessment {
            level: Risk::Crit,
            reason: "Broken cipher",
            recommendation: Some("Replace with AES-256-GCM"),
        },
        "IDEA" => RiskAssessment {
            level: Risk::High,
            reason: "128-bit key; 64-bit under Grover's",
            recommendation: Some("Replace with AES-256-GCM"),
        },
        "SEED" => RiskAssessment {
            level: Risk::Med,
            reason: "128-bit key; 64-bit under Grover's",
            recommendation: Some("Replace with AES-256-GCM"),
        },
        "AES-128" => RiskAssessment {
            level: Risk::Med,
            reason: "64-bit effective security under Grover's",
            recommendation: Some("Upgrade to AES-256 for post-quantum security margin"),
        },
        "AES-192" => RiskAssessment {
            level: Risk::Low,
            reason: "96-bit effective under Grover's",
            recommendation: Some("Upgrade to AES-256 for full post-quantum security"),
        },
        "AES-256" => RiskAssessment {
            level: Risk::Safe,
            reason: "128-bit effective under Grover's; quantum-resistant",
            recommendation: None,
        },
        "CHACHA20" => RiskAssessment {
            level: Risk::Safe,
            reason: "256-bit key; 128-bit under Grover's; quantum-resistant",
            recommendation: None,
        },
        "CAMELLIA-128" => RiskAssessment {
            level: Risk::Med,
            reason: "64-bit effective under Grover's",
            recommendation: Some("Upgrade to AES-256-GCM"),
        },
        "CAMELLIA-256" => RiskAssessment {
            level: Risk::Safe,
            reason: "128-bit effective under Grover's",
            recommendation: None,
        },
        "ARIA-128" => RiskAssessment {
            level: Risk::Med,
            reason: "64-bit effective under Grover's",
            recommendation: Some("Upgrade to AES-256"),
        },
        "ARIA-256" => RiskAssessment {
            level: Risk::Safe,
            reason: "128-bit effective under Grover's",
            recommendation: None,
        },
        _ => UNKNOWN,
    }
}

// ---------------------------------------------------------------------------
// Cipher modes
// ---------------------------------------------------------------------------

pub fn mode_risk(key: &str) -> RiskAssessment {
    match key {
        "GCM" => RiskAssessment {
            level: Risk::Safe,
            reason: "Authenticated encryption (AEAD)",
            recommendation: None,
        },
        "CCM" => RiskAssessment {
            level: Risk::Safe,
            reason: "Authenticated encryption (AEAD)",
            recommendation: None,
        },
        "POLY1305" => RiskAssessment {
            level: Risk::Safe,
            reason: "AEAD with ChaCha20",
            recommendation: None,
        },
        "CBC" => RiskAssessment {
            level: Risk::Med,
            reason: "Padding oracle risk without careful implementation",
            recommendation: Some("Prefer AEAD modes (GCM, CCM, or Poly1305)"),
        },
        "ECB" => RiskAssessment {
            level: Risk::Crit,
            reason: "Reveals plaintext patterns",
            recommendation: Some("Use AEAD mode (GCM)"),
        },
        "CFB" => RiskAssessment {
            level: Risk::Med,
            reason: "Non-AEAD stream mode",
            recommendation: Some("Prefer AEAD modes (GCM, CCM)"),
        },
        "STREAM" => RiskAssessment {
            level: Risk::High,
            reason: "Non-AEAD stream cipher (RC4)",
            recommendation: Some("Use AES-256-GCM or ChaCha20-Poly1305"),
        },
        "NONE" => RiskAssessment {
            level: Risk::Crit,
            reason: "No cipher mode (null encryption)",
            recommendation: Some("Enable encryption with AES-256-GCM"),
        },
        _ => UNKNOWN,
    }
}

// ---------------------------------------------------------------------------
// Hash / MAC — Grover's halves collision and preimage resistance
// ---------------------------------------------------------------------------

pub fn hash_risk(key: &str) -> RiskAssessment {
    match key {
        "MD5" => RiskAssessment {
            level: Risk::Crit,
            reason: "Broken hash; practical collision attacks",
            recommendation: Some("Replace with SHA-384 or SHA-3"),
        },
        "SHA1" => RiskAssessment {
            level: Risk::High,
            reason: "Collision attacks demonstrated; weakened by quantum",
            recommendation: Some("Replace with SHA-384 or SHA-3"),
        },
        "SHA256" => RiskAssessment {
            level: Risk::Low,
            reason: "128-bit collision resistance; ~85-bit under quantum",
            recommendation: Some("Consider SHA-384+ for long-term post-quantum security"),
        },
        "SHA384" => RiskAssessment {
            level: Risk::Safe,
            reason: "192-bit collision resistance; 128-bit under quantum",
            recommendation: None,
        },
        "SHA512" => RiskAssessment {
            level: Risk::Safe,
            reason: "256-bit collision resistance; 170-bit under quantum",
            recommendation: None,
        },
        "AEAD" => RiskAssessment {
            level: Risk::Safe,
            reason: "Integrity via authenticated encryption",
            recommendation: None,
        },
        "POLY1305" => RiskAssessment {
            level: Risk::Safe,
            reason: "MAC via ChaCha20-Poly1305 AEAD",
            recommendation: None,
        },
        _ => UNKNOWN,
    }
}

// ---------------------------------------------------------------------------
// Certificate signature algorithms
// ---------------------------------------------------------------------------

pub fn cert_sig_risk(alg: &str) -> Option<RiskAssessment> {
    Some(match alg {
        "md5WithRSAEncryption" => RiskAssessment {
            level: Risk::Crit,
            reason: "MD5 is broken; RSA quantum-vulnerable",
            recommendation: Some("Re-issue with ML-DSA (FIPS 204) signature"),
        },
        "sha1WithRSAEncryption" => RiskAssessment {
            level: Risk::Crit,
            reason: "SHA-1 broken for collisions; RSA quantum-vulnerable",
            recommendation: Some("Re-issue with ML-DSA (FIPS 204) signature"),
        },
        "sha256WithRSAEncryption" => RiskAssessment {
            level: Risk::Crit,
            reason: "RSA signature vulnerable to Shor's algorithm",
            recommendation: Some("Re-issue with ML-DSA (FIPS 204) signature"),
        },
        "sha384WithRSAEncryption" => RiskAssessment {
            level: Risk::Crit,
            reason: "RSA signature vulnerable to Shor's algorithm",
            recommendation: Some("Re-issue with ML-DSA (FIPS 204) signature"),
        },
        "sha512WithRSAEncryption" => RiskAssessment {
            level: Risk::Crit,
            reason: "RSA signature vulnerable to Shor's algorithm",
            recommendation: Some("Re-issue with ML-DSA (FIPS 204) signature"),
        },
        "ecdsa-with-SHA256" => RiskAssessment {
            level: Risk::Crit,
            reason: "ECDSA vulnerable to Shor's algorithm",
            recommendation: Some("Re-issue with ML-DSA (FIPS 204) signature"),
        },
        "ecdsa-with-SHA384" => RiskAssessment {
            level: Risk::Crit,
            reason: "ECDSA vulnerable to Shor's algorithm",
            recommendation: Some("Re-issue with ML-DSA (FIPS 204) signature"),
        },
        "ecdsa-with-SHA512" => RiskAssessment {
            level: Risk::Crit,
            reason: "ECDSA vulnerable to Shor's algorithm",
            recommendation: Some("Re-issue with ML-DSA (FIPS 204) signature"),
        },
        _ => return None,
    })
}

// ---------------------------------------------------------------------------
// Certificate key types
// ---------------------------------------------------------------------------

pub fn cert_key_risk(key_type: &str) -> RiskAssessment {
    match key_type {
        "RSA" => RiskAssessment {
            level: Risk::Crit,
            reason: "RSA key quantum-vulnerable via Shor's algorithm",
            recommendation: Some("Re-issue with ML-DSA key"),
        },
        "EC" => RiskAssessment {
            level: Risk::Crit,
            reason: "Elliptic curve key quantum-vulnerable via Shor's",
            recommendation: Some("Re-issue with ML-DSA key"),
        },
        "DSA" => RiskAssessment {
            level: Risk::Crit,
            reason: "DSA key quantum-vulnerable via Shor's algorithm",
            recommendation: Some("Re-issue with ML-DSA key"),
        },
        "Ed25519" => RiskAssessment {
            level: Risk::Crit,
            reason: "Ed25519 quantum-vulnerable via Shor's algorithm",
            recommendation: Some("Re-issue with ML-DSA-65 key"),
        },
        "Ed448" => RiskAssessment {
            level: Risk::Crit,
            reason: "Ed448 quantum-vulnerable via Shor's algorithm",
            recommendation: Some("Re-issue with ML-DSA-87 key"),
        },
        "ML-DSA" => RiskAssessment {
            level: Risk::Safe,
            reason: "NIST PQC standard (FIPS 204)",
            recommendation: None,
        },
        "SLH-DSA" => RiskAssessment {
            level: Risk::Safe,
            reason: "NIST hash-based PQC standard (FIPS 205)",
            recommendation: None,
        },
        _ => UNKNOWN,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // -- protocol_risk --

    #[test]
    fn protocol_sslv2_crit() {
        let r = protocol_risk("SSLv2").unwrap();
        assert_eq!(r.level, Risk::Crit);
        assert!(r.recommendation.is_some());
    }

    #[test]
    fn protocol_sslv3_crit() {
        let r = protocol_risk("SSLv3").unwrap();
        assert_eq!(r.level, Risk::Crit);
    }

    #[test]
    fn protocol_tls10_high() {
        let r = protocol_risk("TLSv1").unwrap();
        assert_eq!(r.level, Risk::High);
    }

    #[test]
    fn protocol_tls11_high() {
        let r = protocol_risk("TLSv1.1").unwrap();
        assert_eq!(r.level, Risk::High);
    }

    #[test]
    fn protocol_tls12_low() {
        let r = protocol_risk("TLSv1.2").unwrap();
        assert_eq!(r.level, Risk::Low);
    }

    #[test]
    fn protocol_tls13_safe() {
        let r = protocol_risk("TLSv1.3").unwrap();
        assert_eq!(r.level, Risk::Safe);
        assert!(r.recommendation.is_none());
    }

    #[test]
    fn protocol_unknown_none() {
        assert!(protocol_risk("TLSv99").is_none());
        assert!(protocol_risk("").is_none());
    }

    // -- kex_risk --

    #[test]
    fn kex_classical_all_crit() {
        for name in &["RSA", "DH", "DHE", "ECDH", "ECDHE", "X25519", "X448"] {
            let r = kex_risk(name);
            assert_eq!(r.level, Risk::Crit, "kex {} should be CRIT", name);
            assert!(r.recommendation.is_some());
        }
    }

    #[test]
    fn kex_psk_med() {
        let r = kex_risk("PSK");
        assert_eq!(r.level, Risk::Med);
    }

    #[test]
    fn kex_pqc_safe() {
        assert_eq!(kex_risk("ML-KEM").level, Risk::Safe);
        assert_eq!(kex_risk("X25519MLKEM768").level, Risk::Safe);
    }

    #[test]
    fn kex_unknown_returns_default() {
        let r = kex_risk("SOMETHING_NEW");
        assert_eq!(r.level, Risk::Med);
    }

    // -- auth_risk --

    #[test]
    fn auth_classical_all_crit() {
        for name in &["RSA", "ECDSA", "DSS", "EdDSA", "NULL"] {
            let r = auth_risk(name);
            assert_eq!(r.level, Risk::Crit, "auth {} should be CRIT", name);
        }
    }

    #[test]
    fn auth_pqc_safe() {
        assert_eq!(auth_risk("ML-DSA").level, Risk::Safe);
        assert_eq!(auth_risk("SLH-DSA").level, Risk::Safe);
        assert_eq!(auth_risk("FN-DSA").level, Risk::Safe);
    }

    #[test]
    fn auth_unknown_med() {
        assert_eq!(auth_risk("UNKNOWN_ALG").level, Risk::Med);
    }

    // -- cipher_risk --

    #[test]
    fn cipher_null_crit() {
        assert_eq!(cipher_risk("NULL").level, Risk::Crit);
    }

    #[test]
    fn cipher_des_crit() {
        assert_eq!(cipher_risk("DES").level, Risk::Crit);
    }

    #[test]
    fn cipher_3des_high() {
        assert_eq!(cipher_risk("3DES").level, Risk::High);
    }

    #[test]
    fn cipher_rc4_crit() {
        assert_eq!(cipher_risk("RC4").level, Risk::Crit);
    }

    #[test]
    fn cipher_rc2_crit() {
        assert_eq!(cipher_risk("RC2").level, Risk::Crit);
    }

    #[test]
    fn cipher_idea_high() {
        assert_eq!(cipher_risk("IDEA").level, Risk::High);
    }

    #[test]
    fn cipher_seed_med() {
        assert_eq!(cipher_risk("SEED").level, Risk::Med);
    }

    #[test]
    fn cipher_aes128_med() {
        assert_eq!(cipher_risk("AES-128").level, Risk::Med);
    }

    #[test]
    fn cipher_aes192_low() {
        assert_eq!(cipher_risk("AES-192").level, Risk::Low);
    }

    #[test]
    fn cipher_aes256_safe() {
        assert_eq!(cipher_risk("AES-256").level, Risk::Safe);
        assert!(cipher_risk("AES-256").recommendation.is_none());
    }

    #[test]
    fn cipher_chacha20_safe() {
        assert_eq!(cipher_risk("CHACHA20").level, Risk::Safe);
    }

    #[test]
    fn cipher_camellia() {
        assert_eq!(cipher_risk("CAMELLIA-128").level, Risk::Med);
        assert_eq!(cipher_risk("CAMELLIA-256").level, Risk::Safe);
    }

    #[test]
    fn cipher_aria() {
        assert_eq!(cipher_risk("ARIA-128").level, Risk::Med);
        assert_eq!(cipher_risk("ARIA-256").level, Risk::Safe);
    }

    // -- mode_risk --

    #[test]
    fn mode_aead_safe() {
        assert_eq!(mode_risk("GCM").level, Risk::Safe);
        assert_eq!(mode_risk("CCM").level, Risk::Safe);
        assert_eq!(mode_risk("POLY1305").level, Risk::Safe);
    }

    #[test]
    fn mode_cbc_med() {
        assert_eq!(mode_risk("CBC").level, Risk::Med);
    }

    #[test]
    fn mode_ecb_crit() {
        assert_eq!(mode_risk("ECB").level, Risk::Crit);
    }

    #[test]
    fn mode_cfb_med() {
        assert_eq!(mode_risk("CFB").level, Risk::Med);
    }

    #[test]
    fn mode_stream_high() {
        assert_eq!(mode_risk("STREAM").level, Risk::High);
    }

    #[test]
    fn mode_none_crit() {
        assert_eq!(mode_risk("NONE").level, Risk::Crit);
    }

    // -- hash_risk --

    #[test]
    fn hash_md5_crit() {
        assert_eq!(hash_risk("MD5").level, Risk::Crit);
    }

    #[test]
    fn hash_sha1_high() {
        assert_eq!(hash_risk("SHA1").level, Risk::High);
    }

    #[test]
    fn hash_sha256_low() {
        assert_eq!(hash_risk("SHA256").level, Risk::Low);
    }

    #[test]
    fn hash_sha384_safe() {
        assert_eq!(hash_risk("SHA384").level, Risk::Safe);
    }

    #[test]
    fn hash_sha512_safe() {
        assert_eq!(hash_risk("SHA512").level, Risk::Safe);
    }

    #[test]
    fn hash_aead_safe() {
        assert_eq!(hash_risk("AEAD").level, Risk::Safe);
        assert_eq!(hash_risk("POLY1305").level, Risk::Safe);
    }

    // -- cert_sig_risk --

    #[test]
    fn cert_sig_rsa_all_crit() {
        for alg in &[
            "md5WithRSAEncryption",
            "sha1WithRSAEncryption",
            "sha256WithRSAEncryption",
            "sha384WithRSAEncryption",
            "sha512WithRSAEncryption",
        ] {
            let r = cert_sig_risk(alg).unwrap();
            assert_eq!(r.level, Risk::Crit, "cert sig {} should be CRIT", alg);
        }
    }

    #[test]
    fn cert_sig_ecdsa_all_crit() {
        for alg in &["ecdsa-with-SHA256", "ecdsa-with-SHA384", "ecdsa-with-SHA512"] {
            let r = cert_sig_risk(alg).unwrap();
            assert_eq!(r.level, Risk::Crit, "cert sig {} should be CRIT", alg);
        }
    }

    #[test]
    fn cert_sig_unknown_none() {
        assert!(cert_sig_risk("ed25519").is_none());
        assert!(cert_sig_risk("ml-dsa-65").is_none());
    }

    // -- cert_key_risk --

    #[test]
    fn cert_key_classical_crit() {
        for kt in &["RSA", "EC", "DSA", "Ed25519", "Ed448"] {
            let r = cert_key_risk(kt);
            assert_eq!(r.level, Risk::Crit, "cert key {} should be CRIT", kt);
        }
    }

    #[test]
    fn cert_key_pqc_safe() {
        assert_eq!(cert_key_risk("ML-DSA").level, Risk::Safe);
        assert_eq!(cert_key_risk("SLH-DSA").level, Risk::Safe);
    }

    #[test]
    fn cert_key_unknown_med() {
        assert_eq!(cert_key_risk("QUANTUM_MAGIC").level, Risk::Med);
    }

    // -- UNKNOWN constant --

    #[test]
    fn unknown_is_med_with_no_recommendation() {
        assert_eq!(UNKNOWN.level, Risk::Med);
        assert!(UNKNOWN.recommendation.is_none());
    }
}
