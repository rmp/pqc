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
