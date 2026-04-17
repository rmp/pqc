"""Post-quantum cryptography risk database.

Maps TLS protocols, cipher components, and certificate properties to risk
levels based on their vulnerability to quantum computing attacks (primarily
Shor's algorithm for asymmetric crypto, Grover's for symmetric).
"""

from __future__ import annotations

from pqc.models import Risk, RiskAssessment

# ---------------------------------------------------------------------------
# Protocol risks
# ---------------------------------------------------------------------------
PROTOCOL_RISK: dict[str, RiskAssessment] = {
    "SSLv2": RiskAssessment(
        Risk.CRIT, "Broken protocol with known exploits",
        "Disable immediately; use TLS 1.3"),
    "SSLv3": RiskAssessment(
        Risk.CRIT, "Broken protocol (POODLE)",
        "Disable immediately; use TLS 1.3"),
    "TLSv1": RiskAssessment(
        Risk.HIGH, "Deprecated protocol (BEAST, CRIME)",
        "Disable; upgrade to TLS 1.2+ minimum"),
    "TLSv1.1": RiskAssessment(
        Risk.HIGH, "Deprecated protocol",
        "Disable; upgrade to TLS 1.2+ minimum"),
    "TLSv1.2": RiskAssessment(
        Risk.LOW, "Acceptable but lacks TLS 1.3 PQC extensions",
        "Migrate to TLS 1.3 for PQC key exchange support"),
    "TLSv1.3": RiskAssessment(
        Risk.SAFE, "Current best protocol; supports PQC extensions", None),
}

# ---------------------------------------------------------------------------
# Key exchange — Shor's algorithm breaks all classical asymmetric schemes
# ---------------------------------------------------------------------------
KEX_RISK: dict[str, RiskAssessment] = {
    "RSA": RiskAssessment(
        Risk.CRIT, "Vulnerable to Shor's algorithm; no forward secrecy",
        "Replace with ML-KEM (FIPS 203) hybrid key exchange"),
    "DH": RiskAssessment(
        Risk.CRIT, "Vulnerable to Shor's algorithm",
        "Replace with ML-KEM (FIPS 203) hybrid key exchange"),
    "DHE": RiskAssessment(
        Risk.CRIT, "Vulnerable to Shor's algorithm",
        "Replace with ML-KEM (FIPS 203) hybrid key exchange"),
    "ECDH": RiskAssessment(
        Risk.CRIT, "Vulnerable to Shor's on elliptic curves",
        "Replace with ML-KEM (FIPS 203) hybrid key exchange"),
    "ECDHE": RiskAssessment(
        Risk.CRIT, "Vulnerable to Shor's on elliptic curves",
        "Replace with ML-KEM (FIPS 203) hybrid key exchange"),
    "X25519": RiskAssessment(
        Risk.CRIT, "Vulnerable to Shor's algorithm",
        "Replace with X25519+ML-KEM-768 hybrid"),
    "X448": RiskAssessment(
        Risk.CRIT, "Vulnerable to Shor's algorithm",
        "Replace with ML-KEM (FIPS 203) hybrid key exchange"),
    "PSK": RiskAssessment(
        Risk.MED, "Pre-shared key; symmetric but lacks PQC KEM properties",
        "Combine with ML-KEM for post-quantum hybrid"),
    "ML-KEM": RiskAssessment(
        Risk.SAFE, "NIST PQC standard KEM (FIPS 203)", None),
    "X25519MLKEM768": RiskAssessment(
        Risk.SAFE, "Hybrid classical + PQC key exchange", None),
}

# ---------------------------------------------------------------------------
# Authentication / signatures — Shor's algorithm again
# ---------------------------------------------------------------------------
AUTH_RISK: dict[str, RiskAssessment] = {
    "RSA": RiskAssessment(
        Risk.CRIT, "Vulnerable to Shor's algorithm",
        "Replace with ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)"),
    "ECDSA": RiskAssessment(
        Risk.CRIT, "Vulnerable to Shor's on elliptic curves",
        "Replace with ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)"),
    "DSS": RiskAssessment(
        Risk.CRIT, "Vulnerable to Shor's algorithm",
        "Replace with ML-DSA (FIPS 204)"),
    "EdDSA": RiskAssessment(
        Risk.CRIT, "Vulnerable to Shor's algorithm",
        "Replace with ML-DSA (FIPS 204)"),
    "NULL": RiskAssessment(
        Risk.CRIT, "No authentication",
        "Enable authentication; use ML-DSA (FIPS 204)"),
    "ML-DSA": RiskAssessment(
        Risk.SAFE, "NIST PQC standard signature (FIPS 204)", None),
    "SLH-DSA": RiskAssessment(
        Risk.SAFE, "NIST hash-based PQC signature (FIPS 205)", None),
    "FN-DSA": RiskAssessment(
        Risk.SAFE, "NIST lattice-based PQC signature (FIPS 206)", None),
}

# ---------------------------------------------------------------------------
# Symmetric ciphers — Grover's algorithm halves effective key length
# ---------------------------------------------------------------------------
CIPHER_RISK: dict[str, RiskAssessment] = {
    "NULL": RiskAssessment(
        Risk.CRIT, "No encryption",
        "Enable encryption with AES-256-GCM"),
    "DES": RiskAssessment(
        Risk.CRIT, "56-bit key; trivially broken",
        "Replace with AES-256-GCM"),
    "3DES": RiskAssessment(
        Risk.HIGH, "112-bit effective; 56-bit under Grover's",
        "Replace with AES-256-GCM"),
    "RC4": RiskAssessment(
        Risk.CRIT, "Broken stream cipher with known biases",
        "Replace with AES-256-GCM or ChaCha20-Poly1305"),
    "RC2": RiskAssessment(
        Risk.CRIT, "Broken cipher",
        "Replace with AES-256-GCM"),
    "IDEA": RiskAssessment(
        Risk.HIGH, "128-bit key; 64-bit under Grover's",
        "Replace with AES-256-GCM"),
    "SEED": RiskAssessment(
        Risk.MED, "128-bit key; 64-bit under Grover's",
        "Replace with AES-256-GCM"),
    "AES-128": RiskAssessment(
        Risk.MED, "64-bit effective security under Grover's",
        "Upgrade to AES-256 for post-quantum security margin"),
    "AES-192": RiskAssessment(
        Risk.LOW, "96-bit effective under Grover's",
        "Upgrade to AES-256 for full post-quantum security"),
    "AES-256": RiskAssessment(
        Risk.SAFE, "128-bit effective under Grover's; quantum-resistant", None),
    "CHACHA20": RiskAssessment(
        Risk.SAFE, "256-bit key; 128-bit under Grover's; quantum-resistant", None),
    "CAMELLIA-128": RiskAssessment(
        Risk.MED, "64-bit effective under Grover's",
        "Upgrade to AES-256-GCM"),
    "CAMELLIA-256": RiskAssessment(
        Risk.SAFE, "128-bit effective under Grover's", None),
    "ARIA-128": RiskAssessment(
        Risk.MED, "64-bit effective under Grover's",
        "Upgrade to AES-256"),
    "ARIA-256": RiskAssessment(
        Risk.SAFE, "128-bit effective under Grover's", None),
}

# ---------------------------------------------------------------------------
# Cipher modes
# ---------------------------------------------------------------------------
MODE_RISK: dict[str, RiskAssessment] = {
    "GCM": RiskAssessment(Risk.SAFE, "Authenticated encryption (AEAD)", None),
    "CCM": RiskAssessment(Risk.SAFE, "Authenticated encryption (AEAD)", None),
    "POLY1305": RiskAssessment(Risk.SAFE, "AEAD with ChaCha20", None),
    "CBC": RiskAssessment(
        Risk.MED, "Padding oracle risk without careful implementation",
        "Prefer AEAD modes (GCM, CCM, or Poly1305)"),
    "ECB": RiskAssessment(
        Risk.CRIT, "Reveals plaintext patterns",
        "Use AEAD mode (GCM)"),
    "CFB": RiskAssessment(
        Risk.MED, "Non-AEAD stream mode",
        "Prefer AEAD modes (GCM, CCM)"),
    "STREAM": RiskAssessment(
        Risk.HIGH, "Non-AEAD stream cipher (RC4)",
        "Use AES-256-GCM or ChaCha20-Poly1305"),
    "NONE": RiskAssessment(
        Risk.CRIT, "No cipher mode (null encryption)",
        "Enable encryption with AES-256-GCM"),
}

# ---------------------------------------------------------------------------
# Hash / MAC — Grover's halves collision and preimage resistance
# ---------------------------------------------------------------------------
HASH_RISK: dict[str, RiskAssessment] = {
    "MD5": RiskAssessment(
        Risk.CRIT, "Broken hash; practical collision attacks",
        "Replace with SHA-384 or SHA-3"),
    "SHA1": RiskAssessment(
        Risk.HIGH, "Collision attacks demonstrated; weakened by quantum",
        "Replace with SHA-384 or SHA-3"),
    "SHA256": RiskAssessment(
        Risk.LOW, "128-bit collision resistance; ~85-bit under quantum",
        "Consider SHA-384+ for long-term post-quantum security"),
    "SHA384": RiskAssessment(
        Risk.SAFE, "192-bit collision resistance; 128-bit under quantum", None),
    "SHA512": RiskAssessment(
        Risk.SAFE, "256-bit collision resistance; 170-bit under quantum", None),
    "AEAD": RiskAssessment(
        Risk.SAFE, "Integrity via authenticated encryption", None),
    "POLY1305": RiskAssessment(
        Risk.SAFE, "MAC via ChaCha20-Poly1305 AEAD", None),
}

# ---------------------------------------------------------------------------
# Certificate signature algorithms
# ---------------------------------------------------------------------------
CERT_SIG_RISK: dict[str, RiskAssessment] = {
    "md5WithRSAEncryption": RiskAssessment(
        Risk.CRIT, "MD5 is broken; RSA quantum-vulnerable",
        "Re-issue with ML-DSA (FIPS 204) signature"),
    "sha1WithRSAEncryption": RiskAssessment(
        Risk.CRIT, "SHA-1 broken for collisions; RSA quantum-vulnerable",
        "Re-issue with ML-DSA (FIPS 204) signature"),
    "sha256WithRSAEncryption": RiskAssessment(
        Risk.CRIT, "RSA signature vulnerable to Shor's algorithm",
        "Re-issue with ML-DSA (FIPS 204) signature"),
    "sha384WithRSAEncryption": RiskAssessment(
        Risk.CRIT, "RSA signature vulnerable to Shor's algorithm",
        "Re-issue with ML-DSA (FIPS 204) signature"),
    "sha512WithRSAEncryption": RiskAssessment(
        Risk.CRIT, "RSA signature vulnerable to Shor's algorithm",
        "Re-issue with ML-DSA (FIPS 204) signature"),
    "ecdsa-with-SHA256": RiskAssessment(
        Risk.CRIT, "ECDSA vulnerable to Shor's algorithm",
        "Re-issue with ML-DSA (FIPS 204) signature"),
    "ecdsa-with-SHA384": RiskAssessment(
        Risk.CRIT, "ECDSA vulnerable to Shor's algorithm",
        "Re-issue with ML-DSA (FIPS 204) signature"),
    "ecdsa-with-SHA512": RiskAssessment(
        Risk.CRIT, "ECDSA vulnerable to Shor's algorithm",
        "Re-issue with ML-DSA (FIPS 204) signature"),
}

# ---------------------------------------------------------------------------
# Certificate key types  (format: "{TYPE}-{SIZE}" or just "{TYPE}")
# ---------------------------------------------------------------------------
CERT_KEY_RISK: dict[str, RiskAssessment] = {
    "RSA": RiskAssessment(
        Risk.CRIT, "RSA key quantum-vulnerable via Shor's algorithm",
        "Re-issue with ML-DSA key"),
    "EC": RiskAssessment(
        Risk.CRIT, "Elliptic curve key quantum-vulnerable via Shor's",
        "Re-issue with ML-DSA key"),
    "DSA": RiskAssessment(
        Risk.CRIT, "DSA key quantum-vulnerable via Shor's algorithm",
        "Re-issue with ML-DSA key"),
    "Ed25519": RiskAssessment(
        Risk.CRIT, "Ed25519 quantum-vulnerable via Shor's algorithm",
        "Re-issue with ML-DSA-65 key"),
    "Ed448": RiskAssessment(
        Risk.CRIT, "Ed448 quantum-vulnerable via Shor's algorithm",
        "Re-issue with ML-DSA-87 key"),
    "ML-DSA": RiskAssessment(
        Risk.SAFE, "NIST PQC standard (FIPS 204)", None),
    "SLH-DSA": RiskAssessment(
        Risk.SAFE, "NIST hash-based PQC standard (FIPS 205)", None),
}
