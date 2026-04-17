"""Analyze scan results against the PQC knowledge base."""

from __future__ import annotations

from datetime import datetime, timezone

from pqc.knowledge import (
    AUTH_RISK,
    CERT_KEY_RISK,
    CERT_SIG_RISK,
    CIPHER_RISK,
    HASH_RISK,
    KEX_RISK,
    MODE_RISK,
    PROTOCOL_RISK,
)
from pqc.models import (
    Analysis,
    CertAnalysis,
    CipherAnalysis,
    CipherInfo,
    ComponentRisk,
    ProtocolRisk,
    Risk,
    RiskAssessment,
    ScanResult,
)

_UNKNOWN = RiskAssessment(Risk.MED, "Unknown component; manual review needed", None)

_KEX_PREFIXES = ["ECDHE", "DHE", "EDH", "ECDH", "DH", "PSK", "SRP"]
_AUTH_NAMES = {"RSA", "ECDSA", "DSS", "aNULL", "PSK"}


# ---------------------------------------------------------------------------
# Cipher suite component extraction
# ---------------------------------------------------------------------------

def _extract_kex(name: str) -> str:
    for prefix in _KEX_PREFIXES:
        if name.startswith(prefix + "-") or name.startswith(prefix + "_"):
            return prefix
    if name.startswith("TLS_") and "MLKEM" in name.upper():
        return "ML-KEM"
    if name.startswith("TLS_"):
        return "TLS1.3"
    return "RSA"


def _extract_auth(name: str) -> str:
    if name.startswith("TLS_"):
        return "TLS1.3"
    parts = name.split("-")
    if len(parts) >= 2 and parts[0] in {p.replace("-", "") for p in _KEX_PREFIXES}:
        if parts[1] in _AUTH_NAMES:
            return parts[1]
    if "aNULL" in name:
        return "NULL"
    return "RSA"


def _extract_cipher(name: str, bits: int) -> tuple[str, str]:
    """Return (cipher_name, mode)."""
    upper = name.upper()
    if "CHACHA20" in upper:
        return "CHACHA20", "POLY1305"
    if "NULL" in upper and ("ENC" in upper or name.startswith("TLS_")):
        return "NULL", "NONE"

    for prefix in ("AES", "CAMELLIA", "ARIA"):
        if prefix in upper:
            mode = "CBC"
            if "GCM" in upper:
                mode = "GCM"
            elif "CCM" in upper:
                mode = "CCM"
            return f"{prefix}-{bits}", mode

    if "3DES" in upper or "DES-CBC3" in upper:
        return "3DES", "CBC"
    if "DES" in upper:
        return "DES", "CBC"
    if "RC4" in upper:
        return "RC4", "STREAM"
    if "RC2" in upper:
        return "RC2", "CBC"
    if "IDEA" in upper:
        return "IDEA", "CBC"
    if "SEED" in upper:
        return "SEED", "CBC"

    if name.startswith("TLS_"):
        token = name[4:]
        if "AES_256_GCM" in token:
            return "AES-256", "GCM"
        if "AES_128_GCM" in token:
            return "AES-128", "GCM"
        if "AES_128_CCM" in token:
            return "AES-128", "CCM"
        if "CHACHA20" in token:
            return "CHACHA20", "POLY1305"

    return "UNKNOWN", "UNKNOWN"


def _extract_mac(name: str) -> str:
    upper = name.upper()
    if "POLY1305" in upper:
        return "POLY1305"
    if "GCM" in upper or "CCM" in upper:
        return "AEAD"
    parts = name.replace("_", "-").split("-")
    for part in reversed(parts):
        p = part.upper()
        if p in ("SHA384", "SHA512"):
            return p
        if p == "SHA256":
            return "SHA256"
        if p == "SHA":
            return "SHA1"
        if p == "MD5":
            return "MD5"
    return "UNKNOWN"


# ---------------------------------------------------------------------------
# Risk lookup helpers
# ---------------------------------------------------------------------------

def _lookup(table: dict[str, RiskAssessment], key: str) -> RiskAssessment:
    return table.get(key, _UNKNOWN)


def _analyze_cipher(cipher: CipherInfo, is_negotiated: bool = False) -> CipherAnalysis:
    kex_name = _extract_kex(cipher.name)
    auth_name = _extract_auth(cipher.name)
    cipher_name, mode_name = _extract_cipher(cipher.name, cipher.bits)
    mac_name = _extract_mac(cipher.name)

    kex_risk = _lookup(KEX_RISK, kex_name)
    if kex_name == "TLS1.3":
        kex_risk = RiskAssessment(
            Risk.CRIT,
            "TLS 1.3 uses ECDHE/X25519 by default — vulnerable to Shor's",
            "Enable hybrid PQC key exchange (X25519+ML-KEM-768)",
        )

    auth_risk = _lookup(AUTH_RISK, auth_name)
    if auth_name == "TLS1.3":
        auth_risk = RiskAssessment(
            Risk.CRIT,
            "Authentication via certificate (typically ECDSA/RSA) — quantum-vulnerable",
            "Deploy ML-DSA (FIPS 204) certificates",
        )

    return CipherAnalysis(
        name=cipher.name,
        protocol=cipher.protocol,
        bits=cipher.bits,
        key_exchange=ComponentRisk("Key Exchange", kex_name, kex_risk),
        authentication=ComponentRisk("Authentication", auth_name, auth_risk),
        encryption=ComponentRisk("Encryption", cipher_name, _lookup(CIPHER_RISK, cipher_name)),
        mac=ComponentRisk("MAC/Hash", mac_name, _lookup(HASH_RISK, mac_name)),
        is_negotiated=is_negotiated,
    )


# ---------------------------------------------------------------------------
# Certificate analysis
# ---------------------------------------------------------------------------

def _analyze_cert(cert) -> CertAnalysis:
    sig_risk = _lookup(CERT_SIG_RISK, cert.sig_algorithm)
    if sig_risk is _UNKNOWN:
        sig_upper = cert.sig_algorithm.upper()
        if "RSA" in sig_upper:
            sig_risk = RiskAssessment(
                Risk.CRIT, "RSA-based signature; quantum-vulnerable",
                "Re-issue with ML-DSA (FIPS 204)")
        elif "ECDSA" in sig_upper or "EC" in sig_upper:
            sig_risk = RiskAssessment(
                Risk.CRIT, "ECDSA-based signature; quantum-vulnerable",
                "Re-issue with ML-DSA (FIPS 204)")

    key_risk = _lookup(CERT_KEY_RISK, cert.key_type)

    return CertAnalysis(
        subject=cert.subject,
        issuer=cert.issuer,
        not_before=cert.not_before,
        not_after=cert.not_after,
        san=cert.san,
        key_risk=ComponentRisk(
            "Public Key",
            f"{cert.key_type} {cert.key_size}-bit",
            key_risk,
        ),
        sig_risk=ComponentRisk("Signature", cert.sig_algorithm, sig_risk),
    )


# ---------------------------------------------------------------------------
# Recommendation deduplication
# ---------------------------------------------------------------------------

def _collect_recommendations(
    cipher_analyses: list[CipherAnalysis],
    cert_analysis: CertAnalysis | None,
    protocols: list[ProtocolRisk],
) -> list[RiskAssessment]:
    seen: set[str] = set()
    recs: list[RiskAssessment] = []

    def _add(assessment: RiskAssessment) -> None:
        if assessment.recommendation and assessment.recommendation not in seen:
            seen.add(assessment.recommendation)
            recs.append(assessment)

    for proto in protocols:
        if proto.assessment:
            _add(proto.assessment)

    for ca in cipher_analyses:
        for comp in (ca.key_exchange, ca.authentication, ca.encryption, ca.mac):
            _add(comp.assessment)

    if cert_analysis:
        _add(cert_analysis.key_risk.assessment)
        _add(cert_analysis.sig_risk.assessment)

    recs.sort(key=lambda r: r.level)
    return recs


# ---------------------------------------------------------------------------
# Main analysis entry point
# ---------------------------------------------------------------------------

def analyze(scan_result: ScanResult) -> Analysis:
    """Produce a full PQC risk analysis from scan results."""
    any_supported = any(scan_result.protocols.values())

    protocols: list[ProtocolRisk] = []
    if any_supported:
        for name in ["TLSv1.3", "TLSv1.2", "TLSv1.1", "TLSv1"]:
            supported = scan_result.protocols.get(name, False)
            assessment = _lookup(PROTOCOL_RISK, name) if supported else None
            protocols.append(ProtocolRisk(name, supported, assessment))

    cipher_analyses: list[CipherAnalysis] = []
    negotiated_name = scan_result.negotiated.name if scan_result.negotiated else None

    if scan_result.ciphers:
        for cipher in scan_result.ciphers:
            cipher_analyses.append(
                _analyze_cipher(cipher, cipher.name == negotiated_name)
            )
    elif scan_result.negotiated:
        cipher_analyses.append(_analyze_cipher(scan_result.negotiated, True))

    cert_analysis = None
    if scan_result.certificate:
        cert_analysis = _analyze_cert(scan_result.certificate)

    recommendations = _collect_recommendations(
        cipher_analyses, cert_analysis, protocols
    )

    all_risks: list[Risk] = []
    for proto in protocols:
        if proto.assessment:
            all_risks.append(proto.assessment.level)
    for ca in cipher_analyses:
        for comp in (ca.key_exchange, ca.authentication, ca.encryption, ca.mac):
            all_risks.append(comp.assessment.level)
    if cert_analysis:
        all_risks.append(cert_analysis.key_risk.assessment.level)
        all_risks.append(cert_analysis.sig_risk.assessment.level)

    overall = min(all_risks) if all_risks else None

    return Analysis(
        host=scan_result.host,
        port=scan_result.port,
        scan_time=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        protocols=protocols,
        cipher_analyses=cipher_analyses,
        cert_analysis=cert_analysis,
        recommendations=recommendations,
        overall_risk=overall,
    )
