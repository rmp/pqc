"""TLS/SSL scanner -- connects to services and extracts crypto details."""

from __future__ import annotations

import socket
import ssl
import sys
from typing import Callable

from pqc.models import CertInfo, CipherInfo, ScanResult

try:
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import (
        dsa,
        ec,
        ed448,
        ed25519,
        rsa,
    )

    _HAS_CRYPTO = True
except ImportError:
    _HAS_CRYPTO = False


# ---------------------------------------------------------------------------
# SSL backend detection
# ---------------------------------------------------------------------------

def ssl_backend_info() -> str:
    """Return a human-readable description of the SSL backend."""
    version = getattr(ssl, "OPENSSL_VERSION", "unknown")
    return version


def _build_protocol_list() -> list[tuple[str, ssl.TLSVersion]]:
    """Build the list of protocol versions to probe.

    Some OpenSSL/LibreSSL builds compile out TLS 1.0/1.1 entirely, which
    makes setting min/max_version raise ValueError.  We only include
    versions that the runtime actually supports.
    """
    candidates = [
        ("TLSv1.3", ssl.TLSVersion.TLSv1_3),
        ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
        ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
        ("TLSv1", ssl.TLSVersion.TLSv1),
    ]
    supported: list[tuple[str, ssl.TLSVersion]] = []
    for name, version in candidates:
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.minimum_version = version
            ctx.maximum_version = version
            supported.append((name, version))
        except (ValueError, ssl.SSLError):
            pass
    return supported


_PROTOCOLS = _build_protocol_list()

_ALL_PROTOCOL_NAMES = ["TLSv1.3", "TLSv1.2", "TLSv1.1", "TLSv1"]


# ---------------------------------------------------------------------------
# STARTTLS upgraders
# ---------------------------------------------------------------------------

def _starttls_smtp(sock: socket.socket, hostname: str) -> None:
    sock.recv(4096)
    sock.sendall(f"EHLO {hostname}\r\n".encode())
    sock.recv(4096)
    sock.sendall(b"STARTTLS\r\n")
    resp = sock.recv(4096)
    if not resp.startswith(b"220"):
        raise ConnectionError("Server rejected STARTTLS")


def _starttls_imap(sock: socket.socket, _hostname: str) -> None:
    sock.recv(4096)
    sock.sendall(b"a001 STARTTLS\r\n")
    resp = sock.recv(4096)
    if b"OK" not in resp:
        raise ConnectionError("Server rejected STARTTLS")


def _starttls_pop3(sock: socket.socket, _hostname: str) -> None:
    sock.recv(4096)
    sock.sendall(b"STLS\r\n")
    resp = sock.recv(4096)
    if not resp.startswith(b"+OK"):
        raise ConnectionError("Server rejected STLS")


def _starttls_ftp(sock: socket.socket, _hostname: str) -> None:
    sock.recv(4096)
    sock.sendall(b"AUTH TLS\r\n")
    resp = sock.recv(4096)
    if not resp.startswith(b"234"):
        raise ConnectionError("Server rejected AUTH TLS")


STARTTLS_HANDLERS: dict[str, Callable] = {
    "smtp": _starttls_smtp,
    "imap": _starttls_imap,
    "pop3": _starttls_pop3,
    "ftp": _starttls_ftp,
}


# ---------------------------------------------------------------------------
# Certificate parsing
# ---------------------------------------------------------------------------

def _parse_certificate(der_bytes: bytes) -> CertInfo:
    if not _HAS_CRYPTO:
        raise ImportError("cryptography package required for certificate analysis")

    cert = x509.load_der_x509_certificate(der_bytes)

    subject = cert.subject.rfc4514_string()
    issuer = cert.issuer.rfc4514_string()

    sig_oid = cert.signature_algorithm_oid
    sig_alg = getattr(sig_oid, "_name", sig_oid.dotted_string)

    pubkey = cert.public_key()
    if isinstance(pubkey, rsa.RSAPublicKey):
        key_type, key_size = "RSA", pubkey.key_size
    elif isinstance(pubkey, ec.EllipticCurvePublicKey):
        key_type, key_size = "EC", pubkey.key_size
    elif _HAS_CRYPTO and isinstance(pubkey, ed25519.Ed25519PublicKey):
        key_type, key_size = "Ed25519", 256
    elif _HAS_CRYPTO and isinstance(pubkey, ed448.Ed448PublicKey):
        key_type, key_size = "Ed448", 448
    elif isinstance(pubkey, dsa.DSAPublicKey):
        key_type, key_size = "DSA", pubkey.key_size
    else:
        key_type, key_size = type(pubkey).__name__, 0

    try:
        san_ext = cert.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        )
        san = san_ext.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        san = []

    return CertInfo(
        subject=subject,
        issuer=issuer,
        not_before=cert.not_valid_before_utc.isoformat(),
        not_after=cert.not_valid_after_utc.isoformat(),
        sig_algorithm=sig_alg,
        key_type=key_type,
        key_size=key_size,
        san=san,
    )


# ---------------------------------------------------------------------------
# Low-level connection helpers
# ---------------------------------------------------------------------------

def _make_context(
    protocol_version: ssl.TLSVersion | None = None,
    cipher_string: str | None = None,
) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    if protocol_version is not None:
        ctx.minimum_version = protocol_version
        ctx.maximum_version = protocol_version

    if cipher_string is not None:
        try:
            ctx.set_ciphers(cipher_string)
        except ssl.SSLError:
            pass

    return ctx


def _connect(
    host: str,
    port: int,
    ctx: ssl.SSLContext,
    timeout: float,
    starttls: str | None = None,
) -> ssl.SSLSocket:
    raw = socket.create_connection((host, port), timeout=timeout)
    try:
        if starttls and starttls in STARTTLS_HANDLERS:
            STARTTLS_HANDLERS[starttls](raw, host)
        return ctx.wrap_socket(raw, server_hostname=host)
    except Exception:
        raw.close()
        raise


# ---------------------------------------------------------------------------
# Public scanning API
# ---------------------------------------------------------------------------

def probe_protocols(
    host: str, port: int, timeout: float = 10, starttls: str | None = None
) -> dict[str, bool]:
    """Test which TLS protocol versions the server supports."""
    results: dict[str, bool] = {}

    probed_names: set[str] = set()
    for name, version in _PROTOCOLS:
        probed_names.add(name)
        try:
            ctx = _make_context(protocol_version=version)
            conn = _connect(host, port, ctx, timeout, starttls)
            conn.close()
            results[name] = True
        except (ssl.SSLError, OSError, ValueError):
            results[name] = False

    for name in _ALL_PROTOCOL_NAMES:
        if name not in probed_names:
            results[name] = False

    return results


def get_negotiated(
    host: str, port: int, timeout: float = 10, starttls: str | None = None
) -> tuple[CipherInfo | None, bytes | None]:
    """Connect with default settings; return negotiated cipher and DER cert."""
    ctx = _make_context()
    try:
        conn = _connect(host, port, ctx, timeout, starttls)
    except (ssl.SSLError, OSError):
        return None, None

    try:
        cipher_tuple = conn.cipher()
        cert_der = conn.getpeercert(binary_form=True)
        cipher = CipherInfo(
            name=cipher_tuple[0],
            protocol=cipher_tuple[1],
            bits=cipher_tuple[2],
        ) if cipher_tuple else None
        return cipher, cert_der
    finally:
        conn.close()


def enumerate_ciphers(
    host: str, port: int, timeout: float = 10, starttls: str | None = None
) -> list[CipherInfo]:
    """Enumerate all cipher suites accepted by the server.

    Uses an exclusion approach: repeatedly connect, excluding previously
    accepted ciphers, until the server rejects everything.
    """
    accepted: list[CipherInfo] = []
    excluded: set[str] = set()

    for _proto_name, proto_version in _PROTOCOLS:
        excluded_for_proto: set[str] = set()
        while True:
            parts = ["ALL", "COMPLEMENTOFALL", "!eNULL"]
            parts.extend(f"!{c}" for c in excluded_for_proto)
            cipher_string = ":".join(parts)

            try:
                ctx = _make_context(
                    protocol_version=proto_version,
                    cipher_string=cipher_string,
                )
            except (ValueError, ssl.SSLError):
                break

            try:
                conn = _connect(host, port, ctx, timeout, starttls)
            except (ssl.SSLError, OSError):
                break

            try:
                cipher_tuple = conn.cipher()
                if not cipher_tuple or cipher_tuple[0] in excluded:
                    break
                info = CipherInfo(
                    name=cipher_tuple[0],
                    protocol=cipher_tuple[1],
                    bits=cipher_tuple[2],
                )
                accepted.append(info)
                excluded.add(cipher_tuple[0])
                excluded_for_proto.add(cipher_tuple[0])
            finally:
                conn.close()

    return accepted


def scan(
    host: str,
    port: int = 443,
    timeout: float = 10,
    full: bool = False,
    starttls: str | None = None,
) -> ScanResult:
    """Perform a complete scan of a target host."""
    result = ScanResult(host=host, port=port, protocols={})
    errors: list[str] = []

    # Probe protocol support
    try:
        result.protocols = probe_protocols(host, port, timeout, starttls)
    except OSError as e:
        errors.append(f"Protocol probe failed: {e}")

    # Get negotiated cipher and certificate
    try:
        negotiated, cert_der = get_negotiated(host, port, timeout, starttls)
        result.negotiated = negotiated
    except OSError as e:
        errors.append(f"Connection failed: {e}")
        cert_der = None

    # Parse certificate
    if cert_der and _HAS_CRYPTO:
        try:
            result.certificate = _parse_certificate(cert_der)
        except Exception as e:
            errors.append(f"Certificate parsing failed: {e}")
    elif cert_der and not _HAS_CRYPTO:
        errors.append(
            "Install 'cryptography' package for certificate analysis"
        )

    # Full cipher enumeration
    if full:
        try:
            result.ciphers = enumerate_ciphers(host, port, timeout, starttls)
        except OSError as e:
            errors.append(f"Cipher enumeration failed: {e}")

    result.errors = errors
    return result
