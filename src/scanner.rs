//! TLS/SSL scanner — connects to services and extracts crypto details.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use openssl::pkey::Id as PKeyId;
use openssl::ssl::{Ssl, SslContext, SslMethod, SslStream, SslVerifyMode, SslVersion};

use crate::models::{CertInfo, CipherInfo, ScanResult};

// ---------------------------------------------------------------------------
// TLS protocol version table
// ---------------------------------------------------------------------------

const PROTOCOL_VERSIONS: &[(&str, SslVersion)] = &[
    ("TLSv1.3", SslVersion::TLS1_3),
    ("TLSv1.2", SslVersion::TLS1_2),
    ("TLSv1.1", SslVersion::TLS1_1),
    ("TLSv1", SslVersion::TLS1),
];

const ALL_PROTOCOL_NAMES: &[&str] = &["TLSv1.3", "TLSv1.2", "TLSv1.1", "TLSv1"];

/// Standard TLS 1.3 cipher suites in preference order.
const TLS13_SUITES: &[&str] = &[
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
    "TLS_AES_128_GCM_SHA256",
    "TLS_AES_128_CCM_8_SHA256",
    "TLS_AES_128_CCM_SHA256",
];

// ---------------------------------------------------------------------------
// Backend info
// ---------------------------------------------------------------------------

pub fn ssl_backend_info() -> String {
    openssl::version::version().to_string()
}

// ---------------------------------------------------------------------------
// Low-level TCP + TLS helpers
// ---------------------------------------------------------------------------

fn connect_tcp(host: &str, port: u16, timeout: Duration) -> io::Result<TcpStream> {
    let addr_str = format!("{}:{}", host, port);
    let addrs: Vec<_> = addr_str.to_socket_addrs()?.collect();
    let mut last_err = io::Error::new(io::ErrorKind::Other, "no addresses resolved");
    for addr in &addrs {
        match TcpStream::connect_timeout(addr, timeout) {
            Ok(stream) => {
                stream.set_read_timeout(Some(timeout))?;
                stream.set_write_timeout(Some(timeout))?;
                return Ok(stream);
            }
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

/// Build an `SslContext` with the given version pin and cipher constraints.
fn make_ssl_context(
    version: Option<SslVersion>,
    cipher_list: Option<&str>,
    ciphersuites: Option<&str>,
) -> Result<openssl::ssl::SslContext, openssl::error::ErrorStack> {
    let mut builder = SslContext::builder(SslMethod::tls_client())?;
    builder.set_verify(SslVerifyMode::NONE);

    if let Some(v) = version {
        builder.set_min_proto_version(Some(v))?;
        builder.set_max_proto_version(Some(v))?;
    }
    if let Some(ciphers) = cipher_list {
        // Best-effort: ignore errors from unsupported cipher strings
        let _ = builder.set_cipher_list(ciphers);
    }
    if let Some(suites) = ciphersuites {
        let _ = builder.set_ciphersuites(suites);
    }

    Ok(builder.build())
}

/// Wrap a `TcpStream` (optionally after a STARTTLS upgrade) in TLS.
fn tls_connect(
    ctx: &openssl::ssl::SslContext,
    host: &str,
    port: u16,
    timeout: Duration,
    starttls: Option<&str>,
) -> Result<SslStream<TcpStream>, String> {
    let mut tcp = connect_tcp(host, port, timeout).map_err(|e| e.to_string())?;

    if let Some(proto) = starttls {
        do_starttls(&mut tcp, host, proto).map_err(|e| e.to_string())?;
    }

    let mut ssl = Ssl::new(ctx).map_err(|e| e.to_string())?;
    // Set SNI hostname — needed for servers that serve different certs per vhost.
    // This is separate from certificate verification (which we keep disabled).
    if let Err(e) = ssl.set_hostname(host) {
        // Non-fatal: IP addresses and some hostnames don't need SNI
        let _ = e;
    }
    ssl.connect(tcp).map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// STARTTLS protocol upgraders
// ---------------------------------------------------------------------------

fn recv_bytes(tcp: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; 4096];
    let n = tcp.read(&mut buf)?;
    buf.truncate(n);
    Ok(buf)
}

fn do_starttls(tcp: &mut TcpStream, host: &str, proto: &str) -> io::Result<()> {
    match proto {
        "smtp" => starttls_smtp(tcp, host),
        "imap" => starttls_imap(tcp),
        "pop3" => starttls_pop3(tcp),
        "ftp" => starttls_ftp(tcp),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unknown STARTTLS protocol: {}", other),
        )),
    }
}

fn starttls_smtp(tcp: &mut TcpStream, hostname: &str) -> io::Result<()> {
    recv_bytes(tcp)?; // banner
    tcp.write_all(format!("EHLO {}\r\n", hostname).as_bytes())?;
    recv_bytes(tcp)?; // EHLO response
    tcp.write_all(b"STARTTLS\r\n")?;
    let resp = recv_bytes(tcp)?;
    if !resp.starts_with(b"220") {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "server rejected STARTTLS",
        ));
    }
    Ok(())
}

fn starttls_imap(tcp: &mut TcpStream) -> io::Result<()> {
    recv_bytes(tcp)?; // banner
    tcp.write_all(b"a001 STARTTLS\r\n")?;
    let resp = recv_bytes(tcp)?;
    if !resp.windows(2).any(|w| w == b"OK") {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "server rejected STARTTLS",
        ));
    }
    Ok(())
}

fn starttls_pop3(tcp: &mut TcpStream) -> io::Result<()> {
    recv_bytes(tcp)?; // banner
    tcp.write_all(b"STLS\r\n")?;
    let resp = recv_bytes(tcp)?;
    if !resp.starts_with(b"+OK") {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "server rejected STLS",
        ));
    }
    Ok(())
}

fn starttls_ftp(tcp: &mut TcpStream) -> io::Result<()> {
    recv_bytes(tcp)?; // banner
    tcp.write_all(b"AUTH TLS\r\n")?;
    let resp = recv_bytes(tcp)?;
    if !resp.starts_with(b"234") {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "server rejected AUTH TLS",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Certificate parsing
// ---------------------------------------------------------------------------

fn x509name_to_string(name: &openssl::x509::X509NameRef) -> String {
    let mut parts: Vec<String> = name
        .entries()
        .map(|e| {
            let key = e.object().nid().short_name().unwrap_or("?");
            let value = e
                .data()
                .as_utf8()
                .map(|s| s.to_string())
                .unwrap_or_else(|_| "<non-utf8>".to_string());
            format!("{}={}", key, value)
        })
        .collect();
    parts.reverse(); // RFC 4514: most-specific first
    parts.join(",")
}

fn asn1_time_to_iso(t: &openssl::asn1::Asn1TimeRef) -> String {
    let s = t.to_string();
    // OpenSSL format: "Nov 15 12:34:56 2023 GMT" (single-digit days are space-padded)
    let trimmed = s.trim_end_matches(" GMT");
    chrono::NaiveDateTime::parse_from_str(trimmed, "%b %e %H:%M:%S %Y")
        .map(|dt| dt.format("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or(s)
}

fn parse_certificate(cert: &openssl::x509::X509) -> CertInfo {
    let subject = x509name_to_string(cert.subject_name());
    let issuer = x509name_to_string(cert.issuer_name());
    let not_before = asn1_time_to_iso(cert.not_before());
    let not_after = asn1_time_to_iso(cert.not_after());

    let sig_alg = cert
        .signature_algorithm()
        .object()
        .nid()
        .long_name()
        .unwrap_or("unknown")
        .to_string();

    let (key_type, key_size) = match cert.public_key() {
        Ok(pkey) => match pkey.id() {
            PKeyId::RSA => ("RSA".to_string(), pkey.bits()),
            PKeyId::EC => ("EC".to_string(), pkey.bits()),
            PKeyId::ED25519 => ("Ed25519".to_string(), 256),
            PKeyId::ED448 => ("Ed448".to_string(), 448),
            PKeyId::DSA => ("DSA".to_string(), pkey.bits()),
            _ => (format!("Unknown({})", pkey.id().as_raw()), 0),
        },
        Err(_) => ("Unknown".to_string(), 0),
    };

    let san = cert
        .subject_alt_names()
        .map(|stack| {
            stack
                .iter()
                .filter_map(|gn| gn.dnsname().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();

    CertInfo {
        subject,
        issuer,
        not_before,
        not_after,
        sig_algorithm: sig_alg,
        key_type,
        key_size,
        san,
    }
}

// ---------------------------------------------------------------------------
// Public scanning API
// ---------------------------------------------------------------------------

/// Test which TLS protocol versions the server supports.
pub fn probe_protocols(
    host: &str,
    port: u16,
    timeout: Duration,
    starttls: Option<&str>,
) -> HashMap<String, bool> {
    let mut results = HashMap::new();

    for &(name, version) in PROTOCOL_VERSIONS {
        let ctx = match make_ssl_context(Some(version), None, None) {
            Ok(c) => c,
            Err(_) => {
                results.insert(name.to_string(), false);
                continue;
            }
        };
        let supported = tls_connect(&ctx, host, port, timeout, starttls).is_ok();
        results.insert(name.to_string(), supported);
    }

    // Ensure every known protocol name has an entry
    for &name in ALL_PROTOCOL_NAMES {
        results.entry(name.to_string()).or_insert(false);
    }

    results
}

/// Connect with default settings and return the negotiated cipher + peer cert.
pub fn get_negotiated(
    host: &str,
    port: u16,
    timeout: Duration,
    starttls: Option<&str>,
) -> (Option<CipherInfo>, Option<openssl::x509::X509>) {
    let ctx = match make_ssl_context(None, None, None) {
        Ok(c) => c,
        Err(_) => return (None, None),
    };

    let stream = match tls_connect(&ctx, host, port, timeout, starttls) {
        Ok(s) => s,
        Err(_) => return (None, None),
    };

    let cipher = stream.ssl().current_cipher().map(|c| CipherInfo {
        name: c.name().to_string(),
        protocol: c.version().to_string(),
        bits: c.bits().secret as u32, // effective (secret) bits
    });
    let cert = stream.ssl().peer_certificate();

    (cipher, cert)
}

/// Enumerate all cipher suites accepted by the server using an exclusion loop.
///
/// For each protocol version, repeatedly connects while excluding already-found
/// ciphers until the server rejects all remaining offers.
pub fn enumerate_ciphers(
    host: &str,
    port: u16,
    timeout: Duration,
    starttls: Option<&str>,
) -> Vec<CipherInfo> {
    let mut accepted: Vec<CipherInfo> = Vec::new();
    let mut globally_seen: Vec<String> = Vec::new();

    for &(_, version) in PROTOCOL_VERSIONS {
        let is_tls13 = version == SslVersion::TLS1_3;
        let mut excluded_for_proto: Vec<String> = Vec::new();

        loop {
            // Build context with appropriate cipher constraints
            let ctx = if is_tls13 {
                // Offer TLS 1.3 suites minus the ones already found this proto
                let allowed: Vec<&str> = TLS13_SUITES
                    .iter()
                    .filter(|&&s| !excluded_for_proto.iter().any(|x| x == s))
                    .copied()
                    .collect();
                if allowed.is_empty() {
                    break;
                }
                let suites = allowed.join(":");
                match make_ssl_context(Some(version), None, Some(&suites)) {
                    Ok(c) => c,
                    Err(_) => break,
                }
            } else {
                // Build exclusion cipher string: ALL:COMPLEMENTOFALL:!eNULL:!cipher1:!cipher2…
                let mut parts = vec![
                    "ALL".to_string(),
                    "COMPLEMENTOFALL".to_string(),
                    "!eNULL".to_string(),
                ];
                parts.extend(excluded_for_proto.iter().map(|c| format!("!{}", c)));
                let cipher_string = parts.join(":");
                match make_ssl_context(Some(version), Some(&cipher_string), None) {
                    Ok(c) => c,
                    Err(_) => break,
                }
            };

            let stream = match tls_connect(&ctx, host, port, timeout, starttls) {
                Ok(s) => s,
                Err(_) => break,
            };

            let (name, proto_str, bits) = match stream.ssl().current_cipher() {
                Some(c) => (
                    c.name().to_string(),
                    c.version().to_string(),
                    c.bits().secret as u32,
                ),
                None => break,
            };

            // Stop if this cipher was already found under a different protocol
            if globally_seen.contains(&name) {
                break;
            }

            accepted.push(CipherInfo {
                name: name.clone(),
                protocol: proto_str,
                bits,
            });
            globally_seen.push(name.clone());
            excluded_for_proto.push(name);
        }
    }

    accepted
}

/// Perform a complete scan of a target host.
pub fn scan(
    host: &str,
    port: u16,
    timeout: Duration,
    full: bool,
    starttls: Option<&str>,
) -> ScanResult {
    let mut result = ScanResult {
        host: host.to_string(),
        port,
        ..Default::default()
    };

    // Protocol support probe
    match std::panic::catch_unwind(|| probe_protocols(host, port, timeout, starttls)) {
        Ok(protos) => result.protocols = protos,
        Err(_) => result
            .errors
            .push("Protocol probe panicked unexpectedly".to_string()),
    }

    // Negotiated cipher + certificate
    let (negotiated, cert_obj) = get_negotiated(host, port, timeout, starttls);
    result.negotiated = negotiated;

    if let Some(cert) = cert_obj {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| parse_certificate(&cert))) {
            Ok(info) => result.certificate = Some(info),
            Err(_) => result
                .errors
                .push("Certificate parsing failed".to_string()),
        }
    }

    // Full cipher enumeration
    if full {
        result.ciphers = enumerate_ciphers(host, port, timeout, starttls);
    }

    result
}
