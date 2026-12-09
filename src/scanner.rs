//! TLS/SSL scanner — connects to services and extracts crypto details.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use std::ffi::CStr;
use std::os::raw::{c_char, c_int, c_void};

use foreign_types::ForeignTypeRef;
use openssl::pkey::Id as PKeyId;
use openssl::ssl::{Ssl, SslContext, SslMethod, SslRef, SslStream, SslVerifyMode, SslVersion};

use crate::models::{CertInfo, CipherInfo, KexInfo, ScanResult};

extern "C" {
    /// Name of the key-exchange group negotiated on this connection
    /// (OpenSSL 3.2+). Not wrapped by the `openssl` crate.
    fn SSL_get0_group_name(ssl: *mut openssl_sys::SSL) -> *const c_char;
}

/// `SSL_get0_peer_signature_name()` is a macro over `SSL_ctrl` with this
/// command (OpenSSL 3.5+); older libraries return 0 for an unknown command.
const SSL_CTRL_GET_PEER_SIGNATURE_NAME: c_int = 141;

/// STARTTLS application protocols understood by `--starttls` and URL schemes.
pub const STARTTLS_PROTOCOLS: &[&str] = &["smtp", "imap", "pop3", "ftp", "ldap", "postgres"];

/// Everything read from one completed handshake with default client settings.
pub struct Handshake {
    pub cipher: Option<CipherInfo>,
    pub certificate: Option<openssl::x509::X509>,
    /// Certificates sent after the leaf.
    pub chain: Vec<CertInfo>,
    pub group: Option<String>,
    pub peer_signature: Option<String>,
}

/// Post-quantum TLS 1.3 groups offered to the server one at a time.
/// Hybrids first (what browsers and CDNs deploy), then pure ML-KEM.
pub const PQ_GROUPS: &[&str] = &[
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
    "MLKEM768",
    "MLKEM1024",
];

/// True if an OpenSSL group name denotes an ML-KEM (hybrid or pure) group.
pub fn is_pq_group(name: &str) -> bool {
    name.to_uppercase().contains("MLKEM")
}

fn peer_signature_name(ssl: &SslRef) -> Option<String> {
    let mut ptr: *const c_char = std::ptr::null();
    // SAFETY: `ssl` is a live SSL object and `ptr` is a valid out-pointer; on
    // success OpenSSL stores a static NUL-terminated string in it.
    let ok = unsafe {
        openssl_sys::SSL_ctrl(
            ssl.as_ptr(),
            SSL_CTRL_GET_PEER_SIGNATURE_NAME,
            0,
            &mut ptr as *mut *const c_char as *mut c_void,
        )
    };
    if ok != 1 || ptr.is_null() {
        return None;
    }
    let name = unsafe { CStr::from_ptr(ptr) }.to_string_lossy().into_owned();
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

fn negotiated_group(ssl: &SslRef) -> Option<String> {
    // SAFETY: `ssl` is a live SSL object; the returned pointer is either NULL
    // or a static NUL-terminated string owned by OpenSSL.
    let ptr = unsafe { SSL_get0_group_name(ssl.as_ptr()) };
    if ptr.is_null() {
        return None;
    }
    let name = unsafe { CStr::from_ptr(ptr) }.to_string_lossy().into_owned();
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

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
    make_ssl_context_with_groups(version, cipher_list, ciphersuites, None)
}

/// As `make_ssl_context`, optionally restricting the key-exchange groups offered.
fn make_ssl_context_with_groups(
    version: Option<SslVersion>,
    cipher_list: Option<&str>,
    ciphersuites: Option<&str>,
    groups: Option<&str>,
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
    if let Some(g) = groups {
        // An unknown group must fail the probe rather than fall back to defaults.
        builder.set_groups_list(g)?;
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
        "ldap" => starttls_ldap(tcp),
        "postgres" => starttls_postgres(tcp),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unknown STARTTLS protocol: {}", other),
        )),
    }
}

/// True once `buf` ends with the last line of an SMTP reply: a line whose
/// three-digit code is followed by a space rather than a hyphen (RFC 5321 4.2).
fn smtp_reply_complete(buf: &[u8]) -> bool {
    if !buf.ends_with(b"\n") {
        return false;
    }
    let body = &buf[..buf.len() - 1];
    let start = body.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
    let line = &body[start..];
    line.len() >= 3
        && line[..3].iter().all(u8::is_ascii_digit)
        && line.get(3).map_or(true, |&b| b == b' ' || b == b'\r')
}

/// Read one complete, possibly multi-line, SMTP reply. A reply may arrive in
/// several TCP segments, so a single read is not enough.
fn recv_smtp_reply(tcp: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    while !smtp_reply_complete(&buf) {
        let chunk = recv_bytes(tcp)?;
        if chunk.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed during SMTP reply",
            ));
        }
        buf.extend_from_slice(&chunk);
        if buf.len() > 64 * 1024 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "SMTP reply too long"));
        }
    }
    Ok(buf)
}

/// LDAP StartTLS (RFC 4511 4.14): an ExtendedRequest, message ID 1, carrying
/// the OID 1.3.6.1.4.1.1466.20037.
const LDAP_STARTTLS_REQUEST: &[u8] = b"\x30\x1d\x02\x01\x01\x77\x18\x80\x161.3.6.1.4.1.1466.20037";

/// Skip a BER length field starting at `pos`; returns the index after it.
fn skip_ber_length(buf: &[u8], pos: usize) -> Option<usize> {
    let first = *buf.get(pos)?;
    if first & 0x80 == 0 {
        Some(pos + 1)
    } else {
        Some(pos + 1 + (first & 0x7f) as usize)
    }
}

/// True if `resp` is an LDAP ExtendedResponse whose resultCode is success:
/// SEQUENCE { messageID INTEGER 1, [APPLICATION 24] { ENUMERATED 0, ... } }.
fn ldap_starttls_accepted(resp: &[u8]) -> bool {
    let check = || -> Option<bool> {
        if *resp.first()? != 0x30 {
            return Some(false);
        }
        let pos = skip_ber_length(resp, 1)?;
        if resp.get(pos..pos + 3)? != [0x02, 0x01, 0x01] || *resp.get(pos + 3)? != 0x78 {
            return Some(false);
        }
        let pos = skip_ber_length(resp, pos + 4)?;
        Some(resp.get(pos..pos + 3)? == [0x0a, 0x01, 0x00])
    };
    check().unwrap_or(false)
}

fn starttls_ldap(tcp: &mut TcpStream) -> io::Result<()> {
    tcp.write_all(LDAP_STARTTLS_REQUEST)?;
    let resp = recv_bytes(tcp)?;
    if !ldap_starttls_accepted(&resp) {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "server rejected LDAP StartTLS",
        ));
    }
    Ok(())
}

/// PostgreSQL SSLRequest: length 8, request code 80877103. The server answers
/// with the single byte `S` if it will speak TLS.
const POSTGRES_SSL_REQUEST: &[u8] = &[0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];

fn starttls_postgres(tcp: &mut TcpStream) -> io::Result<()> {
    tcp.write_all(POSTGRES_SSL_REQUEST)?;
    let mut answer = [0u8; 1];
    tcp.read_exact(&mut answer)?;
    if answer[0] != b'S' {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "server does not accept TLS (SSLRequest refused)",
        ));
    }
    Ok(())
}

fn starttls_smtp(tcp: &mut TcpStream, hostname: &str) -> io::Result<()> {
    recv_smtp_reply(tcp)?; // banner
    tcp.write_all(format!("EHLO {}\r\n", hostname).as_bytes())?;
    recv_smtp_reply(tcp)?; // EHLO response
    tcp.write_all(b"STARTTLS\r\n")?;
    let resp = recv_smtp_reply(tcp)?;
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
    let (cipher, cert, _group) = get_negotiated_with_group(host, port, timeout, starttls);
    (cipher, cert)
}

/// Offer each post-quantum group on its own over TLS 1.3 and record which
/// ones the server completes a handshake with.
pub fn probe_pq_groups(
    host: &str,
    port: u16,
    timeout: Duration,
    starttls: Option<&str>,
) -> (Vec<String>, Vec<String>) {
    let mut probed = Vec::new();
    let mut accepted = Vec::new();

    for &group in PQ_GROUPS {
        let ctx = match make_ssl_context_with_groups(
            Some(SslVersion::TLS1_3),
            None,
            None,
            Some(group),
        ) {
            Ok(c) => c,
            Err(_) => continue, // local OpenSSL build lacks this group
        };
        probed.push(group.to_string());
        if let Ok(stream) = tls_connect(&ctx, host, port, timeout, starttls) {
            let got = negotiated_group(stream.ssl());
            if got.as_deref().map(is_pq_group).unwrap_or(false) {
                accepted.push(group.to_string());
            }
        }
    }

    (probed, accepted)
}

/// As `get_negotiated`, also returning the negotiated key-exchange group.
pub fn get_negotiated_with_group(
    host: &str,
    port: u16,
    timeout: Duration,
    starttls: Option<&str>,
) -> (
    Option<CipherInfo>,
    Option<openssl::x509::X509>,
    Option<String>,
) {
    match handshake(host, port, timeout, starttls) {
        Some(h) => (h.cipher, h.certificate, h.group),
        None => (None, None, None),
    }
}

/// Complete one handshake with default client settings and read everything
/// the connection exposes: cipher, certificate chain, group, signature scheme.
pub fn handshake(
    host: &str,
    port: u16,
    timeout: Duration,
    starttls: Option<&str>,
) -> Option<Handshake> {
    let ctx = make_ssl_context(None, None, None).ok()?;
    let stream = tls_connect(&ctx, host, port, timeout, starttls).ok()?;
    let ssl = stream.ssl();

    let cipher = ssl.current_cipher().map(|c| CipherInfo {
        name: c.name().to_string(),
        protocol: c.version().to_string(),
        bits: c.bits().secret as u32, // effective (secret) bits
    });
    let certificate = ssl.peer_certificate();

    // On the client side the chain starts with the leaf; keep only what follows.
    let leaf_der = certificate.as_ref().and_then(|c| c.to_der().ok());
    let chain = ssl
        .peer_cert_chain()
        .map(|stack| {
            stack
                .iter()
                .filter(|c| c.to_der().ok() != leaf_der)
                .filter_map(|c| {
                    let owned = c.to_owned();
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        parse_certificate(&owned)
                    }))
                    .ok()
                })
                .collect()
        })
        .unwrap_or_default();

    Some(Handshake {
        cipher,
        certificate,
        chain,
        group: negotiated_group(ssl),
        peer_signature: peer_signature_name(ssl),
    })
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
        service: "tls".to_string(),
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
    let mut cert_obj = None;
    if let Some(h) = handshake(host, port, timeout, starttls) {
        result.negotiated = h.cipher;
        result.kex.negotiated_group = h.group;
        result.chain = h.chain;
        result.peer_signature = h.peer_signature;
        cert_obj = h.certificate;
    }

    // Post-quantum group probe (ML-KEM groups exist only in TLS 1.3)
    if result.protocols.get("TLSv1.3").copied().unwrap_or(false) {
        let (probed, accepted) = probe_pq_groups(host, port, timeout, starttls);
        result.kex = KexInfo {
            negotiated_group: result.kex.negotiated_group.take(),
            pq_groups_probed: probed,
            pq_groups_accepted: accepted,
        };
    }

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

/// Probe an SSH server: read its identification string and algorithm lists.
pub fn scan_ssh(host: &str, port: u16, timeout: Duration) -> ScanResult {
    let mut result = ScanResult {
        host: host.to_string(),
        port,
        service: "ssh".to_string(),
        ..Default::default()
    };
    match crate::ssh::probe(host, port, timeout) {
        Ok(info) => result.ssh = Some(info),
        Err(e) => result.errors.push(format!("SSH probe failed: {}", e)),
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pq_group_names() {
        assert!(is_pq_group("X25519MLKEM768"));
        assert!(is_pq_group("mlkem1024"));
        assert!(!is_pq_group("x25519"));
        assert!(!is_pq_group("secp384r1"));
    }

    #[test]
    fn smtp_single_line_reply() {
        assert!(smtp_reply_complete(b"220 mail.example.com ESMTP\r\n"));
        assert!(smtp_reply_complete(b"220\r\n"));
    }

    #[test]
    fn smtp_multi_line_reply_waits_for_last_line() {
        assert!(!smtp_reply_complete(b"250-mail.example.com\r\n250-PIPELINING\r\n"));
        assert!(smtp_reply_complete(b"250-mail.example.com\r\n250-PIPELINING\r\n250 STARTTLS\r\n"));
    }

    #[test]
    fn smtp_partial_segment_is_incomplete() {
        assert!(!smtp_reply_complete(b""));
        assert!(!smtp_reply_complete(b"220 mail.exam"));
        assert!(!smtp_reply_complete(b"250-first\r\n250 sec"));
    }

    #[test]
    fn ldap_request_is_well_formed() {
        // SEQUENCE length covers the rest; the OID is 22 bytes.
        assert_eq!(LDAP_STARTTLS_REQUEST.len(), 2 + LDAP_STARTTLS_REQUEST[1] as usize);
        assert_eq!(LDAP_STARTTLS_REQUEST[8] as usize, "1.3.6.1.4.1.1466.20037".len());
        assert!(LDAP_STARTTLS_REQUEST.ends_with(b"1.3.6.1.4.1.1466.20037"));
    }

    #[test]
    fn ldap_success_and_refusal() {
        // ExtendedResponse, resultCode success(0), empty matchedDN and message
        let ok = [0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00];
        // resultCode protocolError(2)
        let refused = [0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x02, 0x04, 0x00, 0x04, 0x00];
        assert!(ldap_starttls_accepted(&ok));
        assert!(!ldap_starttls_accepted(&refused));
        assert!(!ldap_starttls_accepted(b""));
        assert!(!ldap_starttls_accepted(b"220 not ldap\r\n"));
    }

    #[test]
    fn postgres_request_bytes() {
        assert_eq!(u32::from_be_bytes([0, 0, 0, 8]) as usize, POSTGRES_SSL_REQUEST.len());
        assert_eq!(
            u32::from_be_bytes([
                POSTGRES_SSL_REQUEST[4],
                POSTGRES_SSL_REQUEST[5],
                POSTGRES_SSL_REQUEST[6],
                POSTGRES_SSL_REQUEST[7]
            ]),
            80877103
        );
    }
}
