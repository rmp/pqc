//! SSH probe — reads the server's identification string and KEXINIT message
//! (RFC 4253 sections 4.2 and 7.1). No authentication is attempted.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use crate::models::SshInfo;

const SSH_MSG_KEXINIT: u8 = 20;
const MAX_PACKET: usize = 256 * 1024;
const CLIENT_ID: &[u8] = b"SSH-2.0-pqc_probe\r\n";

/// Parse the payload of an SSH_MSG_KEXINIT packet into its name-lists.
///
/// Layout: message type (1 byte), cookie (16 bytes), then ten name-lists,
/// each a big-endian u32 length followed by a comma-separated ASCII string.
/// Pseudo-algorithms that only signal extensions are dropped from the
/// key-exchange list.
pub fn parse_kexinit(payload: &[u8]) -> Result<SshInfo, String> {
    if payload.first() != Some(&SSH_MSG_KEXINIT) {
        return Err("first packet was not KEXINIT".to_string());
    }
    let mut pos = 17;
    let mut lists: Vec<Vec<String>> = Vec::with_capacity(10);
    for _ in 0..10 {
        let len_bytes = payload
            .get(pos..pos + 4)
            .ok_or_else(|| "truncated KEXINIT".to_string())?;
        let len = u32::from_be_bytes([len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]]) as usize;
        pos += 4;
        let raw = payload
            .get(pos..pos + len)
            .ok_or_else(|| "truncated KEXINIT".to_string())?;
        pos += len;
        lists.push(
            String::from_utf8_lossy(raw)
                .split(',')
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect(),
        );
    }

    let kex_algorithms = lists[0]
        .iter()
        .filter(|k| !k.starts_with("ext-info-") && !k.starts_with("kex-strict-"))
        .cloned()
        .collect();

    Ok(SshInfo {
        banner: String::new(),
        kex_algorithms,
        host_key_algorithms: lists[1].clone(),
        ciphers: lists[3].clone(), // server-to-client
        macs: lists[5].clone(),    // server-to-client
    })
}

/// Connect, exchange identification strings and read the server's KEXINIT.
pub fn probe(host: &str, port: u16, timeout: Duration) -> Result<SshInfo, String> {
    let addr = format!("{}:{}", host, port)
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
        .next()
        .ok_or_else(|| "no addresses resolved".to_string())?;
    let tcp = TcpStream::connect_timeout(&addr, timeout).map_err(|e| e.to_string())?;
    tcp.set_read_timeout(Some(timeout)).map_err(|e| e.to_string())?;
    tcp.set_write_timeout(Some(timeout)).map_err(|e| e.to_string())?;
    read_kexinit(tcp).map_err(|e| e.to_string())
}

fn read_kexinit(tcp: TcpStream) -> io::Result<SshInfo> {
    let invalid = |msg: &str| io::Error::new(io::ErrorKind::InvalidData, msg.to_string());
    let mut writer = tcp.try_clone()?;
    let mut reader = BufReader::new(tcp);

    // The server may send other lines before its identification string.
    let mut banner = String::new();
    for _ in 0..20 {
        let mut line = Vec::new();
        if reader.by_ref().take(1024).read_until(b'\n', &mut line)? == 0 {
            break;
        }
        if line.starts_with(b"SSH-") {
            banner = String::from_utf8_lossy(&line).trim().to_string();
            break;
        }
    }
    if banner.is_empty() {
        return Err(invalid("no SSH identification string"));
    }

    writer.write_all(CLIENT_ID)?;

    let mut header = [0u8; 5];
    reader.read_exact(&mut header)?;
    let packet_len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
    let padding_len = header[4] as usize;
    if packet_len < 2 || packet_len > MAX_PACKET || padding_len + 1 > packet_len {
        return Err(invalid("implausible SSH packet length"));
    }
    let mut body = vec![0u8; packet_len - 1];
    reader.read_exact(&mut body)?;
    body.truncate(packet_len - 1 - padding_len);

    let mut info = parse_kexinit(&body).map_err(|e| invalid(&e))?;
    info.banner = banner;
    Ok(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kexinit(lists: &[&str]) -> Vec<u8> {
        let mut p = vec![SSH_MSG_KEXINIT];
        p.extend_from_slice(&[0u8; 16]);
        for l in lists {
            p.extend_from_slice(&(l.len() as u32).to_be_bytes());
            p.extend_from_slice(l.as_bytes());
        }
        p.extend_from_slice(&[0, 0, 0, 0, 0]); // first_kex_packet_follows + reserved
        p
    }

    const LISTS: [&str; 10] = [
        "mlkem768x25519-sha256,curve25519-sha256,ext-info-s,kex-strict-s-v00@openssh.com",
        "ssh-ed25519,rsa-sha2-512",
        "aes128-ctr",
        "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
        "hmac-sha1",
        "hmac-sha2-256-etm@openssh.com",
        "none",
        "none",
        "",
        "",
    ];

    #[test]
    fn parses_all_lists() {
        let info = parse_kexinit(&kexinit(&LISTS)).unwrap();
        assert_eq!(info.kex_algorithms, vec!["mlkem768x25519-sha256", "curve25519-sha256"]);
        assert_eq!(info.host_key_algorithms, vec!["ssh-ed25519", "rsa-sha2-512"]);
        assert_eq!(info.ciphers, vec!["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"]);
        assert_eq!(info.macs, vec!["hmac-sha2-256-etm@openssh.com"]);
    }

    #[test]
    fn rejects_other_message_types() {
        let mut p = kexinit(&LISTS);
        p[0] = 2;
        assert!(parse_kexinit(&p).is_err());
        assert!(parse_kexinit(&[]).is_err());
    }

    #[test]
    fn rejects_truncated_payload() {
        let p = kexinit(&LISTS);
        assert!(parse_kexinit(&p[..40]).is_err());
    }

    #[test]
    fn rejects_length_past_end() {
        let mut p = vec![SSH_MSG_KEXINIT];
        p.extend_from_slice(&[0u8; 16]);
        p.extend_from_slice(&0xffff_ffffu32.to_be_bytes());
        p.extend_from_slice(b"abc");
        assert!(parse_kexinit(&p).is_err());
    }
}
