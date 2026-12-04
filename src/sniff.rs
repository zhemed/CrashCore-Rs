//! 流量嗅探：TLS ClientHello 的 SNI、HTTP 请求的 Host。
//!
//! 与 sing-box 行为对齐：
//! - `sniff` 规则命中后先「窥探」连接开头的字节（不消耗，最多等到 timeout），
//!   解析出域名/协议后把字节放回，继续匹配后续规则；
//! - 服务端先说话的端口（SMTP/IMAP/POP3）直接跳过嗅探；
//! - 解析信息不足时继续读（NeedMore），确定为非 TLS/HTTP 时立即停止。

use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

use crate::log;

pub const PROTOCOL_TLS: &str = "tls";
pub const PROTOCOL_HTTP: &str = "http";
/// QUIC（UDP Initial 包里的 TLS ClientHello）。
pub const PROTOCOL_QUIC: &str = "quic";

/// 单次窥探最多缓存多少字节（防御恶意/超大握手）。
const MAX_PEEK: usize = 64 * 1024;
const READ_CHUNK: usize = 4096;
/// 默认嗅探超时（对齐 sing-box `constant.ReadPayloadTimeout`）。
pub const DEFAULT_TIMEOUT: Duration = Duration::from_millis(300);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sniffer {
    Tls,
    Http,
    /// 仅用于 UDP：解析 QUIC Initial 包里的 SNI。
    Quic,
}

impl Sniffer {
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            PROTOCOL_TLS => Some(Sniffer::Tls),
            PROTOCOL_HTTP => Some(Sniffer::Http),
            PROTOCOL_QUIC => Some(Sniffer::Quic),
            _ => None,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Sniffer::Tls => PROTOCOL_TLS,
            Sniffer::Http => PROTOCOL_HTTP,
            Sniffer::Quic => PROTOCOL_QUIC,
        }
    }
}

/// 嗅探结果（不含原始字节）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sniffed {
    pub protocol: &'static str,
    pub domain: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// 数据不够，需要继续读。
    NeedMore,
    /// 确定不是这种协议。
    NotMatched,
}

/// 服务端先说话的端口：嗅探没有意义（对齐 sing-box `sniff.Skip`）。
pub fn should_skip(port: u16) -> bool {
    matches!(
        port,
        25 | 465 | 587 | 143 | 993 | 110 | 995 // SMTP / IMAP / POP3
    )
}

/// 尝试从已缓存字节里识别协议。
pub fn detect(buffer: &[u8], sniffers: &[Sniffer]) -> Result<Sniffed, ParseError> {
    let mut need_more = false;
    for sniffer in sniffers {
        match sniffer {
            Sniffer::Tls => match parse_tls_client_hello(buffer) {
                Ok(domain) => {
                    return Ok(Sniffed {
                        protocol: PROTOCOL_TLS,
                        domain,
                    })
                }
                Err(ParseError::NeedMore) => need_more = true,
                Err(ParseError::NotMatched) => {}
            },
            Sniffer::Http => match parse_http_host(buffer) {
                Ok(domain) => {
                    return Ok(Sniffed {
                        protocol: PROTOCOL_HTTP,
                        domain,
                    })
                }
                Err(ParseError::NeedMore) => need_more = true,
                Err(ParseError::NotMatched) => {}
            },
            // QUIC 嗅探只适用于 UDP 数据报，TCP 流嗅探时跳过。
            Sniffer::Quic => {}
        }
    }
    if need_more {
        Err(ParseError::NeedMore)
    } else {
        Err(ParseError::NotMatched)
    }
}

/// 一次嗅探的结果：识别结果 + 已经读出来的字节（必须放回给后续转发）。
pub struct PeekResult {
    pub sniffed: Option<Sniffed>,
    pub bytes: Vec<u8>,
}

/// 从连接开头窥探（读取但不丢弃），最多等到 `timeout`。
pub async fn peek(stream: &mut TcpStream, timeout: Duration, sniffers: &[Sniffer]) -> PeekResult {
    let timeout = if timeout.is_zero() {
        DEFAULT_TIMEOUT
    } else {
        timeout
    };
    let deadline = tokio::time::Instant::now() + timeout;
    let mut bytes = Vec::new();
    let mut chunk = vec![0u8; READ_CHUNK];
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, stream.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                bytes.extend_from_slice(&chunk[..n]);
                match detect(&bytes, sniffers) {
                    Ok(sniffed) => {
                        return PeekResult {
                            sniffed: Some(sniffed),
                            bytes,
                        }
                    }
                    Err(ParseError::NeedMore) => {
                        if bytes.len() >= MAX_PEEK {
                            break;
                        }
                        continue;
                    }
                    Err(ParseError::NotMatched) => break,
                }
            }
            Ok(Err(err)) => {
                log::debug(&format!("sniff read failed: {err}"));
                break;
            }
            Err(_) => break,
        }
    }
    PeekResult {
        sniffed: None,
        bytes,
    }
}

// ---------------------------------------------------------------------------
// TLS ClientHello
// ---------------------------------------------------------------------------

/// 把 QUIC CRYPTO 流里已重组出的 TLS 握手数据当作 TLS record 解析 SNI。
///
/// QUIC 的 CRYPTO 数据就是 TLS handshake 字节（没有 record 头），这里补一个
/// TLS record 头后复用与 TCP 相同的 ClientHello 解析逻辑。
pub(crate) fn parse_quic_client_hello(handshake: &[u8]) -> Result<Option<String>, ParseError> {
    if handshake.is_empty() {
        return Err(ParseError::NeedMore);
    }
    if handshake.len() > 18432 {
        return Err(ParseError::NotMatched);
    }
    let mut record = Vec::with_capacity(5 + handshake.len());
    record.push(0x16);
    record.extend_from_slice(&[0x03, 0x03]);
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(handshake);
    parse_tls_client_hello(&record)
}

/// 解析 TLS ClientHello 里的 SNI。
///
/// 返回 `Ok(None)` 表示是合法 ClientHello 但没有 SNI（如按 IP 连接），
/// 调用方仍然可以据此把协议标成 TLS。
fn parse_tls_client_hello(buffer: &[u8]) -> Result<Option<String>, ParseError> {
    // 收集握手记录（ClientHello 在 TLS 1.3 下通常一个记录，但允许跨记录分片）。
    let mut handshake = Vec::new();
    let mut offset = 0usize;
    loop {
        if buffer.len() < offset + 5 {
            return Err(ParseError::NeedMore);
        }
        if buffer[offset] != 0x16 {
            // 不是 handshake 记录：如果 offset==0 则肯定不是 TLS。
            return Err(ParseError::NotMatched);
        }
        let version = u16::from_be_bytes([buffer[offset + 1], buffer[offset + 2]]);
        if !(0x0300..=0x0304).contains(&version) {
            return Err(ParseError::NotMatched);
        }
        let record_len = u16::from_be_bytes([buffer[offset + 3], buffer[offset + 4]]) as usize;
        if record_len == 0 || record_len > 18432 {
            return Err(ParseError::NotMatched);
        }
        let record_end = offset + 5 + record_len;
        if buffer.len() < record_end {
            return Err(ParseError::NeedMore);
        }
        handshake.extend_from_slice(&buffer[offset + 5..record_end]);
        offset = record_end;
        if handshake.len() >= 4 {
            let body_len = ((handshake[1] as usize) << 16)
                | ((handshake[2] as usize) << 8)
                | handshake[3] as usize;
            if handshake.len() >= 4 + body_len {
                break;
            }
        }
        if offset >= buffer.len() {
            return Err(ParseError::NeedMore);
        }
    }
    if handshake[0] != 0x01 {
        return Err(ParseError::NotMatched);
    }
    let body_len =
        ((handshake[1] as usize) << 16) | ((handshake[2] as usize) << 8) | handshake[3] as usize;
    let body = &handshake[4..4 + body_len];
    if body.len() < 35 {
        return Err(ParseError::NotMatched);
    }
    let mut position = 34; // version(2) + random(32)
    let session_id_len = body[position] as usize;
    position += 1;
    if position + session_id_len + 2 > body.len() {
        return Err(ParseError::NotMatched);
    }
    position += session_id_len;
    let cipher_len = u16::from_be_bytes([body[position], body[position + 1]]) as usize;
    position += 2;
    if position + cipher_len + 1 > body.len() {
        return Err(ParseError::NotMatched);
    }
    position += cipher_len;
    let compression_len = body[position] as usize;
    position += 1;
    if position + compression_len > body.len() {
        return Err(ParseError::NotMatched);
    }
    position += compression_len;
    if position == body.len() {
        // 没有扩展（老 TLS 1.2），自然没有 SNI。
        return Ok(None);
    }
    if position + 2 > body.len() {
        return Err(ParseError::NotMatched);
    }
    let extensions_len = u16::from_be_bytes([body[position], body[position + 1]]) as usize;
    position += 2;
    let extensions_end = position + extensions_len;
    if extensions_end > body.len() {
        return Err(ParseError::NotMatched);
    }
    while position + 4 <= extensions_end {
        let extension_type = u16::from_be_bytes([body[position], body[position + 1]]);
        let extension_len = u16::from_be_bytes([body[position + 2], body[position + 3]]) as usize;
        position += 4;
        if position + extension_len > extensions_end {
            return Err(ParseError::NotMatched);
        }
        if extension_type == 0x0000 {
            // server_name
            let data = &body[position..position + extension_len];
            if data.len() < 2 {
                return Err(ParseError::NotMatched);
            }
            let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
            let mut list_position = 2;
            let list_end = (2 + list_len).min(data.len());
            while list_position + 3 <= list_end {
                let name_type = data[list_position];
                let name_len =
                    u16::from_be_bytes([data[list_position + 1], data[list_position + 2]]) as usize;
                list_position += 3;
                if list_position + name_len > list_end {
                    break;
                }
                if name_type == 0 {
                    let name =
                        String::from_utf8_lossy(&data[list_position..list_position + name_len])
                            .to_string();
                    return Ok(Some(name));
                }
                list_position += name_len;
            }
            return Ok(None);
        }
        position += extension_len;
    }
    Ok(None)
}

// ---------------------------------------------------------------------------
// HTTP Host
// ---------------------------------------------------------------------------

fn parse_http_host(buffer: &[u8]) -> Result<Option<String>, ParseError> {
    if buffer.is_empty() {
        return Err(ParseError::NeedMore);
    }
    // 必须像 HTTP 请求行：大写方法开头。
    if !buffer[0].is_ascii_uppercase() {
        return Err(ParseError::NotMatched);
    }
    let Some(header_end) = find_header_end(buffer) else {
        // 还没收到空行。若能判断请求行本身就不合法（例如 SSH banner），直接判定非 HTTP。
        if let Some(line_end) = buffer.iter().position(|byte| *byte == b'\n') {
            let line = &buffer[..line_end];
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if request_line_parts(line).is_none() {
                return Err(ParseError::NotMatched);
            }
        } else if buffer.len() > 8192
            || buffer
                .iter()
                .any(|byte| (*byte < 0x20 && !matches!(byte, b'\r' | b'\t')) || *byte > 0x7E)
        {
            return Err(ParseError::NotMatched);
        }
        return Err(ParseError::NeedMore);
    };
    let head = &buffer[..header_end];
    let mut lines = head.split(|byte| *byte == b'\n');
    let Some(request_line) = lines.next() else {
        return Err(ParseError::NotMatched);
    };
    let request_line = request_line.strip_suffix(b"\r").unwrap_or(request_line);
    if request_line_parts(request_line).is_none() {
        return Err(ParseError::NotMatched);
    }
    let mut host = None;
    for line in lines {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        let text = String::from_utf8_lossy(line);
        let Some((name, value)) = text.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("host") {
            host = Some(value.trim().to_string());
            break;
        }
    }
    match host {
        None => Ok(None),
        Some(value) if value.is_empty() => Ok(None),
        Some(value) => Ok(Some(normalize_http_host(&value))),
    }
}

/// 校验 HTTP 请求行，返回 (method, target, version)。
fn request_line_parts(line: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    let mut parts = line.split(|byte| *byte == b' ');
    let method = parts.next()?;
    if method.is_empty() || !method.iter().all(|byte| byte.is_ascii_uppercase()) {
        return None;
    }
    let target = parts.next()?;
    if target.is_empty() {
        return None;
    }
    let version = parts.next()?;
    if !version.starts_with(b"HTTP/") || parts.next().is_some() {
        return None;
    }
    Some((method, target, version))
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|position| position + 2)
}

/// 去掉 `Host:` 里的端口（IPv6 保留方括号里的地址）。
fn normalize_http_host(value: &str) -> String {
    if let Some(rest) = value.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return rest[..end].to_string();
        }
        return value.to_string();
    }
    match value.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => {
            host.to_string()
        }
        _ => value.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 构造一个带 SNI 的 TLS ClientHello（单记录）。
    fn tls_client_hello(sni: &str) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // version TLS1.2
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session id len
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
        body.extend_from_slice(&[0x01, 0x00]); // compression methods
                                               // extensions
        let mut extensions = Vec::new();
        // server_name extension
        let mut name_entry = Vec::new();
        name_entry.push(0x00); // host_name
        name_entry.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        name_entry.extend_from_slice(sni.as_bytes());
        let mut list = Vec::new();
        list.extend_from_slice(&(name_entry.len() as u16).to_be_bytes());
        list.extend_from_slice(&name_entry);
        extensions.extend_from_slice(&[0x00, 0x00]); // type server_name
        extensions.extend_from_slice(&(list.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&list);
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);
        // handshake
        let mut handshake = Vec::new();
        handshake.push(0x01);
        let body_len = body.len();
        handshake.extend_from_slice(&[
            ((body_len >> 16) & 0xFF) as u8,
            ((body_len >> 8) & 0xFF) as u8,
            (body_len & 0xFF) as u8,
        ]);
        handshake.extend_from_slice(&body);
        // record
        let mut record = Vec::new();
        record.push(0x16);
        record.extend_from_slice(&[0x03, 0x01]);
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn detects_tls_sni() {
        let hello = tls_client_hello("sniffed.example.com");
        let sniffed = detect(&hello, &[Sniffer::Tls]).unwrap();
        assert_eq!(sniffed.protocol, PROTOCOL_TLS);
        assert_eq!(sniffed.domain.as_deref(), Some("sniffed.example.com"));
    }

    #[test]
    fn tls_hello_without_sni_is_still_tls() {
        let mut hello = tls_client_hello("x.test");
        // 去掉 server_name 扩展内容太麻烦，这里直接验证无扩展的 old-style hello。
        // 构造无扩展版本：截断到 compression 之后，并修正长度。
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0u8; 32]);
        body.push(0);
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        body.extend_from_slice(&[0x01, 0x00]);
        let mut handshake = vec![0x01];
        handshake.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        handshake.extend_from_slice(&body);
        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        let sniffed = detect(&record, &[Sniffer::Tls]).unwrap();
        assert_eq!(sniffed.protocol, PROTOCOL_TLS);
        assert_eq!(sniffed.domain, None);
        let _ = &mut hello;
    }

    #[test]
    fn truncated_tls_needs_more() {
        let hello = tls_client_hello("sniffed.example.com");
        for length in [1, 3, 5, 10, hello.len() - 1] {
            let error = detect(&hello[..length], &[Sniffer::Tls]).unwrap_err();
            assert_eq!(error, ParseError::NeedMore, "length={length}");
        }
    }

    #[test]
    fn detects_http_host() {
        let request = b"GET /index HTTP/1.1\r\nHost: sniffed-http.example.com:8080\r\nUser-Agent: test\r\n\r\n";
        let sniffed = detect(request, &[Sniffer::Tls, Sniffer::Http]).unwrap();
        assert_eq!(sniffed.protocol, PROTOCOL_HTTP);
        assert_eq!(sniffed.domain.as_deref(), Some("sniffed-http.example.com"));
    }

    #[test]
    fn truncated_http_needs_more() {
        let request = b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n";
        let error = detect(&request[..10], &[Sniffer::Http]).unwrap_err();
        assert_eq!(error, ParseError::NeedMore);
    }

    #[test]
    fn non_http_is_not_matched() {
        let data = b"\x00\x01\x02binary-bytes\r\n\r\n";
        let error = detect(data, &[Sniffer::Tls, Sniffer::Http]).unwrap_err();
        assert_eq!(error, ParseError::NotMatched);
    }

    #[test]
    fn ssh_is_not_http_or_tls() {
        let data = b"SSH-2.0-OpenSSH_9.2p1\r\n";
        let error = detect(data, &[Sniffer::Tls, Sniffer::Http]).unwrap_err();
        assert_eq!(error, ParseError::NotMatched);
    }

    #[test]
    fn skip_ports() {
        assert!(should_skip(25));
        assert!(should_skip(993));
        assert!(!should_skip(443));
        assert!(!should_skip(8080));
    }
}
