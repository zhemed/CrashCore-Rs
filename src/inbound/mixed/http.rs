//! `mixed` 入站的 HTTP 代理部分。
//!
//! 支持：
//! - `CONNECT host:port HTTP/1.1`：建立任意 TCP 隧道（HTTPS 等）；
//! - 绝对 URI 的普通 HTTP 转发：`GET http://host:port/path HTTP/1.1`，重写成
//!   origin-form 后转发，响应原样回传；
//! - 配置了 `users` 时强制 `Proxy-Authorization: Basic ...`，失败返回 407；
//! - 错误状态码：400（请求不合法）、403（路由拒绝）、407（认证失败）、502（上游连接失败）。

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Result;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::config;
use crate::log;
use crate::outbound::Endpoint;
use crate::router::{ConnMeta, Network, RouteDecision, Router};

/// HTTP 请求头最大长度，超过视为恶意/畸形请求。
const MAX_HEADER_BYTES: usize = 64 * 1024;

struct HttpRequest {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    /// 请求头之后已经读出来的 body 前缀（转发时要补发）。
    body_prefix: Vec<u8>,
}

enum ReadError {
    Io(io::Error),
    Malformed,
}

pub async fn handle(
    router: Arc<Router>,
    tag: String,
    mut stream: TcpStream,
    peer: SocketAddr,
    users: Vec<config::InboundUser>,
) -> Result<()> {
    let request =
        match tokio::time::timeout(super::HANDSHAKE_TIMEOUT, read_request(&mut stream)).await {
            Ok(Ok(request)) => request,
            Ok(Err(ReadError::Io(err))) => return Err(err.into()),
            Ok(Err(ReadError::Malformed)) => {
                let _ = write_error(&mut stream, 400, "Bad Request", &[]).await;
                return Ok(());
            }
            Err(_) => return Ok(()), // 请求头迟迟不到：断开（10s 足够任何真实客户端）
        };

    if !users.is_empty() && !authorized(&users, &request.headers) {
        let extra = [("Proxy-Authenticate", "Basic realm=\"sing-box\"")];
        let _ = write_error(&mut stream, 407, "Proxy Authentication Required", &extra).await;
        return Ok(());
    }

    if request.method.eq_ignore_ascii_case("CONNECT") {
        handle_connect(router, tag, stream, peer, request).await
    } else {
        handle_forward(router, tag, stream, peer, request).await
    }
}

async fn handle_connect(
    router: Arc<Router>,
    tag: String,
    mut stream: TcpStream,
    peer: SocketAddr,
    request: HttpRequest,
) -> Result<()> {
    let Some((host, port)) = parse_authority(&request.target, 443) else {
        let _ = write_error(&mut stream, 400, "Bad Request", &[]).await;
        return Ok(());
    };
    let destination = super::endpoint_from_host(&host, port);
    let Some((outbound, destination)) =
        prepare(router.clone(), &tag, peer, destination, Network::Tcp)
    else {
        let _ = write_error(&mut stream, 403, "Forbidden", &[]).await;
        return Ok(());
    };
    let resolver = router.resolver_for(&outbound);
    let mut upstream = match outbound.dial_tcp(&destination, &resolver).await {
        Ok(upstream) => upstream,
        Err(err) => {
            let _ = write_error(&mut stream, 502, "Bad Gateway", &[]).await;
            return Err(err.context("http connect upstream failed"));
        }
    };
    stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    if !request.body_prefix.is_empty() {
        upstream.write_all(&request.body_prefix).await?;
    }
    log::debug(&format!(
        "inbound connection from {peer} to {destination} using inbound[{tag}] (http)"
    ));
    let _ = crate::net::relay(&mut stream, &mut upstream).await;
    Ok(())
}

async fn handle_forward(
    router: Arc<Router>,
    tag: String,
    mut stream: TcpStream,
    peer: SocketAddr,
    request: HttpRequest,
) -> Result<()> {
    let Some((host, port, authority, path)) = parse_absolute_uri(&request.target) else {
        let _ = write_error(&mut stream, 400, "Bad Request", &[]).await;
        return Ok(());
    };
    let destination = super::endpoint_from_host(&host, port);
    let Some((outbound, destination)) =
        prepare(router.clone(), &tag, peer, destination, Network::Tcp)
    else {
        let _ = write_error(&mut stream, 403, "Forbidden", &[]).await;
        return Ok(());
    };
    let resolver = router.resolver_for(&outbound);
    let mut upstream = match outbound.dial_tcp(&destination, &resolver).await {
        Ok(upstream) => upstream,
        Err(err) => {
            let _ = write_error(&mut stream, 502, "Bad Gateway", &[]).await;
            return Err(err.context("http upstream failed"));
        }
    };

    // 重写为 origin-form，并显式要求上游关连接（本实现每条连接只处理一个请求）。
    let mut head = format!("{} {} HTTP/1.1\r\n", request.method, path);
    head.push_str(&format!("Host: {authority}\r\n"));
    for (name, value) in &request.headers {
        if name.eq_ignore_ascii_case("proxy-authorization")
            || name.eq_ignore_ascii_case("proxy-connection")
            || name.eq_ignore_ascii_case("connection")
            || name.eq_ignore_ascii_case("keep-alive")
            || name.eq_ignore_ascii_case("host")
        {
            continue;
        }
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("Connection: close\r\n\r\n");
    upstream.write_all(head.as_bytes()).await?;
    if !request.body_prefix.is_empty() {
        upstream.write_all(&request.body_prefix).await?;
    }
    log::debug(&format!(
        "inbound connection from {peer} to {destination} using inbound[{tag}] (http)"
    ));
    let _ = crate::net::relay(&mut stream, &mut upstream).await;
    Ok(())
}

/// 统一做 fake-ip 翻译 + 路由决策，返回 (出站, 翻译后的目标)。
fn prepare(
    router: Arc<Router>,
    tag: &str,
    peer: SocketAddr,
    destination: Endpoint,
    network: Network,
) -> Option<(Arc<crate::outbound::Outbound>, Endpoint)> {
    let mut meta = ConnMeta {
        inbound: tag.to_string(),
        inbound_type: "mixed".to_string(),
        source: peer,
        destination,
        origin_destination: None,
        network,
        sniffed_domain: None,
        sniffed_protocol: None,
    };
    router.translate_destination(&mut meta);
    let destination = meta.destination.clone();
    if router.is_self_port(destination.port()) {
        log::debug(&format!(
            "http proxy from {peer}: reject self-loop to {destination}"
        ));
        return None;
    }
    match router.decide(&meta) {
        RouteDecision::Route(outbound) => Some((outbound, destination)),
        RouteDecision::Reject => {
            log::debug(&format!(
                "http proxy from {peer}: destination {destination} rejected by route"
            ));
            None
        }
        RouteDecision::HijackDns => {
            log::debug(&format!(
                "http proxy from {peer}: hijack-dns is not supported"
            ));
            None
        }
    }
}

/// 解析 `host:port`（CONNECT 的 authority），支持 `[v6]:port`。
fn parse_authority(target: &str, default_port: u16) -> Option<(String, u16)> {
    let target = target.trim();
    if target.is_empty() {
        return None;
    }
    if let Some(rest) = target.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = match tail.strip_prefix(':') {
            Some(port) => port.parse::<u16>().ok()?,
            None => default_port,
        };
        return Some((host.to_string(), port));
    }
    match target.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() => {
            Some((host.to_string(), port.parse::<u16>().ok()?))
        }
        _ => Some((target.to_string(), default_port)),
    }
}

/// 解析绝对 URI：`http://host[:port][/path][?query]`，返回 (host, port, authority, path)。
fn parse_absolute_uri(target: &str) -> Option<(String, u16, String, String)> {
    let target = target.trim();
    let rest = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("HTTP://"))?;
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return None;
    }
    let (host, port) = parse_authority(authority, 80)?;
    Some((host, port, authority.to_string(), path.to_string()))
}

async fn read_request(stream: &mut TcpStream) -> Result<HttpRequest, ReadError> {
    let mut buffer: Vec<u8> = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let header_end;
    loop {
        if let Some(position) = find_header_end(&buffer) {
            header_end = position;
            break;
        }
        if buffer.len() > MAX_HEADER_BYTES {
            return Err(ReadError::Malformed);
        }
        let read = stream.read(&mut chunk).await.map_err(ReadError::Io)?;
        if read == 0 {
            return Err(ReadError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "client closed before http headers",
            )));
        }
        buffer.extend_from_slice(&chunk[..read]);
    }

    let header_text =
        std::str::from_utf8(&buffer[..header_end]).map_err(|_| ReadError::Malformed)?;
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().ok_or(ReadError::Malformed)?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().ok_or(ReadError::Malformed)?.to_string();
    let target = parts.next().ok_or(ReadError::Malformed)?.to_string();
    let version = parts.next().ok_or(ReadError::Malformed)?;
    if !version.starts_with("HTTP/1.") {
        return Err(ReadError::Malformed);
    }
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(ReadError::Malformed);
        };
        // 只按 "\r\n" 分行时，值里可能夹着裸 '\n'（HTTP 走私/头注入）；转发前直接拒绝。
        if value.contains(['\r', '\n']) || name.contains(['\r', '\n']) {
            return Err(ReadError::Malformed);
        }
        headers.push((name.trim().to_string(), value.trim().to_string()));
    }
    let body_prefix = buffer[header_end + 4..].to_vec();
    Ok(HttpRequest {
        method,
        target,
        headers,
        body_prefix,
    })
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n")
}

fn authorized(users: &[config::InboundUser], headers: &[(String, String)]) -> bool {
    let Some((username, password)) = basic_credentials(headers) else {
        return false;
    };
    users
        .iter()
        .any(|user| user.username == username && user.password == password)
}

fn basic_credentials(headers: &[(String, String)]) -> Option<(String, String)> {
    for (name, value) in headers {
        if !name.eq_ignore_ascii_case("proxy-authorization") {
            continue;
        }
        let (scheme, token) = value.split_once(' ')?;
        if !scheme.eq_ignore_ascii_case("basic") {
            return None;
        }
        let decoded = decode_base64(token.trim())?;
        let text = String::from_utf8_lossy(&decoded).to_string();
        let (username, password) = text.split_once(':')?;
        return Some((username.to_string(), password.to_string()));
    }
    None
}

fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let mut output = Vec::with_capacity(input.len() * 3 / 4);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for byte in input.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            b'\r' | b'\n' | b' ' | b'\t' => continue,
            _ => return None,
        };
        buffer = (buffer << 6) | value as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            output.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    Some(output)
}

async fn write_error(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    extra: &[(&str, &str)],
) -> io::Result<()> {
    let mut response = format!("HTTP/1.1 {code} {reason}\r\n");
    for (name, value) in extra {
        response.push_str(&format!("{name}: {value}\r\n"));
    }
    response.push_str("Connection: close\r\nContent-Length: 0\r\n\r\n");
    stream.write_all(response.as_bytes()).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_authority_forms() {
        assert_eq!(
            parse_authority("example.com:8080", 443),
            Some(("example.com".to_string(), 8080))
        );
        assert_eq!(
            parse_authority("example.com", 443),
            Some(("example.com".to_string(), 443))
        );
        assert_eq!(
            parse_authority("[2001:db8::1]:8443", 443),
            Some(("2001:db8::1".to_string(), 8443))
        );
        assert_eq!(
            parse_authority("[2001:db8::1]", 443),
            Some(("2001:db8::1".to_string(), 443))
        );
        assert_eq!(parse_authority("", 443), None);
    }

    #[test]
    fn parses_absolute_uri() {
        assert_eq!(
            parse_absolute_uri("http://example.com/a?b=1"),
            Some((
                "example.com".to_string(),
                80,
                "example.com".to_string(),
                "/a?b=1".to_string()
            ))
        );
        assert_eq!(
            parse_absolute_uri("http://127.0.0.1:18080"),
            Some((
                "127.0.0.1".to_string(),
                18080,
                "127.0.0.1:18080".to_string(),
                "/".to_string()
            ))
        );
        assert_eq!(parse_absolute_uri("https://example.com/"), None);
    }

    #[test]
    fn base64_roundtrip() {
        assert_eq!(decode_base64("dXNlcjpwYXNz").unwrap(), b"user:pass");
        assert_eq!(decode_base64("dXNlcjpwYXNz==").unwrap(), b"user:pass");
        assert!(decode_base64("!!invalid!!").is_none());
    }

    #[test]
    fn basic_auth_header() {
        let headers = vec![(
            "Proxy-Authorization".to_string(),
            "Basic dXNlcjpwYXNz".to_string(),
        )];
        assert_eq!(
            basic_credentials(&headers),
            Some(("user".to_string(), "pass".to_string()))
        );
    }
}
