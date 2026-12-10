//! DNS 上游传输：TCP / TLS(DoT) / HTTPS(DoH)。
//!
//! 与 sing-box 的 `tcp` / `tls` / `https` DNS 服务器对齐：
//! - TCP：2 字节长度前缀分帧；
//! - TLS：TCP + rustls（SNI、可选 insecure），同样长度前缀分帧；
//! - HTTPS：TLS + HTTP/2 POST，`content-type: application/dns-message`。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};

use anyhow::{bail, Context, Result};
use quinn::rustls;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_rustls::TlsConnector;

use crate::log;
use crate::net;
use crate::tls_client;

const MAX_DNS_MESSAGE: usize = 65535;

/// 构造 DNS TCP 帧（2 字节长度 + 报文）。
pub fn tcp_frame(query: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(2 + query.len());
    frame.extend_from_slice(&(query.len() as u16).to_be_bytes());
    frame.extend_from_slice(query);
    frame
}

async fn read_tcp_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>> {
    let mut length = [0u8; 2];
    reader
        .read_exact(&mut length)
        .await
        .context("read dns tcp frame length")?;
    let length = u16::from_be_bytes(length) as usize;
    if length == 0 || length > MAX_DNS_MESSAGE {
        bail!("invalid dns tcp frame length {length}");
    }
    let mut response = vec![0u8; length];
    reader
        .read_exact(&mut response)
        .await
        .context("read dns tcp frame body")?;
    Ok(response)
}

async fn duplex_tcp_exchange<S>(stream: &mut S, query: &[u8]) -> Result<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream
        .write_all(&tcp_frame(query))
        .await
        .context("write dns tcp query")?;
    stream.flush().await.ok();
    read_tcp_frame(stream).await
}

/// 复用的 DNS TCP 连接（按上游地址 + mark）。
type TcpDnsHandle = Arc<tokio::sync::Mutex<tokio::net::TcpStream>>;
static TCP_DNS_POOL: OnceLock<tokio::sync::Mutex<HashMap<(SocketAddr, u32), TcpDnsHandle>>> =
    OnceLock::new();

async fn tcp_dns_stream(address: SocketAddr, mark: u32) -> Result<TcpDnsHandle> {
    let pool = TCP_DNS_POOL.get_or_init(|| tokio::sync::Mutex::new(HashMap::new()));
    if let Some(stream) = pool.lock().await.get(&(address, mark)).cloned() {
        return Ok(stream);
    }
    let stream = Arc::new(tokio::sync::Mutex::new(
        net::dial_tcp(address, mark)
            .await
            .with_context(|| format!("connect dns tcp {address}"))?,
    ));
    pool.lock().await.insert((address, mark), stream.clone());
    Ok(stream)
}

/// 复用的 DNS TLS 连接（按上游地址 + SNI + insecure + mark）。
type TlsDnsHandle = Arc<tokio::sync::Mutex<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>>;
type TlsPoolKey = (SocketAddr, String, bool, u32);
type TlsPool = tokio::sync::Mutex<HashMap<TlsPoolKey, TlsDnsHandle>>;
static TLS_DNS_POOL: OnceLock<TlsPool> = OnceLock::new();

/// 普通 TCP DNS 查询（连接复用，失败重连一次）。
pub async fn exchange_tcp(address: SocketAddr, query: &[u8], mark: u32) -> Result<Vec<u8>> {
    let pool = TCP_DNS_POOL.get_or_init(|| tokio::sync::Mutex::new(HashMap::new()));
    let mut last_error = None;
    for attempt in 0..2 {
        let stream = match tcp_dns_stream(address, mark).await {
            Ok(stream) => stream,
            Err(err) => return Err(err),
        };
        let result = {
            let mut stream = stream.lock().await;
            duplex_tcp_exchange(&mut *stream, query).await
        };
        match result {
            Ok(response) => return Ok(response),
            Err(err) => {
                pool.lock().await.remove(&(address, mark));
                if attempt == 1 {
                    return Err(err);
                }
                last_error = Some(err);
            }
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("dns tcp exchange failed")))
}

async fn tls_connect(
    address: SocketAddr,
    server_name: &str,
    insecure: bool,
    alpn: &[String],
    mark: u32,
) -> Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    let config = tls_client::build_client_config_cached(server_name, insecure, alpn)?;
    let connector = TlsConnector::from(config);
    let stream = net::dial_tcp(address, mark)
        .await
        .with_context(|| format!("connect dns tls {address}"))?;
    let server_name = rustls::pki_types::ServerName::try_from(server_name.to_string())
        .with_context(|| format!("invalid dns tls server name \"{server_name}\""))?;
    connector
        .connect(server_name, stream)
        .await
        .context("dns tls handshake")
}

/// DNS over TLS 查询（连接复用，失败重连一次）。
pub async fn exchange_tls(
    address: SocketAddr,
    server_name: &str,
    insecure: bool,
    query: &[u8],
    mark: u32,
) -> Result<Vec<u8>> {
    let pool = TLS_DNS_POOL.get_or_init(|| tokio::sync::Mutex::new(HashMap::new()));
    let key = (address, server_name.to_string(), insecure, mark);
    let mut last_error = None;
    for attempt in 0..2 {
        let stream = {
            let existing = pool.lock().await.get(&key).cloned();
            match existing {
                Some(stream) => stream,
                None => {
                    let stream = Arc::new(tokio::sync::Mutex::new(
                        tls_connect(address, server_name, insecure, &[], mark).await?,
                    ));
                    pool.lock().await.insert(key.clone(), stream.clone());
                    stream
                }
            }
        };
        let result = {
            let mut stream = stream.lock().await;
            duplex_tcp_exchange(&mut *stream, query).await
        };
        match result {
            Ok(response) => return Ok(response),
            Err(err) => {
                pool.lock().await.remove(&key);
                if attempt == 1 {
                    return Err(err);
                }
                last_error = Some(err);
            }
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("dns tls exchange failed")))
}

/// DoH 的 HTTP/2 连接池：按 (address, server_name, insecure, path, mark) 复用连接。
///
/// 之前每个 DNS 查询都要重新 TCP+TLS+HTTP/2 握手；复用后新域名解析少 1~2 个 RTT，
/// 也避免重复做证书链校验。
type H2Sender = h2::client::SendRequest<bytes::Bytes>;

static H2_POOL: OnceLock<tokio::sync::Mutex<HashMap<String, H2Sender>>> = OnceLock::new();

fn h2_pool() -> &'static tokio::sync::Mutex<HashMap<String, H2Sender>> {
    H2_POOL.get_or_init(|| tokio::sync::Mutex::new(HashMap::new()))
}

/// WAN 切换后清空所有复用的 DNS 上游连接，避免继续用旧源地址/旧路由上的连接。
pub async fn clear_pools() {
    if let Some(pool) = TCP_DNS_POOL.get() {
        pool.lock().await.clear();
    }
    if let Some(pool) = TLS_DNS_POOL.get() {
        pool.lock().await.clear();
    }
    if let Some(pool) = H2_POOL.get() {
        pool.lock().await.clear();
    }
}

async fn new_h2_sender(
    address: SocketAddr,
    server_name: &str,
    insecure: bool,
    mark: u32,
) -> Result<H2Sender> {
    let alpn = vec!["h2".to_string(), "http/1.1".to_string()];
    let stream = tls_connect(address, server_name, insecure, &alpn, mark).await?;
    let (send_request, connection) = h2::client::handshake(stream)
        .await
        .context("dns doh http/2 handshake")?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    Ok(send_request)
}

async fn exchange_https_on(
    sender: H2Sender,
    server_name: &str,
    path: &str,
    query: &[u8],
) -> Result<Vec<u8>> {
    let authority = server_name.to_string();
    let path = if path.is_empty() { "/dns-query" } else { path };
    let uri = format!("https://{authority}{path}");
    let request = http::Request::builder()
        .method(http::Method::POST)
        .uri(&uri)
        .header("content-type", "application/dns-message")
        .header("accept", "application/dns-message")
        .body(())
        .with_context(|| format!("build doh request {uri}"))?;
    let mut sender = sender;
    let (response, mut body_sender) = sender
        .send_request(request, false)
        .context("send doh request headers")?;
    body_sender
        .send_data(bytes::Bytes::copy_from_slice(query), true)
        .context("send doh request body")?;
    let response = response.await.context("read doh response headers")?;
    if response.status() != http::StatusCode::OK {
        bail!("doh server returned status {}", response.status());
    }
    let mut body = response.into_body();
    let mut payload = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.context("read doh response body")?;
        body.flow_control()
            .release_capacity(chunk.len())
            .context("release doh flow control")?;
        payload.extend_from_slice(&chunk);
    }
    if payload.is_empty() {
        bail!("doh server returned empty response");
    }
    Ok(payload)
}

/// DNS over HTTPS 查询（HTTP/2 POST，连接复用 + 失败重连一次）。
pub async fn exchange_https(
    address: SocketAddr,
    server_name: &str,
    insecure: bool,
    path: &str,
    query: &[u8],
    mark: u32,
) -> Result<Vec<u8>> {
    let key = format!("{address}|{server_name}|{insecure}|{path}|{mark}");
    let mut last_error = None;
    for attempt in 0..2 {
        let sender = {
            let pool = h2_pool().lock().await;
            pool.get(&key).cloned()
        };
        let sender = match sender {
            Some(sender) => sender,
            None => {
                let sender = new_h2_sender(address, server_name, insecure, mark).await?;
                h2_pool().lock().await.insert(key.clone(), sender.clone());
                sender
            }
        };
        match exchange_https_on(sender, server_name, path, query).await {
            Ok(payload) => return Ok(payload),
            Err(err) if attempt == 0 => {
                log::debug(&format!(
                    "dns: doh connection failed ({err:#}), reconnecting"
                ));
                h2_pool().lock().await.remove(&key);
                last_error = Some(err);
            }
            Err(err) => return Err(err),
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("doh request failed")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tcp_frame_roundtrip() {
        let query = vec![0xABu8; 33];
        let frame = tcp_frame(&query);
        assert_eq!(&frame[..2], &33u16.to_be_bytes());
        let mut reader = &frame[..];
        let decoded = read_tcp_frame(&mut reader).await.unwrap();
        assert_eq!(decoded, query);
    }
}
