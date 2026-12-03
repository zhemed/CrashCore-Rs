//! DNS 上游传输：TCP / TLS(DoT) / HTTPS(DoH)。
//!
//! 与 sing-box 的 `tcp` / `tls` / `https` DNS 服务器对齐：
//! - TCP：2 字节长度前缀分帧；
//! - TLS：TCP + rustls（SNI、可选 insecure），同样长度前缀分帧；
//! - HTTPS：TLS + HTTP/2 POST，`content-type: application/dns-message`。

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use quinn::rustls;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_rustls::TlsConnector;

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

async fn duplex_tcp_exchange<S>(mut stream: S, query: &[u8]) -> Result<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream
        .write_all(&tcp_frame(query))
        .await
        .context("write dns tcp query")?;
    stream.flush().await.ok();
    read_tcp_frame(&mut stream).await
}

/// 普通 TCP DNS 查询。
pub async fn exchange_tcp(address: SocketAddr, query: &[u8], mark: u32) -> Result<Vec<u8>> {
    let stream = net::dial_tcp(address, mark)
        .await
        .with_context(|| format!("connect dns tcp {address}"))?;
    duplex_tcp_exchange(stream, query).await
}

async fn tls_connect(
    address: SocketAddr,
    server_name: &str,
    insecure: bool,
    alpn: &[String],
    mark: u32,
) -> Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    let config = tls_client::build_client_config(server_name, insecure, alpn)?;
    let connector = TlsConnector::from(Arc::new(config));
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

/// DNS over TLS 查询。
pub async fn exchange_tls(
    address: SocketAddr,
    server_name: &str,
    insecure: bool,
    query: &[u8],
    mark: u32,
) -> Result<Vec<u8>> {
    let stream = tls_connect(address, server_name, insecure, &[], mark).await?;
    duplex_tcp_exchange(stream, query).await
}

/// DNS over HTTPS 查询（HTTP/2 POST）。
pub async fn exchange_https(
    address: SocketAddr,
    server_name: &str,
    insecure: bool,
    path: &str,
    query: &[u8],
    mark: u32,
) -> Result<Vec<u8>> {
    let alpn = vec!["h2".to_string(), "http/1.1".to_string()];
    let stream = tls_connect(address, server_name, insecure, &alpn, mark).await?;

    let (mut send_request, connection) = h2::client::handshake(stream)
        .await
        .context("dns doh http/2 handshake")?;
    tokio::spawn(async move {
        let _ = connection.await;
    });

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
    let (response, mut body_sender) = send_request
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
