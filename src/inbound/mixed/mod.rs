//! `mixed` 入站：同一端口按首字节分流 SOCKS5 与 HTTP 代理（对齐官方 sing-box）。
//!
//! - SOCKS5：CONNECT（IPv4 / IPv6 / 域名）、UDP ASSOCIATE（RFC 1928）；
//! - HTTP：CONNECT 隧道、绝对 URI 的普通 HTTP 转发，支持 Basic 认证；
//! - `users` 非空时两种协议都强制用户名密码认证；配置字段/端口/tag 不变。
//!
//! 分流规则：连接首字节 `0x05` 走 SOCKS5，否则按 HTTP 代理处理。

pub(crate) mod http;
pub(crate) mod socks5;
pub(crate) mod udp;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use anyhow::{Context, Result};
use tokio::net::TcpStream;

use crate::config;
use crate::inbound::ConnectionLimiter;
use crate::log;
use crate::net;
use crate::outbound::Endpoint;
use crate::router::Router;

const SOCKS_VERSION: u8 = 0x05;
/// 握手阶段（等首字节/SOCKS5 协商/HTTP 请求头）的最长等待时间。
/// 只约束握手，不影响建立后的长连接（CONNECT 隧道空闲也合法）。
pub(crate) const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// mixed 入站并发上限：按 fd 预算分配（tproxy 256 + direct 64 + 这里的 192）。
const MAX_CONNECTIONS: usize = 192;
const MAX_CONNECTIONS_PER_CLIENT: usize = 96;

pub fn start(
    router: Arc<Router>,
    options: &config::Inbound,
) -> Result<Vec<tokio::task::JoinHandle<()>>> {
    let listen = SocketAddr::new(options.listen_ip()?, options.listen_port);
    let tag = options.tag.clone();
    let users = options.users.clone();
    let listener = net::create_tcp_listener(listen, false)
        .with_context(|| format!("create mixed tcp listener at {listen}"))?;
    let listener = tokio::net::TcpListener::from_std(listener)?;
    log::info(&format!(
        "mixed inbound[{tag}]: http + socks5 server started at {listen}"
    ));
    Ok(vec![tokio::spawn(serve_tcp(router, tag, listener, users))])
}

async fn serve_tcp(
    router: Arc<Router>,
    tag: String,
    listener: tokio::net::TcpListener,
    users: Vec<config::InboundUser>,
) {
    let limiter = Arc::new(ConnectionLimiter::new(
        "mixed",
        MAX_CONNECTIONS,
        MAX_CONNECTIONS_PER_CLIENT,
    ));
    let mut failures: u32 = 0;
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                failures = 0;
                let _ = stream.set_nodelay(true);
                if !limiter.try_acquire(peer.ip()) {
                    continue;
                }
                let users = users.clone();
                let router = router.clone();
                let tag = tag.clone();
                let limiter = limiter.clone();
                tokio::spawn(async move {
                    if let Err(err) = handle_connection(router, tag, stream, peer, users).await {
                        log::debug(&format!("mixed connection from {peer} closed: {err:#}"));
                    }
                    limiter.release(peer.ip());
                });
            }
            Err(err) => {
                failures = failures.saturating_add(1);
                if failures <= 3 || failures % 100 == 0 {
                    log::warn(&format!(
                        "mixed inbound: tcp accept failed ({failures}): {err}"
                    ));
                }
                let delay = 20u64.saturating_mul(1u64 << failures.min(6)).min(1000);
                tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
            }
        }
    }
}

async fn handle_connection(
    router: Arc<Router>,
    tag: String,
    stream: TcpStream,
    peer: SocketAddr,
    users: Vec<config::InboundUser>,
) -> Result<()> {
    // 用 peek 分流，不消费首字节：0x05 = SOCKS5，否则按 HTTP（方法首字母）处理。
    let mut first = [0u8; 1];
    let read = match tokio::time::timeout(HANDSHAKE_TIMEOUT, stream.peek(&mut first)).await {
        Ok(result) => result?,
        Err(_) => return Ok(()), // 握手超时：静默断开，避免半开连接占着名额
    };
    if read == 0 {
        return Ok(());
    }
    if first[0] == SOCKS_VERSION {
        socks5::handle(router, tag, stream, peer, users).await
    } else {
        http::handle(router, tag, stream, peer, users).await
    }
}

/// 域名 / IP 字符串 + 端口 → 目标端点（IP 优先按 IP 处理）。
pub(crate) fn endpoint_from_host(host: &str, port: u16) -> Endpoint {
    match host.parse::<IpAddr>() {
        Ok(ip) => Endpoint::Ip(SocketAddr::new(ip, port)),
        Err(_) => Endpoint::Domain(host.to_string(), port),
    }
}
