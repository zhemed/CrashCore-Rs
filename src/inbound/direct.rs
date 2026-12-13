//! `direct` 入站：iptables REDIRECT 进来的 DNS 劫持口。
//!
//! 与 sing-box 语义对齐：
//! - TCP：destination 取连接本地地址（REDIRECT 后是路由器本机地址:1053）；
//! - UDP：destination 取监听地址。
//!
//! 生产配置里这个入站只用于 DNS（路由规则 `action: hijack-dns`）。如果路由把它
//! 分给普通出站，destination 会指向监听地址本身、造成自连接，所以这里直接拒绝并记日志。

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result};

use crate::config;
use crate::inbound::ConnectionLimiter;
use crate::log;
use crate::net;
use crate::router::{ConnMeta, Network, RouteDecision, Router};

/// direct（DNS 劫持口）并发上限：DNS over TCP 并发一般个位数，留 64 足够。
const MAX_CONNECTIONS: usize = 64;
const MAX_CONNECTIONS_PER_CLIENT: usize = 16;
/// 同时进行中的 DNS 查询上限：每个 UDP 查询会 spawn 一个任务，洪泛时不能无限长。
const MAX_INFLIGHT_DNS: usize = 256;

pub fn start(
    router: Arc<Router>,
    options: &config::Inbound,
) -> Result<Vec<tokio::task::JoinHandle<()>>> {
    let listen = SocketAddr::new(options.listen_ip()?, options.listen_port);
    let tag = options.tag.clone();
    let mut handles = Vec::new();

    if options.network_enabled("tcp") {
        let listener = net::create_tcp_listener(listen, false)
            .with_context(|| format!("create direct tcp listener at {listen}"))?;
        let listener = tokio::net::TcpListener::from_std(listener)?;
        log::info(&format!(
            "direct inbound[{tag}]: tcp server started at {listen}"
        ));
        handles.push(tokio::spawn(serve_tcp(
            router.clone(),
            tag.clone(),
            listener,
        )));
    }

    if options.network_enabled("udp") {
        let socket = net::create_udp_socket(listen, false, false)
            .with_context(|| format!("create direct udp listener at {listen}"))?;
        let socket = Arc::new(tokio::net::UdpSocket::from_std(socket)?);
        log::info(&format!(
            "direct inbound[{tag}]: udp server started at {listen}"
        ));
        handles.push(tokio::spawn(serve_udp(router, tag, socket, listen)));
    }
    Ok(handles)
}

async fn serve_tcp(router: Arc<Router>, tag: String, listener: tokio::net::TcpListener) {
    let limiter = Arc::new(ConnectionLimiter::new(
        "direct",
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
                let Ok(destination) = stream.local_addr() else {
                    limiter.release(peer.ip());
                    continue;
                };
                let meta = ConnMeta {
                    inbound: tag.clone(),
                    inbound_type: "direct".to_string(),
                    source: peer,
                    destination: crate::outbound::Endpoint::Ip(destination),
                    origin_destination: None,
                    network: Network::Tcp,
                    sniffed_domain: None,
                    sniffed_protocol: None,
                };
                log::debug(&format!(
                    "inbound connection from {peer} to {destination} using inbound[{tag}] (direct)"
                ));
                match router.decide(&meta) {
                    RouteDecision::HijackDns => {
                        let dns = router.dns();
                        let ctx = meta.dns_context();
                        let limiter = limiter.clone();
                        tokio::spawn(async move {
                            if let Err(err) = dns.handle_tcp_connection(stream, &ctx).await {
                                log::debug(&format!("dns tcp connection closed: {err}"));
                            }
                            limiter.release(peer.ip());
                        });
                    }
                    RouteDecision::Reject => {
                        log::debug(&format!("direct inbound[{tag}]: rejected {peer}"));
                        limiter.release(peer.ip());
                    }
                    RouteDecision::Route(outbound) => {
                        log::error(&format!(
                            "direct inbound[{tag}] received non-DNS traffic from {peer} (would route to {}); \
                             direct inbound only supports hijack-dns",
                            outbound.tag()
                        ));
                        limiter.release(peer.ip());
                    }
                }
            }
            Err(err) => {
                failures = failures.saturating_add(1);
                if failures <= 3 || failures % 100 == 0 {
                    log::warn(&format!(
                        "direct inbound[{tag}]: tcp accept failed ({failures}): {err}"
                    ));
                }
                let delay = 20u64.saturating_mul(1u64 << failures.min(6)).min(1000);
                tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
            }
        }
    }
}

async fn serve_udp(
    router: Arc<Router>,
    tag: String,
    socket: Arc<tokio::net::UdpSocket>,
    listen: SocketAddr,
) {
    let mut buffer = vec![0u8; 65535];
    let inflight = Arc::new(tokio::sync::Semaphore::new(MAX_INFLIGHT_DNS));
    let mut dropped: u64 = 0;
    loop {
        let (n, peer) = match socket.recv_from(&mut buffer).await {
            Ok(packet) => packet,
            Err(err) => {
                log::error(&format!("direct inbound[{tag}]: udp receive failed: {err}"));
                continue;
            }
        };
        let payload = buffer[..n].to_vec();
        let meta = ConnMeta {
            inbound: tag.clone(),
            inbound_type: "direct".to_string(),
            source: peer,
            destination: crate::outbound::Endpoint::Ip(listen),
            origin_destination: None,
            network: Network::Udp,
            sniffed_domain: None,
            sniffed_protocol: None,
        };
        match router.decide(&meta) {
            RouteDecision::HijackDns => {
                let permit = match inflight.clone().try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => {
                        // 查询打满上限：DNS 本身允许丢包，客户端会重试。
                        dropped = dropped.saturating_add(1);
                        if dropped <= 3 || dropped % 1000 == 0 {
                            log::debug(&format!(
                                "direct inbound[{tag}]: too many in-flight dns queries (>= {MAX_INFLIGHT_DNS}), dropping query from {peer} (count={dropped})"
                            ));
                        }
                        continue;
                    }
                };
                let router = router.clone();
                let socket = socket.clone();
                let ctx = meta.dns_context();
                tokio::spawn(async move {
                    let _permit = permit;
                    let response = router.dns().handle_query(&payload, &ctx).await;
                    if !response.is_empty() {
                        if let Err(err) = socket.send_to(&response, peer).await {
                            log::debug(&format!(
                                "direct inbound: dns response to {peer} failed: {err}"
                            ));
                        }
                    }
                });
            }
            RouteDecision::Reject => {
                log::debug(&format!("direct inbound[{tag}]: rejected udp from {peer}"));
            }
            RouteDecision::Route(outbound) => {
                log::error(&format!(
                    "direct inbound[{tag}] received non-DNS udp from {peer} (would route to {}); \
                     direct inbound only supports hijack-dns",
                    outbound.tag()
                ));
            }
        }
    }
}
