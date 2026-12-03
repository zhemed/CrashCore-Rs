//! tproxy 入站：TCP + UDP 透明代理。
//!
//! TCP：监听 socket 带 `IP_TRANSPARENT`，accept 后 `local_addr()` 即原始目的地址。
//! UDP：监听 socket 带 `IP_TRANSPARENT` + `IP_RECVORIGDSTADDR`，每个 `(客户端, 原始目的)`
//! 会话一条流：出站 socket 收包后，用绑定到原始目的地址的透明 socket 写回客户端。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::sync::mpsc;

use crate::config;
use crate::inbound::handler;
use crate::log;
use crate::net::{self, OrigDstSocket};
use crate::outbound::{Endpoint, UdpReturn, UdpSession};
use crate::router::{ConnMeta, Network, RouteDecision, Router};

/// sing-box 的默认 UDP 会话超时。
const DEFAULT_UDP_TIMEOUT: Duration = Duration::from_secs(300);
const UDP_CHANNEL_SIZE: usize = 128;
const UDP_BUFFER_SIZE: usize = 65535;

type FlowKey = (SocketAddr, SocketAddr);

struct FlowHandle {
    sender: mpsc::Sender<Vec<u8>>,
}

/// 启动 tproxy 入站，返回后台任务句柄。
pub fn start(
    router: Arc<Router>,
    options: &config::Inbound,
) -> Result<Vec<tokio::task::JoinHandle<()>>> {
    let listen = SocketAddr::new(options.listen_ip()?, options.listen_port);
    let tag = options.tag.clone();
    let udp_timeout = options.udp_timeout.or(DEFAULT_UDP_TIMEOUT);
    let mut handles = Vec::new();

    if options.network_enabled("tcp") {
        let listener = net::create_tcp_listener(listen, true)
            .with_context(|| format!("create tproxy tcp listener at {listen}"))?;
        let listener = tokio::net::TcpListener::from_std(listener)?;
        log::info(&format!(
            "tproxy inbound[{tag}]: tcp server started at {listen}"
        ));
        handles.push(tokio::spawn(serve_tcp(
            router.clone(),
            tag.clone(),
            listener,
        )));
    }

    if options.network_enabled("udp") {
        let socket = OrigDstSocket::bind(listen)
            .with_context(|| format!("create tproxy udp listener at {listen}"))?;
        log::info(&format!(
            "tproxy inbound[{tag}]: udp server started at {listen}"
        ));
        handles.push(tokio::spawn(serve_udp(router, tag, socket, udp_timeout)));
    }
    Ok(handles)
}

async fn serve_tcp(router: Arc<Router>, tag: String, listener: tokio::net::TcpListener) {
    let mut failures: u32 = 0;
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                failures = 0;
                let Ok(destination) = stream.local_addr() else {
                    continue;
                };
                let mut meta = ConnMeta {
                    inbound: tag.clone(),
                    inbound_type: "tproxy".to_string(),
                    source: peer,
                    destination: Endpoint::Ip(destination),
                    origin_destination: None,
                    network: Network::Tcp,
                    sniffed_domain: None,
                    sniffed_protocol: None,
                };
                router.translate_destination(&mut meta);
                log::info(&format!(
                    "inbound connection from {peer} to {} using inbound[{tag}] (tproxy)",
                    meta.destination
                ));
                tokio::spawn(handler::handle_tcp(router.clone(), meta, stream));
            }
            Err(err) => {
                failures += 1;
                log::error(&format!("tproxy inbound[{tag}]: tcp accept failed: {err}"));
                if failures > 32 {
                    log::error(&format!(
                        "tproxy inbound[{tag}]: too many accept failures, listener stopped"
                    ));
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }
}

async fn serve_udp(router: Arc<Router>, tag: String, socket: OrigDstSocket, udp_timeout: Duration) {
    let flows: Arc<Mutex<HashMap<FlowKey, FlowHandle>>> = Arc::new(Mutex::new(HashMap::new()));
    let mut buffer = vec![0u8; UDP_BUFFER_SIZE];
    loop {
        let (n, source, original) = match socket.recv_from(&mut buffer).await {
            Ok(packet) => packet,
            Err(err) => {
                log::error(&format!("tproxy inbound[{tag}]: udp receive failed: {err}"));
                continue;
            }
        };
        let key: FlowKey = (source, original);
        let payload = buffer[..n].to_vec();

        // 已有流：投递数据。
        let existing = {
            let flows = flows.lock().expect("udp flow table poisoned");
            flows.get(&key).map(|handle| handle.sender.clone())
        };
        if let Some(sender) = existing {
            if sender.try_send(payload).is_err() {
                log::debug(&format!(
                    "tproxy inbound[{tag}]: udp flow {} -> {} queue full, dropped",
                    source, original
                ));
            }
            continue;
        }

        // 新流：先做 fake-ip / reverse_mapping 反查，再路由。
        let mut meta = ConnMeta {
            inbound: tag.clone(),
            inbound_type: "tproxy".to_string(),
            source,
            destination: Endpoint::Ip(original),
            origin_destination: None,
            network: Network::Udp,
            sniffed_domain: None,
            sniffed_protocol: None,
        };
        router.translate_destination(&mut meta);
        match router.decide(&meta) {
            RouteDecision::HijackDns => {
                let router = router.clone();
                let payload = payload.clone();
                let ctx = meta.dns_context();
                tokio::spawn(async move {
                    let writer = match make_writeback(original, source) {
                        Ok(writer) => writer,
                        Err(err) => {
                            log::debug(&format!(
                                "tproxy udp: create writeback socket for {original} failed: {err}"
                            ));
                            return;
                        }
                    };
                    let response = router.dns().handle_query(&payload, &ctx).await;
                    if !response.is_empty() {
                        let _ = writer.write_back(&response).await;
                    }
                });
            }
            RouteDecision::Reject => {
                log::debug(&format!(
                    "tproxy inbound[{tag}]: rejected udp flow {source} -> {original}"
                ));
            }
            RouteDecision::Route(outbound) => {
                let writer = match make_writeback(original, source) {
                    Ok(writer) => Arc::new(writer),
                    Err(err) => {
                        log::error(&format!(
                            "tproxy inbound[{tag}]: transparent writeback socket for {original} failed: {err:#}"
                        ));
                        continue;
                    }
                };
                let resolver = router.resolver_for(&outbound);
                let session = match outbound
                    .open_udp(&meta.destination, writer, &resolver)
                    .await
                {
                    Ok(Some(session)) => session,
                    Ok(None) => {
                        log::debug(&format!(
                            "tproxy inbound[{tag}]: udp flow {source} -> {original} dropped by outbound[{}]",
                            outbound.tag()
                        ));
                        continue;
                    }
                    Err(err) => {
                        log::error(&format!(
                            "tproxy inbound[{tag}]: outbound[{}] udp flow to {original} failed: {err:#}",
                            outbound.tag()
                        ));
                        continue;
                    }
                };

                let (sender, receiver) = mpsc::channel(UDP_CHANNEL_SIZE);
                {
                    let mut flows = flows.lock().expect("udp flow table poisoned");
                    flows.insert(
                        key,
                        FlowHandle {
                            sender: sender.clone(),
                        },
                    );
                }
                if sender.try_send(payload).is_err() {
                    log::debug("tproxy udp: first datagram dropped (queue full)");
                }
                tokio::spawn(run_udp_flow(
                    session,
                    receiver,
                    flows.clone(),
                    key,
                    udp_timeout,
                ));
            }
        }
    }
}

/// 每条 UDP 流的发送任务：无数据超过 `udp_timeout` 就回收。
async fn run_udp_flow(
    session: UdpSession,
    mut receiver: mpsc::Receiver<Vec<u8>>,
    flows: Arc<Mutex<HashMap<FlowKey, FlowHandle>>>,
    key: FlowKey,
    udp_timeout: Duration,
) {
    while let Ok(Some(payload)) = tokio::time::timeout(udp_timeout, receiver.recv()).await {
        if let Err(err) = session.send(&payload).await {
            log::debug(&format!(
                "tproxy udp flow {} -> {} send failed: {err}",
                key.0, key.1
            ));
            break;
        }
    }
    flows.lock().expect("udp flow table poisoned").remove(&key);
}

fn make_writeback(original: SocketAddr, client: SocketAddr) -> Result<UdpReturn> {
    let socket = net::create_udp_writeback(original)?;
    let socket = tokio::net::UdpSocket::from_std(socket)?;
    Ok(UdpReturn::Tproxy { socket, client })
}
