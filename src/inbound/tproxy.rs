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
use crate::quic_sniff::{Outcome as QuicOutcome, QuicSniffer};
use crate::router::{ConnMeta, Network, RouteDecision, Router};
use crate::sniff;

/// sing-box 的默认 UDP 会话超时。
const DEFAULT_UDP_TIMEOUT: Duration = Duration::from_secs(300);
const UDP_CHANNEL_SIZE: usize = 128;
const UDP_BUFFER_SIZE: usize = 65535;
/// QUIC 嗅探最多缓存多少个数据报（ClientHello 跨包时的上限）。
const MAX_SNIFF_PACKETS: usize = 8;
/// UDP 接收缓冲池上限：稳态下避免每个数据报一次 malloc+copy。
const UDP_BUFFER_POOL_MAX: usize = 256;

/// UDP 负载：复用的大缓冲 + 实际长度（缓冲保持 64KiB 容量，避免每包清零）。
type UdpPayload = (Vec<u8>, usize);

/// 透明写回 socket 缓存上限：DNS 查询/重复流复用同一 (原始目的, 客户端) 的 socket。
const WRITEBACK_CACHE_MAX: usize = 512;

type WritebackKey = (SocketAddr, SocketAddr);
type WritebackCache = Arc<Mutex<HashMap<WritebackKey, Arc<UdpReturn>>>>;

fn cached_writeback(
    cache: &WritebackCache,
    original: SocketAddr,
    client: SocketAddr,
) -> Result<Arc<UdpReturn>> {
    let key = (original, client);
    if let Ok(cache) = cache.lock() {
        if let Some(writer) = cache.get(&key) {
            return Ok(writer.clone());
        }
    }
    let writer = Arc::new(make_writeback(original, client)?);
    if let Ok(mut cache) = cache.lock() {
        if cache.len() >= WRITEBACK_CACHE_MAX {
            cache.clear();
        }
        cache.insert(key, writer.clone());
    }
    Ok(writer)
}

type FlowKey = (SocketAddr, SocketAddr);

struct FlowHandle {
    sender: mpsc::Sender<UdpPayload>,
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
                let _ = stream.set_nodelay(true);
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
                log::debug(&format!(
                    "inbound connection from {peer} to {} using inbound[{tag}] (tproxy)",
                    meta.destination
                ));
                tokio::spawn(handler::handle_tcp(router.clone(), meta, stream));
            }
            Err(err) => {
                // accept 失败（EMFILE/瞬时错误）绝不退出监听：指数退避后继续，
                // 否则内核会"活着但网络全断"，管理器也察觉不到。
                failures = failures.saturating_add(1);
                if failures <= 3 || failures % 100 == 0 {
                    log::warn(&format!(
                        "tproxy inbound[{tag}]: tcp accept failed ({failures}): {err}"
                    ));
                }
                let delay = 20u64.saturating_mul(1u64 << failures.min(6)).min(1000);
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
        }
    }
}

async fn serve_udp(router: Arc<Router>, tag: String, socket: OrigDstSocket, udp_timeout: Duration) {
    let flows: Arc<Mutex<HashMap<FlowKey, FlowHandle>>> = Arc::new(Mutex::new(HashMap::new()));
    // 发送任务用完 payload 后把 Vec 还回池子；收包循环直接复用，避免每包一次分配+拷贝。
    let (return_tx, mut return_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let writebacks: WritebackCache = Arc::new(Mutex::new(HashMap::new()));
    let mut buffer_pool: Vec<Vec<u8>> = Vec::new();
    loop {
        while let Ok(buffer) = return_rx.try_recv() {
            if buffer_pool.len() < UDP_BUFFER_POOL_MAX {
                buffer_pool.push(buffer);
            }
        }
        let mut buffer = buffer_pool
            .pop()
            .unwrap_or_else(|| vec![0u8; UDP_BUFFER_SIZE]);
        let (n, source, original) = match socket.recv_from(&mut buffer).await {
            Ok(packet) => packet,
            Err(err) => {
                if buffer_pool.len() < UDP_BUFFER_POOL_MAX {
                    buffer_pool.push(buffer);
                }
                log::warn(&format!("tproxy inbound[{tag}]: udp receive failed: {err}"));
                tokio::time::sleep(Duration::from_millis(20)).await;
                continue;
            }
        };
        let payload: UdpPayload = (buffer, n);
        let key: FlowKey = (source, original);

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

        // 新流：先做 fake-ip / reverse_mapping 反查，再判断是否需要 QUIC 嗅探。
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
        let sniff_timeout = router
            .packet_sniff_plan(&meta)
            .map(|(timeout, _sniffers)| timeout);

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
        tokio::spawn(run_udp_flow_entry(
            router.clone(),
            tag.clone(),
            key,
            meta,
            sniff_timeout,
            receiver,
            flows.clone(),
            udp_timeout,
            return_tx.clone(),
            writebacks.clone(),
        ));
    }
}

/// 新 UDP 流入口：可选先做 QUIC SNI 嗅探（最多等到 sniff 超时或收满若干包），
/// 再按嗅探结果路由；嗅探期间到达的数据报都缓存下来，最后按顺序转发。
#[allow(clippy::too_many_arguments)]
async fn run_udp_flow_entry(
    router: Arc<Router>,
    tag: String,
    key: FlowKey,
    mut meta: ConnMeta,
    sniff_timeout: Option<Duration>,
    mut receiver: mpsc::Receiver<UdpPayload>,
    flows: Arc<Mutex<HashMap<FlowKey, FlowHandle>>>,
    udp_timeout: Duration,
    return_tx: mpsc::UnboundedSender<Vec<u8>>,
    writebacks: WritebackCache,
) {
    let mut pending: Vec<UdpPayload> = Vec::new();
    if let Some(timeout) = sniff_timeout {
        sniff_udp_packets(&router, &mut meta, timeout, &mut receiver, &mut pending).await;
    } else {
        while pending.len() < MAX_SNIFF_PACKETS {
            match receiver.try_recv() {
                Ok(payload) => pending.push(payload),
                Err(_) => break,
            }
        }
    }
    if pending.is_empty() {
        remove_flow(&flows, &key);
        return;
    }
    start_udp_flow(
        router,
        tag,
        key,
        meta,
        pending,
        receiver,
        flows,
        udp_timeout,
        return_tx,
        writebacks,
    )
    .await;
}

/// 用 QUIC 嗅探器消化缓存的数据报；解析出 SNI 或确认非 QUIC 后返回。
async fn sniff_udp_packets(
    router: &Router,
    meta: &mut ConnMeta,
    timeout: Duration,
    receiver: &mut mpsc::Receiver<UdpPayload>,
    pending: &mut Vec<UdpPayload>,
) {
    let timeout = if timeout.is_zero() {
        sniff::DEFAULT_TIMEOUT
    } else {
        timeout
    };
    let deadline = tokio::time::Instant::now() + timeout;
    let mut sniffer = QuicSniffer::new();
    let mut fed = 0usize;
    loop {
        // 先把队列里已有的数据收进 pending。
        while pending.len() < MAX_SNIFF_PACKETS {
            match receiver.try_recv() {
                Ok(payload) => pending.push(payload),
                Err(_) => break,
            }
        }
        // 喂还没消化的数据报。
        while fed < pending.len() {
            let (buffer, length) = &pending[fed];
            let outcome = sniffer.feed(&buffer[..*length]);
            fed += 1;
            if !matches!(outcome, QuicOutcome::NeedMore) {
                apply_quic_sniff(router, meta, outcome);
                return;
            }
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() || pending.len() >= MAX_SNIFF_PACKETS {
            log::debug(&format!(
                "udp sniff from {} -> {}: no quic sni (timeout/limit)",
                meta.source, meta.destination
            ));
            return;
        }
        match tokio::time::timeout(remaining, receiver.recv()).await {
            Ok(Some(payload)) => pending.push(payload),
            _ => return,
        }
    }
}

fn apply_quic_sniff(router: &Router, meta: &mut ConnMeta, outcome: QuicOutcome) {
    match outcome {
        QuicOutcome::Sniffed { domain } => {
            meta.sniffed_protocol = Some(sniff::PROTOCOL_QUIC.to_string());
            let Some(domain) = domain.filter(|value| !value.is_empty()) else {
                log::debug(&format!(
                    "sniffed packet protocol=quic (no sni) for {} -> {}",
                    meta.source, meta.destination
                ));
                return;
            };
            let domain = domain.to_ascii_lowercase();
            // 从根上解决陈旧 fake-ip：DNS 映射已失效（客户端仍缓存 28.0.0.x）时，
            // 用 QUIC SNI 把目标改回域名，出站按域名连接，不再把 fake IP 发给代理。
            if let Endpoint::Ip(address) = meta.destination.clone() {
                if router.is_fakeip_address(address.ip()) {
                    meta.destination = Endpoint::Domain(domain.clone(), address.port());
                    log::debug(&format!(
                        "udp sniff: stale fake-ip {address} -> {}",
                        meta.destination
                    ));
                }
            }
            log::debug(&format!(
                "sniffed packet protocol=quic domain={domain} for {} -> {}",
                meta.source, meta.destination
            ));
            meta.sniffed_domain = Some(domain);
        }
        QuicOutcome::NotQuic => {
            log::debug(&format!(
                "udp sniff from {} -> {}: not quic",
                meta.source, meta.destination
            ));
        }
        QuicOutcome::NeedMore => {}
    }
}

/// 按路由决策创建 UDP 会话并转发缓存的数据报。
#[allow(clippy::too_many_arguments)]
async fn start_udp_flow(
    router: Arc<Router>,
    tag: String,
    key: FlowKey,
    meta: ConnMeta,
    pending: Vec<UdpPayload>,
    receiver: mpsc::Receiver<UdpPayload>,
    flows: Arc<Mutex<HashMap<FlowKey, FlowHandle>>>,
    udp_timeout: Duration,
    return_tx: mpsc::UnboundedSender<Vec<u8>>,
    writebacks: WritebackCache,
) {
    let (source, original) = key;
    match router.decide(&meta) {
        RouteDecision::HijackDns => {
            let mut pending = pending.into_iter();
            let (payload, length) = pending.next().unwrap_or_else(|| (Vec::new(), 0));
            for (buffer, _) in pending {
                let _ = return_tx.send(buffer);
            }
            remove_flow(&flows, &key);
            let router = router.clone();
            let ctx = meta.dns_context();
            let return_buffer = return_tx.clone();
            tokio::spawn(async move {
                let writer = match cached_writeback(&writebacks, original, source) {
                    Ok(writer) => writer,
                    Err(err) => {
                        log::debug(&format!(
                            "tproxy udp: create writeback socket for {original} failed: {err}"
                        ));
                        let _ = return_buffer.send(payload);
                        return;
                    }
                };
                let response = router.dns().handle_query(&payload[..length], &ctx).await;
                if !response.is_empty() {
                    let _ = writer.write_back(&response).await;
                }
                let _ = return_buffer.send(payload);
            });
        }
        RouteDecision::Reject => {
            log::debug(&format!(
                "tproxy inbound[{tag}]: rejected udp flow {source} -> {original}"
            ));
            for (buffer, _) in pending {
                let _ = return_tx.send(buffer);
            }
            remove_flow(&flows, &key);
        }
        RouteDecision::Route(outbound) => {
            let writer = match cached_writeback(&writebacks, original, source) {
                Ok(writer) => writer,
                Err(err) => {
                    log::error(&format!(
                        "tproxy inbound[{tag}]: transparent writeback socket for {original} failed: {err:#}"
                    ));
                    remove_flow(&flows, &key);
                    return;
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
                    remove_flow(&flows, &key);
                    return;
                }
                Err(err) => {
                    log::error(&format!(
                        "tproxy inbound[{tag}]: outbound[{}] udp flow to {original} failed: {err:#}",
                        outbound.tag()
                    ));
                    remove_flow(&flows, &key);
                    return;
                }
            };
            tokio::spawn(run_udp_flow(
                session,
                pending,
                receiver,
                flows,
                key,
                udp_timeout,
                return_tx,
            ));
        }
    }
}

/// 每条 UDP 流的发送任务：先发嗅探期间缓存的数据报，之后无数据超过 `udp_timeout` 回收。
async fn run_udp_flow(
    session: UdpSession,
    initial: Vec<UdpPayload>,
    mut receiver: mpsc::Receiver<UdpPayload>,
    flows: Arc<Mutex<HashMap<FlowKey, FlowHandle>>>,
    key: FlowKey,
    udp_timeout: Duration,
    return_tx: mpsc::UnboundedSender<Vec<u8>>,
) {
    for (buffer, length) in initial {
        let result = session.send(&buffer[..length]).await;
        let _ = return_tx.send(buffer);
        if let Err(err) = result {
            log::debug(&format!(
                "tproxy udp flow {} -> {} send failed: {err}",
                key.0, key.1
            ));
            remove_flow(&flows, &key);
            return;
        }
    }
    // 一条流只注册一个 Sleep，收到数据时 reset，避免每包都新建 timer。
    let deadline = tokio::time::sleep(udp_timeout);
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            _ = &mut deadline => break,
            message = receiver.recv() => {
                let Some((buffer, length)) = message else {
                    break;
                };
                let result = session.send(&buffer[..length]).await;
                let _ = return_tx.send(buffer);
                if let Err(err) = result {
                    log::debug(&format!(
                        "tproxy udp flow {} -> {} send failed: {err}",
                        key.0, key.1
                    ));
                    break;
                }
                deadline.as_mut().reset(tokio::time::Instant::now() + udp_timeout);
            }
        }
    }
    remove_flow(&flows, &key);
}

fn remove_flow(flows: &Arc<Mutex<HashMap<FlowKey, FlowHandle>>>, key: &FlowKey) {
    if let Ok(mut flows) = flows.lock() {
        flows.remove(key);
    }
}

fn make_writeback(original: SocketAddr, client: SocketAddr) -> Result<UdpReturn> {
    let socket = net::create_udp_writeback(original)?;
    let socket = tokio::net::UdpSocket::from_std(socket)?;
    Ok(UdpReturn::Tproxy { socket, client })
}
