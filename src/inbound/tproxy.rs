//! tproxy 入站：TCP + UDP 透明代理。
//!
//! TCP：监听 socket 带 `IP_TRANSPARENT`，accept 后 `local_addr()` 即原始目的地址。
//! UDP：监听 socket 带 `IP_TRANSPARENT` + `IP_RECVORIGDSTADDR`，每个 `(客户端, 原始目的)`
//! 会话一条流：出站 socket 收包后，用绑定到原始目的地址的透明 socket 写回客户端。

use std::collections::HashMap;
use std::net::SocketAddr;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::sync::mpsc;

use crate::config;
use crate::inbound::{handler, ConnectionLimiter};
use crate::log;
use crate::net::{self, OrigDstSocket};
use crate::outbound::{Endpoint, UdpReturn, UdpSession};
use crate::quic_sniff::{Outcome as QuicOutcome, QuicSniffer};
use crate::router::{ConnMeta, Network, RouteDecision, Router};
use crate::sniff;

/// sing-box 的默认 UDP 会话超时。
const DEFAULT_UDP_TIMEOUT: Duration = Duration::from_secs(300);
const UDP_CHANNEL_SIZE: usize = 128;
/// tproxy UDP 单包上限：与 hysteria2 协议 `MAX_UDP_SIZE=4096` 对齐，
/// 避免每包分配 64KiB（UDP 高流量时会造成 allocator 高水位/内存尖峰）。
const UDP_BUFFER_SIZE: usize = 4096;
/// UDP 接收缓冲池上限：1024 × 4KiB = 4MiB，复用 recv 缓冲、降低每包分配开销。
const UDP_BUFFER_POOL_MAX: usize = 1024;
/// QUIC 嗅探最多缓存多少个数据报（ClientHello 跨包时的上限）。
const MAX_SNIFF_PACKETS: usize = 8;
/// UDP 流表硬上限（实际值按 fd 预算缩放，见 `effective_udp_flow_limit`）。
const MAX_UDP_FLOWS: usize = 4096;
/// TCP 连接上限：防止下载器（如 Steam）开几百条连接把内存打爆。
const MAX_TCP_CONNECTIONS: usize = 256;
const MAX_TCP_CONNECTIONS_PER_CLIENT: usize = 96;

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

/// 流表项。
///
/// 建流（嗅探/路由/建会话）期间用 channel 缓冲，建好后收包循环**内联发送**，
/// 不再为每个数据报付一次「入队 → 唤醒流任务」的代价。
enum FlowEntry {
    Pending {
        sender: mpsc::Sender<Vec<u8>>,
    },
    Active {
        session: Arc<UdpSession>,
        last_used_ms: Arc<AtomicU64>,
    },
    /// 负缓存：被拒绝/被策略丢弃的目标，短时间内不再重建流（否则每包一个任务）。
    /// 数量上限见 `REJECT_CACHE_MAX`，避免被扫描目标把流表塞满。
    Rejected {
        until_ms: u64,
    },
}

type FlowTable = Arc<Mutex<HashMap<FlowKey, FlowEntry>>>;

/// 负缓存条目上限：超过后不再缓存拒绝结果（只删流），保证活跃流有空间。
const REJECT_CACHE_MAX: usize = 512;

/// 单调毫秒时钟（流表时间戳用）。
static FLOW_CLOCK: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();

fn now_ms() -> u64 {
    FLOW_CLOCK
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis() as u64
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
    let limiter = Arc::new(ConnectionLimiter::new(
        "tproxy",
        MAX_TCP_CONNECTIONS,
        MAX_TCP_CONNECTIONS_PER_CLIENT,
    ));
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
                let client_ip = peer.ip();
                if !limiter.try_acquire(client_ip) {
                    continue;
                }
                log::debug(&format!(
                    "inbound connection from {peer} to {} using inbound[{tag}] (tproxy)",
                    meta.destination
                ));
                let limiter = limiter.clone();
                let handler_router = router.clone();
                tokio::spawn(async move {
                    handler::handle_tcp(handler_router, meta, stream).await;
                    limiter.release(client_ip);
                });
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

/// 收包循环对每个数据报的处置（避免在循环体里声明类型）。
enum Step {
    /// 已有会话：锁外内联发送。
    Send(Arc<UdpSession>),
    /// Pending 入队或命中负缓存，已处理完。
    Handled,
    /// 负缓存命中：丢弃。
    Drop,
    /// 新流。
    New,
}

async fn serve_udp(router: Arc<Router>, tag: String, socket: OrigDstSocket, udp_timeout: Duration) {
    let flows: FlowTable = Arc::new(Mutex::new(HashMap::new()));
    let writebacks: WritebackCache = Arc::new(Mutex::new(HashMap::new()));
    // 4MiB 上限的接收缓冲池：只用 recv 缓冲，投递前精确拷贝成 payload，
    // 缓冲立即归还，空闲时最多占 4MiB。
    let mut buffer_pool: Vec<Vec<u8>> = Vec::with_capacity(UDP_BUFFER_POOL_MAX);
    let udp_flow_limit = effective_udp_flow_limit();
    let mut truncated: u64 = 0;
    let mut drops: u64 = 0;
    spawn_flow_reaper(flows.clone(), udp_timeout);

    loop {
        let mut buffer = buffer_pool
            .pop()
            .unwrap_or_else(|| vec![0u8; UDP_BUFFER_SIZE]);
        let (n, source, original) = match socket.recv_from(&mut buffer).await {
            Ok(packet) => packet,
            Err(err) => {
                if buffer_pool.len() < UDP_BUFFER_POOL_MAX {
                    buffer_pool.push(buffer);
                }
                // 超过 4096 字节的报文会被内核截断（MSG_TRUNC）。这是对端的问题，
                // 不能按 IO 错误处理：以前这里 warn + sleep(20ms)，等于给整条 UDP
                // 接收循环限速 50 包/秒（局域网任一大包就能卡住所有 UDP）。
                if err.kind() == std::io::ErrorKind::InvalidData {
                    truncated = truncated.saturating_add(1);
                    if truncated <= 3 || truncated % 1000 == 0 {
                        log::debug(&format!(
                            "tproxy inbound[{tag}]: oversized udp datagram dropped (count={truncated})"
                        ));
                    }
                    continue;
                }
                log::warn(&format!("tproxy inbound[{tag}]: udp receive failed: {err}"));
                tokio::time::sleep(Duration::from_millis(20)).await;
                continue;
            }
        };
        let payload = buffer[..n].to_vec();
        if buffer_pool.len() < UDP_BUFFER_POOL_MAX {
            buffer_pool.push(buffer);
        }
        let key: FlowKey = (source, original);

        // 快路径：已有流直接内联发送。
        //
        // - Active：锁外发（会话本身是共享的，不必占着流表锁做 syscall）；
        // - Pending：**持锁**入队。建流任务在持锁状态下把 Pending 换成 Active，
        //   持锁入队保证「要么包已经在 channel 里被排空，要么切换后看到 Active」，
        //   不会出现"拿到旧 sender、切换后再发、channel 已关闭"的丢包窗口。
        let mut payload = Some(payload);
        let step = {
            let mut guard = flows.lock().expect("udp flow table poisoned");
            match guard.get_mut(&key) {
                Some(FlowEntry::Active {
                    session,
                    last_used_ms,
                }) => {
                    last_used_ms.store(now_ms(), Ordering::Relaxed);
                    Step::Send(session.clone())
                }
                Some(FlowEntry::Pending { sender, .. }) => {
                    if let Some(payload) = payload.take() {
                        if sender.try_send(payload).is_err() {
                            drops = drops.saturating_add(1);
                            if drops <= 3 || drops % 1000 == 0 {
                                log::debug(&format!(
                                    "tproxy inbound[{tag}]: udp flow queue full, dropped (count={drops})"
                                ));
                            }
                        }
                    }
                    Step::Handled
                }
                Some(FlowEntry::Rejected { .. }) => Step::Drop,
                None => Step::New,
            }
        };
        match step {
            Step::Send(session) => {
                let payload = payload.expect("active branch keeps payload");
                match session.try_send(&payload) {
                    Ok(()) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        drops = drops.saturating_add(1);
                        if drops <= 3 || drops % 1000 == 0 {
                            log::debug(&format!(
                                "tproxy inbound[{tag}]: udp send buffer full, dropped (count={drops})"
                            ));
                        }
                    }
                    Err(err) => {
                        // 会话已失效（QUIC 断开/直连 socket 关闭）：删掉，下一包重建。
                        log::debug(&format!(
                            "tproxy inbound[{tag}]: udp flow {source} -> {original} send failed: {err}"
                        ));
                        remove_flow(&flows, &key);
                    }
                }
                continue;
            }
            Step::Handled | Step::Drop => continue,
            Step::New => {}
        }
        let payload = payload.expect("new-flow branch keeps payload");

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

        {
            let guard = flows.lock().expect("udp flow table poisoned");
            if guard.len() >= udp_flow_limit {
                log::debug(&format!(
                    "tproxy inbound[{tag}]: too many udp flows (>= {udp_flow_limit}), dropping {source} -> {original}"
                ));
                continue;
            }
        }
        let (sender, receiver) = mpsc::channel(UDP_CHANNEL_SIZE);
        {
            let mut guard = flows.lock().expect("udp flow table poisoned");
            guard.insert(
                key,
                FlowEntry::Pending {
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
            writebacks.clone(),
        ));
    }
}

/// 周期回收空闲流与卡住的建流项（旧实现是每条流一个 Sleep，流一多定时器也多）。
fn spawn_flow_reaper(flows: FlowTable, udp_timeout: Duration) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(15));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let idle_ms = udp_timeout.as_millis() as u64;
        loop {
            tick.tick().await;
            let now = now_ms();
            if let Ok(mut guard) = flows.lock() {
                guard.retain(|_, entry| match entry {
                    FlowEntry::Active { last_used_ms, .. } => {
                        now.saturating_sub(last_used_ms.load(Ordering::Relaxed)) < idle_ms
                    }
                    // Pending 由建流任务自己收尾（内部都有超时），这里不碰它：
                    // 否则可能和随后插入的 Active 抢同一个 key。
                    FlowEntry::Pending { .. } => true,
                    FlowEntry::Rejected { until_ms } => *until_ms > now,
                });
            }
        }
    });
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
    mut receiver: mpsc::Receiver<Vec<u8>>,
    flows: FlowTable,
    writebacks: WritebackCache,
) {
    let mut pending: Vec<Vec<u8>> = Vec::new();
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
    start_udp_flow(router, tag, key, meta, pending, receiver, flows, writebacks).await;
}

/// 用 QUIC 嗅探器消化缓存的数据报；解析出 SNI 或确认非 QUIC 后返回。
async fn sniff_udp_packets(
    router: &Router,
    meta: &mut ConnMeta,
    timeout: Duration,
    receiver: &mut mpsc::Receiver<Vec<u8>>,
    pending: &mut Vec<Vec<u8>>,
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
            let outcome = sniffer.feed(&pending[fed]);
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

/// 按路由决策创建 UDP 会话；成功后把流表项从 Pending 换成 Active，
/// 之后的数据报由收包循环内联发送。
#[allow(clippy::too_many_arguments)]
async fn start_udp_flow(
    router: Arc<Router>,
    tag: String,
    key: FlowKey,
    meta: ConnMeta,
    mut pending: Vec<Vec<u8>>,
    mut receiver: mpsc::Receiver<Vec<u8>>,
    flows: FlowTable,
    writebacks: WritebackCache,
) {
    let (source, original) = key;
    match router.decide(&meta) {
        RouteDecision::HijackDns => {
            let payload = pending.into_iter().next().unwrap_or_default();
            remove_flow(&flows, &key);
            // 直接在本流任务里查询：每个新流本来就有一条任务，再 spawn 只会多一次
            // 调度；并发量由 UDP 流表上限自然约束。
            let ctx = meta.dns_context();
            let writer = match cached_writeback(&writebacks, original, source) {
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
        }
        RouteDecision::Reject => {
            log::debug(&format!(
                "tproxy inbound[{tag}]: rejected udp flow {source} -> {original}"
            ));
            reject_flow(&flows, &key);
        }
        RouteDecision::Route(outbound) => {
            if router.is_self_port(meta.destination.port()) {
                log::debug(&format!(
                    "tproxy inbound[{tag}]: reject self-loop udp flow {source} -> {original}"
                ));
                reject_flow(&flows, &key);
                return;
            }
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
                    reject_flow(&flows, &key);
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
            let session = Arc::new(session);

            // 先补发嗅探期间缓存的数据报（保持顺序），然后在同一把锁里把 Pending
            // 换成 Active：期间到达的数据报要么在 channel 里被排空，要么在切换后
            // 走内联发送，不会丢也不会乱序。
            for payload in pending.drain(..) {
                let _ = session.try_send(&payload);
            }
            loop {
                let mut guard = flows.lock().expect("udp flow table poisoned");
                let mut drained: Vec<Vec<u8>> = Vec::new();
                while let Ok(payload) = receiver.try_recv() {
                    drained.push(payload);
                }
                if drained.is_empty() {
                    guard.insert(
                        key,
                        FlowEntry::Active {
                            session,
                            last_used_ms: Arc::new(AtomicU64::new(now_ms())),
                        },
                    );
                    return;
                }
                drop(guard);
                for payload in drained {
                    let _ = session.try_send(&payload);
                }
            }
        }
    }
}

/// 负缓存 5 秒：被策略拒绝的目标不重建流，避免每包一个任务。
fn reject_flow(flows: &FlowTable, key: &FlowKey) {
    if let Ok(mut flows) = flows.lock() {
        if flows.len() >= REJECT_CACHE_MAX {
            flows.remove(key);
            return;
        }
        flows.insert(
            *key,
            FlowEntry::Rejected {
                until_ms: now_ms().saturating_add(5_000),
            },
        );
    }
}

fn remove_flow(flows: &FlowTable, key: &FlowKey) {
    if let Ok(mut flows) = flows.lock() {
        flows.remove(key);
    }
}

/// 每条 UDP 流占 1 个透明回写 fd，流表上限要跟着 `RLIMIT_NOFILE` 走：
/// 否则 UDP 扫描的几千条流就能把进程 fd 用光（DNS 与代理同进程，会一起挂）。
fn effective_udp_flow_limit() -> usize {
    let nofile = crate::crash::nofile_soft_limit().unwrap_or(1024) as usize;
    // 给 TCP 入站上限（256+192+64）、监听 socket、DNS/QUIC 留 640 个 fd 的余量。
    nofile.saturating_sub(640).clamp(256, MAX_UDP_FLOWS)
}

fn make_writeback(original: SocketAddr, client: SocketAddr) -> Result<UdpReturn> {
    let socket = net::create_udp_writeback(original)?;
    let socket = tokio::net::UdpSocket::from_std(socket)?;
    Ok(UdpReturn::Tproxy { socket, client })
}
