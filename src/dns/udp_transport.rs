//! UDP DNS 上游传输：单 socket 多路复用 + query ID 重写 + EDNS0 UDP size 自适应。
//!
//! 对齐 sing-box `dns/transport/udp.go`：
//! - 每个 (`server`, `mark`) 复用一条 UDP socket；
//! - 请求使用独立的本地 query ID（不碰撞），响应按 ID 回填到等待者，支持并发/乱序；
//! - 客户端带 EDNS0 OPT 时，按它声明的 UDP size 扩大接收缓冲；
//! - socket 出错时整条 transport 作废，下一次查询重新 dial（避免路由变化后
//!   connected UDP socket 永久返回 ENETUNREACH）；超时也会在空闲时作废并重试。
//!
//! 调用方（`DnsService`）负责 TC 截断后的 TCP 重查。

use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use crate::log;
use crate::net;

const DEFAULT_UDP_SIZE: u32 = 2048;
const MAX_UDP_SIZE: u32 = 65535;
/// 超时换新 socket 的重试只等 3s，避免上游真挂时等 2 倍超时。
const RETRY_TIMEOUT: Duration = Duration::from_secs(3);

type TransportKey = (SocketAddr, u32);
type Pending = HashMap<u16, oneshot::Sender<Vec<u8>>>;

static REGISTRY: OnceLock<tokio::sync::Mutex<HashMap<TransportKey, Arc<UdpTransport>>>> =
    OnceLock::new();

fn registry() -> &'static tokio::sync::Mutex<HashMap<TransportKey, Arc<UdpTransport>>> {
    REGISTRY.get_or_init(|| tokio::sync::Mutex::new(HashMap::new()))
}

async fn remove_transport(address: SocketAddr, mark: u32) {
    registry().lock().await.remove(&(address, mark));
}

/// 供 TCP 重查前判断 UDP 响应是否被截断（DNS header flags 的 TC 位）。
pub fn is_truncated(response: &[u8]) -> bool {
    response.get(2).is_some_and(|flags| flags & 0x02 != 0)
}

/// 用 xorshift64 推进状态，返回推进前的低 16 位（用作 query ID）。
fn next_xorshift_u16(state: &AtomicU64) -> u16 {
    let mut current = state.load(Ordering::Relaxed);
    loop {
        let mut next = current;
        next ^= next << 13;
        next ^= next >> 7;
        next ^= next << 17;
        match state.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return (current & 0xFFFF) as u16,
            Err(actual) => current = actual,
        }
    }
}

/// 构造 xorshift 状态：地址/mark/pid/启动时刻混合，保证每次进程启动都不同且非零。
fn id_seed(address: SocketAddr, mark: u32) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    address.hash(&mut hasher);
    mark.hash(&mut hasher);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos() as u64)
        .unwrap_or(0);
    let seed = hasher.finish() ^ now ^ ((std::process::id() as u64) << 32);
    if seed == 0 {
        0x9E37_79B9_7F4A_7C15
    } else {
        seed
    }
}

struct UdpTransport {
    address: SocketAddr,
    mark: u32,
    socket: Arc<UdpSocket>,
    pending: tokio::sync::Mutex<Pending>,
    /// xorshift 状态：本地 query ID 从这里派生（随机而非递增，降低被猜中的概率；
    /// 猜中 ID 是 DNS 缓存投毒的前提之一，另一半防护是 dns/mod.rs 里的应答校验）。
    id_state: AtomicU64,
    /// 当前接收缓冲大小（EDNS0 协商/自适应）。
    udp_size: AtomicU32,
    alive: AtomicBool,
    recv_task: tokio::sync::Mutex<Option<JoinHandle<()>>>,
}

impl UdpTransport {
    async fn create(address: SocketAddr, mark: u32) -> Result<Arc<Self>> {
        let socket = Arc::new(
            net::dial_udp(address, mark)
                .await
                .with_context(|| format!("dial dns udp {address}"))?,
        );
        let transport = Arc::new(Self {
            address,
            mark,
            socket: socket.clone(),
            pending: tokio::sync::Mutex::new(HashMap::new()),
            id_state: AtomicU64::new(id_seed(address, mark)),
            udp_size: AtomicU32::new(DEFAULT_UDP_SIZE),
            alive: AtomicBool::new(true),
            recv_task: tokio::sync::Mutex::new(None),
        });
        let weak = Arc::downgrade(&transport);
        let task = tokio::spawn(recv_loop(weak, socket));
        *transport.recv_task.lock().await = Some(task);
        Ok(transport)
    }

    fn alive(&self) -> bool {
        self.alive.load(Ordering::Relaxed)
    }

    async fn in_flight(&self) -> usize {
        self.pending.lock().await.len()
    }

    fn update_udp_size(&self, payload: &[u8]) {
        if let Some(size) = edns_udp_size(payload) {
            let size = u32::from(size).clamp(DEFAULT_UDP_SIZE, MAX_UDP_SIZE);
            let current = self.udp_size.load(Ordering::Relaxed);
            if size > current {
                self.udp_size.store(size, Ordering::Relaxed);
            }
        }
    }

    /// 注册一个本地 query ID，返回 (id, receiver)。ID 分配与登记在同一把锁内完成。
    ///
    /// ID 由 xorshift 生成（不是顺序递增），避免上游/旁路攻击者按可预测的序列猜中；
    /// 同时仍要确保 u16 空间内不重复（pending 表里的 ID 必须唯一）。
    async fn register(&self) -> Result<(u16, oneshot::Receiver<Vec<u8>>)> {
        let mut pending = self.pending.lock().await;
        if pending.len() >= u16::MAX as usize {
            bail!("dns query id exhausted");
        }
        for _ in 0..64 {
            let id = self.next_random_id();
            if let Entry::Vacant(entry) = pending.entry(id) {
                let (sender, receiver) = oneshot::channel();
                entry.insert(sender);
                return Ok((id, receiver));
            }
        }
        // 极端情况下 64 次都撞（pending 表接近满）：退化为线性扫描。
        for id in 0..=u16::MAX {
            if let Entry::Vacant(entry) = pending.entry(id) {
                let (sender, receiver) = oneshot::channel();
                entry.insert(sender);
                return Ok((id, receiver));
            }
        }
        bail!("dns query id exhausted");
    }

    fn next_random_id(&self) -> u16 {
        next_xorshift_u16(&self.id_state)
    }

    async fn unregister(&self, id: u16) {
        self.pending.lock().await.remove(&id);
    }

    /// 执行一次查询；超时/发送失败返回错误，由外层决定是否作废 transport 并重试。
    async fn query(&self, payload: &[u8], timeout_duration: Duration) -> Result<Vec<u8>> {
        if payload.len() < 12 {
            bail!("dns query too short");
        }
        self.update_udp_size(payload);
        let original_id = u16::from_be_bytes([payload[0], payload[1]]);
        let (id, receiver) = self.register().await?;

        let mut packet = payload.to_vec();
        packet[0..2].copy_from_slice(&id.to_be_bytes());
        if let Err(err) = self.socket.send(&packet).await {
            self.unregister(id).await;
            return Err(err).context("dns udp send");
        }

        match tokio::time::timeout(timeout_duration, receiver).await {
            Ok(Ok(mut response)) => {
                if response.len() >= 2 {
                    response[0..2].copy_from_slice(&original_id.to_be_bytes());
                }
                Ok(response)
            }
            Ok(Err(_)) => Err(anyhow!("dns udp transport closed")),
            Err(_) => {
                self.unregister(id).await;
                Err(anyhow!("dns upstream timeout"))
            }
        }
    }

    async fn invalidate(&self) {
        if !self.alive.swap(false, Ordering::Relaxed) {
            return;
        }
        self.pending.lock().await.clear();
        if let Some(task) = self.recv_task.lock().await.take() {
            task.abort();
        }
        remove_transport(self.address, self.mark).await;
    }
}

async fn get_or_create(address: SocketAddr, mark: u32) -> Result<Arc<UdpTransport>> {
    let mut transports = registry().lock().await;
    if let Some(transport) = transports.get(&(address, mark)) {
        if transport.alive() {
            return Ok(transport.clone());
        }
        transports.remove(&(address, mark));
    }
    let transport = UdpTransport::create(address, mark).await?;
    transports.insert((address, mark), transport.clone());
    Ok(transport)
}

async fn recv_loop(weak: Weak<UdpTransport>, socket: Arc<UdpSocket>) {
    let mut buffer = vec![0u8; DEFAULT_UDP_SIZE as usize];
    loop {
        let Some(transport) = weak.upgrade() else {
            return;
        };
        let size = transport
            .udp_size
            .load(Ordering::Relaxed)
            .clamp(DEFAULT_UDP_SIZE, MAX_UDP_SIZE) as usize;
        if buffer.len() != size {
            buffer.resize(size, 0);
        }
        match socket.recv(&mut buffer).await {
            Ok(length) => {
                if length < 2 {
                    continue;
                }
                let id = u16::from_be_bytes([buffer[0], buffer[1]]);
                let sender = transport.pending.lock().await.remove(&id);
                if let Some(sender) = sender {
                    let _ = sender.send(buffer[..length].to_vec());
                }
            }
            Err(err) => {
                if transport.alive.swap(false, Ordering::Relaxed) {
                    log::debug(&format!(
                        "dns: udp transport {} receive failed: {err}",
                        transport.address
                    ));
                    transport.pending.lock().await.clear();
                    remove_transport(transport.address, transport.mark).await;
                }
                return;
            }
        }
    }
}

/// 查询一条 UDP DNS 上游；失败（发送/接收/超时）时作废 transport 并用新 socket 重试一次。
pub async fn exchange(
    address: SocketAddr,
    mark: u32,
    payload: &[u8],
    timeout_duration: Duration,
) -> Result<Vec<u8>> {
    let mut last_error: Option<anyhow::Error> = None;
    for attempt in 0..2u8 {
        let transport = get_or_create(address, mark).await?;
        let attempt_timeout = if attempt == 0 {
            timeout_duration
        } else {
            RETRY_TIMEOUT.min(timeout_duration)
        };
        match transport.query(payload, attempt_timeout).await {
            Ok(response) => return Ok(response),
            Err(err) => {
                // 并发查询时不轻易作废共享 transport（会误伤其它在途查询）；
                // 空闲/单查询时作废，下一次尝试会用新 socket。
                if transport.in_flight().await == 0 {
                    transport.invalidate().await;
                }
                if attempt == 0 {
                    log::debug(&format!(
                        "dns: udp transport {address} failed ({err:#}), retrying with fresh socket"
                    ));
                    last_error = Some(err);
                    continue;
                }
                return Err(err);
            }
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow!("dns udp exchange failed")))
}

/// 从 DNS 查询报文中解析 EDNS0 OPT 记录的 UDP payload size（class 字段）。
///
/// 返回 `None` 表示没有 EDNS0 或报文畸形；只用于调整接收缓冲，不应影响查询本身。
pub fn edns_udp_size(payload: &[u8]) -> Option<u16> {
    if payload.len() < 12 {
        return None;
    }
    let question_count = u16::from_be_bytes([payload[4], payload[5]]) as usize;
    let answer_count = u16::from_be_bytes([payload[6], payload[7]]) as usize;
    let authority_count = u16::from_be_bytes([payload[8], payload[9]]) as usize;
    let additional_count = u16::from_be_bytes([payload[10], payload[11]]) as usize;
    let mut offset = 12usize;
    for _ in 0..question_count {
        offset = skip_name(payload, offset)?;
        offset = offset.checked_add(4)?;
        if offset > payload.len() {
            return None;
        }
    }
    let record_count = answer_count
        .checked_add(authority_count)?
        .checked_add(additional_count)?;
    for index in 0..record_count {
        offset = skip_name(payload, offset)?;
        if offset + 10 > payload.len() {
            return None;
        }
        let record_type = u16::from_be_bytes([payload[offset], payload[offset + 1]]);
        let class = u16::from_be_bytes([payload[offset + 2], payload[offset + 3]]);
        let rd_length = u16::from_be_bytes([payload[offset + 8], payload[offset + 9]]) as usize;
        offset = offset.checked_add(10)?.checked_add(rd_length)?;
        if offset > payload.len() {
            return None;
        }
        if index >= answer_count + authority_count && record_type == 41 {
            // OPT 的 class 字段就是发送方声明的 UDP payload size。
            return Some(class);
        }
    }
    None
}

/// 跳过 DNS 名字（支持压缩指针），返回名字之后的偏移。
fn skip_name(payload: &[u8], mut offset: usize) -> Option<usize> {
    loop {
        let length = *payload.get(offset)?;
        if length & 0xC0 == 0xC0 {
            // 压缩指针固定 2 字节，指向的位置交给上层解析，这里只需跳过。
            offset = offset.checked_add(2)?;
            return (offset <= payload.len()).then_some(offset);
        }
        if length & 0xC0 != 0 {
            return None;
        }
        offset = offset.checked_add(1)?.checked_add(length as usize)?;
        if offset > payload.len() {
            return None;
        }
        if length == 0 {
            return Some(offset);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query_with_id(id: u16) -> Vec<u8> {
        let mut payload = vec![0u8; 12];
        payload[0..2].copy_from_slice(&id.to_be_bytes());
        payload[4] = 0;
        payload[5] = 1; // qdcount = 1
        payload.extend_from_slice(&[1u8, b'a', 0, 0, 1, 0, 1]);
        payload
    }

    #[test]
    fn detects_truncated_flag() {
        let mut response = vec![0u8; 12];
        assert!(!is_truncated(&response));
        response[2] = 0x02;
        assert!(is_truncated(&response));
    }

    #[test]
    fn parses_edns_udp_size() {
        let mut payload = query_with_id(1);
        // additional count = 1
        payload[10] = 0;
        payload[11] = 1;
        // OPT: root name, type 41, class 4096, ttl 0, rdlen 0
        payload.extend_from_slice(&[0, 0, 41, 0x10, 0x00, 0, 0, 0, 0, 0, 0]);
        assert_eq!(edns_udp_size(&payload), Some(4096));
        assert_eq!(edns_udp_size(&[0u8; 8]), None);
    }

    #[tokio::test]
    async fn concurrent_queries_are_demultiplexed_by_id() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let mut buffer = [0u8; 512];
            for _ in 0..20 {
                let (length, peer) = server.recv_from(&mut buffer).await.unwrap();
                let mut response = vec![0u8; length.max(12)];
                response[..length].copy_from_slice(&buffer[..length]);
                if response.len() >= 12 {
                    response[2] = 0x80; // QR=1
                }
                server.send_to(&response, peer).await.unwrap();
            }
        });

        let mut tasks = Vec::new();
        for id in 1..=20u16 {
            tasks.push(tokio::spawn(async move {
                let payload = query_with_id(id);
                let response = exchange(address, 0, &payload, Duration::from_secs(2))
                    .await
                    .unwrap();
                assert_eq!(u16::from_be_bytes([response[0], response[1]]), id);
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        server_task.await.unwrap();
    }

    #[test]
    fn query_ids_are_not_sequential() {
        let state = AtomicU64::new(0x1234_5678_9ABC_DEF0);
        let ids: Vec<u16> = (0..64).map(|_| next_xorshift_u16(&state)).collect();
        // 连续值不应该是简单的 +1 序列
        let sequential = ids
            .windows(2)
            .filter(|pair| pair[1] == pair[0].wrapping_add(1))
            .count();
        assert!(sequential < 4, "IDs 看起来仍是递增的: {ids:?}");
        // 也不能退化成常量
        assert!(ids.iter().collect::<std::collections::HashSet<_>>().len() > 32);
    }

    #[test]
    fn xorshift_state_never_sticks_at_zero() {
        let state = AtomicU64::new(1);
        for _ in 0..1000 {
            let _ = next_xorshift_u16(&state);
        }
        assert_ne!(state.load(Ordering::Relaxed), 0);
    }
}
