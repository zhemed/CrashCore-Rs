//! 入站（inbounds）实现。
//!
//! - `tproxy`：TCP + UDP 透明代理（IP_TRANSPARENT / IP_RECVORIGDSTADDR）；
//! - `direct`：DNS 劫持口，iptables REDIRECT 进来的 DNS 查询走 `hijack-dns`；
//! - `mixed`：同一端口 HTTP 代理 + SOCKS5（CONNECT / UDP ASSOCIATE，手动设代理的客户端）。

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;

pub mod direct;
pub mod handler;
pub mod mixed;
pub mod tproxy;

/// 入站 TCP 并发上限（全局 + 单客户端）。
///
/// 三条入站共用一套逻辑：每条连接占 1 个 fd 和若干内存，管理器不会给内核设
/// `ulimit -n`，软限制常见是 1024；不设上限时一个局域网客户端就能把 fd 用光，
/// 而 DNS/代理同进程，fd 耗尽会连带整机断网（实测：`ulimit -n 64` 下 60 条空闲连接
/// 即让后续代理请求超时）。上限按「总 fd 预算」分配，见各入站的取值。
pub struct ConnectionLimiter {
    label: &'static str,
    limit: usize,
    per_client_limit: usize,
    total: AtomicUsize,
    per_client: Mutex<HashMap<IpAddr, usize>>,
    rejected: AtomicU64,
}

impl ConnectionLimiter {
    pub fn new(label: &'static str, limit: usize, per_client_limit: usize) -> Self {
        Self {
            label,
            limit,
            per_client_limit,
            total: AtomicUsize::new(0),
            per_client: Mutex::new(HashMap::new()),
            rejected: AtomicU64::new(0),
        }
    }

    /// 尝试占用一个连接名额；超限返回 false（调用方直接丢弃该连接）。
    pub fn try_acquire(&self, client: IpAddr) -> bool {
        if self.total.load(Ordering::Relaxed) >= self.limit {
            self.note_rejected();
            return false;
        }
        let mut per_client = self.per_client.lock().expect("connection limiter poisoned");
        let current = per_client.get(&client).copied().unwrap_or(0);
        if current >= self.per_client_limit {
            drop(per_client);
            self.note_rejected();
            return false;
        }
        per_client.insert(client, current + 1);
        drop(per_client);
        self.total.fetch_add(1, Ordering::Relaxed);
        true
    }

    pub fn release(&self, client: IpAddr) {
        self.total.fetch_sub(1, Ordering::Relaxed);
        let mut per_client = self.per_client.lock().expect("connection limiter poisoned");
        if let Some(current) = per_client.get_mut(&client) {
            if *current <= 1 {
                per_client.remove(&client);
            } else {
                *current -= 1;
            }
        }
    }

    pub fn rejected(&self) -> u64 {
        self.rejected.load(Ordering::Relaxed)
    }

    fn note_rejected(&self) {
        let count = self.rejected.fetch_add(1, Ordering::Relaxed) + 1;
        if count <= 3 || count % 1000 == 0 {
            crate::log::warn(&format!(
                "{} inbound: tcp connection limit reached (rejected={count})",
                self.label
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(last: u8) -> IpAddr {
        IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, last))
    }

    #[test]
    fn enforces_global_and_per_client_limits() {
        let limiter = ConnectionLimiter::new("test", 3, 2);
        assert!(limiter.try_acquire(client(1)));
        assert!(limiter.try_acquire(client(1)));
        // 单客户端上限 2
        assert!(!limiter.try_acquire(client(1)));
        assert!(limiter.try_acquire(client(2)));
        // 全局上限 3
        assert!(!limiter.try_acquire(client(3)));
        assert_eq!(limiter.rejected(), 2);
    }

    #[test]
    fn release_frees_both_counters() {
        let limiter = ConnectionLimiter::new("test", 1, 1);
        assert!(limiter.try_acquire(client(7)));
        assert!(!limiter.try_acquire(client(8)));
        limiter.release(client(7));
        assert!(limiter.try_acquire(client(8)));
        limiter.release(client(8));
        // 单客户端计数已清零，可再次占满
        assert!(limiter.try_acquire(client(7)));
    }
}
