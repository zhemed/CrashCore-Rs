//! fake-ip 地址池。
//!
//! 与 sing-box 对齐：从 `inet4_range` 的 `network+2` 开始顺序分配（跳过网络地址与广播地址），
//! 域名与地址双向映射，同一域名复用同一地址。

use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;

use anyhow::{bail, Context, Result};

/// fake-ip 映射的默认容量上限。映射只增不减会让 RSS 随"历史访问过的唯一域名数"长期上涨；
/// 超过容量后按分配顺序淘汰最旧映射（FIFO），保证长跑内存有界。
pub const DEFAULT_FAKEIP_CAPACITY: usize = 16_384;

pub struct FakeIpStore {
    network: u32,
    broadcast: u32,
    /// 当前已分配地址（sing-box 语义：初始为 network+1，创建时先 Next）。
    current: u32,
    capacity: usize,
    /// 分配顺序（FIFO 淘汰用）。
    order: VecDeque<String>,
    domain_to_address: HashMap<String, Ipv4Addr>,
    address_to_domain: HashMap<Ipv4Addr, String>,
}

impl FakeIpStore {
    /// 从 CIDR 字符串创建（只支持 IPv4），使用默认容量。
    pub fn from_cidr(cidr: &str) -> Result<Self> {
        Self::from_cidr_with_capacity(cidr, DEFAULT_FAKEIP_CAPACITY)
    }

    /// 从 CIDR 字符串创建，并指定映射容量上限（至少 16）。
    pub fn from_cidr_with_capacity(cidr: &str, capacity: usize) -> Result<Self> {
        let (address, prefix) = cidr
            .split_once('/')
            .with_context(|| format!("invalid fakeip range \"{cidr}\""))?;
        let address: Ipv4Addr = address
            .parse()
            .with_context(|| format!("invalid fakeip range \"{cidr}\""))?;
        let prefix: u32 = prefix
            .parse()
            .with_context(|| format!("invalid fakeip range prefix \"{cidr}\""))?;
        if prefix > 32 {
            bail!("invalid fakeip range prefix: {prefix}");
        }
        if prefix > 16 {
            // 太小的话地址池几百个就不够用，直接拒绝，避免运行期诡异行为。
            bail!("fakeip range /{prefix} is too small (need at least /16)");
        }
        let network = u32::from(address) & prefix_mask(prefix);
        let broadcast = network | !prefix_mask(prefix);
        // 至少需要 4 个地址：网络地址、+1 保留、分配起点、广播地址。
        if broadcast.saturating_sub(network) < 4 {
            bail!("fakeip range \"{cidr}\" is too small");
        }
        Ok(Self {
            network,
            broadcast,
            current: network.wrapping_add(1),
            capacity: capacity.max(16),
            order: VecDeque::new(),
            domain_to_address: HashMap::new(),
            address_to_domain: HashMap::new(),
        })
    }

    pub fn contains(&self, address: Ipv4Addr) -> bool {
        let value = u32::from(address);
        value > self.network && value < self.broadcast
    }

    pub fn lookup(&self, address: Ipv4Addr) -> Option<String> {
        self.address_to_domain.get(&address).cloned()
    }

    /// 给域名分配（或复用）一个 fake IP。
    pub fn create(&mut self, domain: &str) -> Ipv4Addr {
        if let Some(address) = self.domain_to_address.get(domain) {
            return *address;
        }
        // 容量到达上限：淘汰最旧的映射（FIFO），避免长期运行内存单调增长。
        while self.domain_to_address.len() >= self.capacity {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            if let Some(address) = self.domain_to_address.remove(&oldest) {
                self.address_to_domain.remove(&address);
            }
        }
        let mut next = self.current.wrapping_add(1);
        if next >= self.broadcast || !self.contains(u32_to_ip(next)) {
            next = self.network.wrapping_add(2);
        }
        self.current = next;
        let address = u32_to_ip(next);
        // 地址池绕回复用：清掉该地址上的旧域名映射，避免反查指向错误域名。
        if let Some(old_domain) = self.address_to_domain.remove(&address) {
            self.domain_to_address.remove(&old_domain);
            self.order.retain(|item| item != &old_domain);
        }
        let domain = domain.to_string();
        self.domain_to_address.insert(domain.clone(), address);
        self.address_to_domain.insert(address, domain.clone());
        self.order.push_back(domain);
        address
    }

    pub fn len(&self) -> usize {
        self.address_to_domain.len()
    }

    pub fn is_empty(&self) -> bool {
        self.address_to_domain.is_empty()
    }
}

fn prefix_mask(prefix: u32) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

fn u32_to_ip(value: u32) -> Ipv4Addr {
    Ipv4Addr::from(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocates_sequentially_and_reuses() {
        let mut store = FakeIpStore::from_cidr("28.0.0.0/8").unwrap();
        let first = store.create("a.com");
        let second = store.create("b.com");
        assert_eq!(first, Ipv4Addr::new(28, 0, 0, 2));
        assert_eq!(second, Ipv4Addr::new(28, 0, 0, 3));
        assert_eq!(store.create("a.com"), first, "同一域名必须复用");
        assert_eq!(store.lookup(first).as_deref(), Some("a.com"));
    }

    #[test]
    fn rewinds_before_broadcast() {
        let mut store = FakeIpStore::from_cidr("10.255.0.0/16").unwrap();
        // 强制走到广播地址前
        store.current = 0x0AFF_FFFD;
        let address = store.create("x.com");
        assert_eq!(address, Ipv4Addr::new(10, 255, 255, 254));
        let wrapped = store.create("y.com");
        assert_eq!(wrapped, Ipv4Addr::new(10, 255, 0, 2));
    }

    #[test]
    fn explicit_capacity_is_honored() {
        let store = FakeIpStore::from_cidr_with_capacity("28.0.0.0/8", 32).unwrap();
        assert_eq!(store.capacity, 32);
        let store = FakeIpStore::from_cidr_with_capacity("28.0.0.0/8", 1).unwrap();
        assert_eq!(store.capacity, 16, "容量下限保护");
    }

    #[test]
    fn capacity_bounds_memory() {
        let mut store = FakeIpStore::from_cidr("28.0.0.0/8").unwrap();
        store.capacity = 4;
        for index in 0..10 {
            store.create(&format!("d{index}.example.com"));
        }
        assert_eq!(store.len(), 4);
        assert!(store.lookup(Ipv4Addr::new(28, 0, 0, 2)).is_none());
        assert!(store.lookup(Ipv4Addr::new(28, 0, 0, 3)).is_none());
        assert!(store.lookup(Ipv4Addr::new(28, 0, 0, 11)).as_deref() == Some("d9.example.com"));
    }

    #[test]
    fn wraparound_clears_old_mapping() {
        let mut store = FakeIpStore::from_cidr("10.255.0.0/16").unwrap();
        let first = store.create("old.example.com");
        assert_eq!(first, Ipv4Addr::new(10, 255, 0, 2));
        // 把分配指针推到广播地址前，下一次分配会绕回 network+2（与 first 冲突）。
        store.current = 0x0AFF_FFFE;
        let reused = store.create("new.example.com");
        assert_eq!(reused, first);
        assert_eq!(
            store.lookup(reused).as_deref(),
            Some("new.example.com"),
            "绕回复用时反查必须指向新域名"
        );
        assert_eq!(store.lookup(first), Some("new.example.com".to_string()));
    }

    #[test]
    fn contains_range() {
        let store = FakeIpStore::from_cidr("28.0.0.0/8").unwrap();
        assert!(store.contains(Ipv4Addr::new(28, 1, 2, 3)));
        assert!(!store.contains(Ipv4Addr::new(27, 1, 2, 3)));
        assert!(!store.contains(Ipv4Addr::new(29, 1, 2, 3)));
    }

    #[test]
    fn rejects_tiny_range() {
        assert!(FakeIpStore::from_cidr("28.0.0.0/28").is_err());
        assert!(FakeIpStore::from_cidr("not-a-cidr").is_err());
    }
}
