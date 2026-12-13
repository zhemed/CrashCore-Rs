//! DNS 子系统：规则选择上游、fakeip、hosts、缓存、reverse_mapping。

pub mod fakeip;
pub mod hosts;
pub mod rules;
pub mod udp_transport;
pub mod upstream;
pub mod wire;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::config;
use crate::log;
use crate::ruleset::RuleSetStore;

use self::fakeip::FakeIpStore;
use self::hosts::HostsTable;
use self::rules::{DnsAction, DnsRule, Strategy};
use self::wire::{
    AnswerRecord, DEFAULT_TTL, RCODE_NXDOMAIN, RCODE_REFUSED, RCODE_SERVFAIL, RCODE_SUCCESS,
    TYPE_A, TYPE_AAAA,
};

const DNS_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_DNS_MESSAGE: usize = 65535;
const DEFAULT_CACHE_CAPACITY: usize = 1024;
/// WAN 切换/上游污染时，负缓存只保留很短时间，避免几分钟打不开。
const NEGATIVE_CACHE_TTL_SECS: u32 = 5;
/// DNS 服务器域名解析结果缓存时间；WAN 切换时也会主动清空。
const SERVER_ADDR_CACHE_TTL_SECS: u64 = 300;

/// 一次 DNS 查询的上下文（规则匹配用）。
#[derive(Debug, Clone, Default)]
pub struct DnsQueryContext {
    pub inbound: String,
    pub source: Option<SocketAddr>,
}

/// DNS 上游地址：直接 IP，或需要用 `domain_resolver` 解析的域名。
#[derive(Debug, Clone)]
enum DnsHost {
    Ip(SocketAddr),
    Name {
        host: String,
        port: u16,
        resolver: Option<String>,
    },
}

impl DnsHost {
    fn port(&self) -> u16 {
        match self {
            DnsHost::Ip(address) => address.port(),
            DnsHost::Name { port, .. } => *port,
        }
    }
}

enum Transport {
    Udp {
        tag: String,
        address: SocketAddr,
        mark: u32,
    },
    Tcp {
        tag: String,
        host: DnsHost,
        mark: u32,
    },
    Tls {
        tag: String,
        host: DnsHost,
        server_name: String,
        insecure: bool,
        mark: u32,
    },
    Https {
        tag: String,
        host: DnsHost,
        server_name: String,
        insecure: bool,
        path: String,
        mark: u32,
    },
    FakeIp {
        tag: String,
    },
    Hosts {
        tag: String,
        table: HostsTable,
    },
}

impl Transport {
    fn tag(&self) -> &str {
        match self {
            Transport::Udp { tag, .. } => tag,
            Transport::Tcp { tag, .. } => tag,
            Transport::Tls { tag, .. } => tag,
            Transport::Https { tag, .. } => tag,
            Transport::FakeIp { tag } => tag,
            Transport::Hosts { tag, .. } => tag,
        }
    }

    fn is_fakeip(&self) -> bool {
        matches!(self, Transport::FakeIp { .. })
    }

    fn is_udp(&self) -> bool {
        matches!(self, Transport::Udp { .. })
    }

    fn display_address(&self) -> String {
        match self {
            Transport::Udp { address, .. } => address.to_string(),
            Transport::Tcp { host, .. } => match host {
                DnsHost::Ip(address) => format!("tcp://{address}"),
                DnsHost::Name { host, port, .. } => format!("tcp://{host}:{port}"),
            },
            Transport::Tls {
                host, server_name, ..
            } => {
                let port = host.port();
                format!("tls://{server_name}:{port}")
            }
            Transport::Https {
                host,
                server_name,
                path,
                ..
            } => {
                let port = host.port();
                format!("https://{server_name}:{port}{path}")
            }
            Transport::FakeIp { .. } => "fakeip".to_string(),
            Transport::Hosts { .. } => "hosts".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    domain: String,
    qtype: u16,
    qclass: u16,
    transport: Option<String>,
}

struct CacheEntry {
    response: Vec<u8>,
    expires: Instant,
}

struct DnsCache {
    capacity: usize,
    independent: bool,
    entries: HashMap<CacheKey, CacheEntry>,
}

impl DnsCache {
    fn new(capacity: usize, independent: bool) -> Self {
        Self {
            capacity: capacity.max(16),
            independent,
            entries: HashMap::new(),
        }
    }

    fn get(&mut self, key: &CacheKey) -> Option<Vec<u8>> {
        let expired = match self.entries.get(key) {
            Some(entry) if entry.expires > Instant::now() => return Some(entry.response.clone()),
            Some(_) => true,
            None => false,
        };
        if expired {
            self.entries.remove(key);
        }
        None
    }

    fn put(&mut self, key: CacheKey, response: Vec<u8>, ttl: u32) {
        if ttl == 0 {
            return;
        }
        if self.entries.len() >= self.capacity {
            let now = Instant::now();
            self.entries.retain(|_, entry| entry.expires > now);
            if self.entries.len() >= self.capacity {
                if let Some(oldest) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.expires)
                    .map(|(key, _)| key.clone())
                {
                    self.entries.remove(&oldest);
                }
            }
        }
        self.entries.insert(
            key,
            CacheEntry {
                response,
                expires: Instant::now() + Duration::from_secs(ttl as u64),
            },
        );
    }
}

/// resolver 句柄：出站解析域名用。
#[derive(Clone)]
pub struct Resolver {
    dns: Arc<DnsService>,
    server: Option<String>,
}

impl Resolver {
    pub fn new(dns: Arc<DnsService>, server: Option<String>) -> Self {
        Self { dns, server }
    }

    pub async fn resolve(&self, domain: &str) -> Result<Vec<IpAddr>> {
        self.dns.resolve(domain, self.server.as_deref()).await
    }

    pub async fn resolve_one(&self, domain: &str) -> Result<SocketAddr> {
        let addresses = self.resolve(domain).await?;
        let Some(address) = addresses.first() else {
            bail!("no address found for {domain}");
        };
        // 端口由调用方决定，这里返回占位端口。
        Ok(SocketAddr::new(*address, 0))
    }
}

#[derive(Default)]
struct QueryOptions {
    strategy: Strategy,
    rewrite_ttl: Option<u32>,
    disable_cache: bool,
}

/// 复用的 DNS UDP socket（按上游地址+mark），避免每次查询 socket/bind/connect。
pub struct DnsService {
    transports: HashMap<String, Transport>,
    rules: Vec<DnsRule>,
    default_server: Option<String>,
    default_strategy: Strategy,
    resolver_server: Option<String>,
    rule_sets: Arc<RuleSetStore>,
    cache: Mutex<DnsCache>,
    reverse: Mutex<HashMap<IpAddr, (String, Instant)>>,
    fakeips: Mutex<HashMap<String, FakeIpStore>>,
    reverse_mapping_enabled: bool,
    query_id: AtomicU16,
    /// DNS 上游域名解析缓存（DoT/DoH 的 server 主机名）。
    server_addr_cache: Mutex<HashMap<String, (SocketAddr, Instant)>>,
}

impl DnsService {
    pub fn new(
        dns: &config::DnsOptions,
        route: &config::RouteOptions,
        rule_sets: Arc<RuleSetStore>,
    ) -> Result<Self> {
        let mut transports = HashMap::new();
        let mut fakeips = HashMap::new();
        for server in &dns.servers {
            if server.tag.is_empty() {
                bail!("dns server tag is required");
            }
            let mark = if server.routing_mark != 0 {
                server.routing_mark
            } else {
                route.default_mark
            };
            let transport = match server.kind.as_str() {
                "udp" => {
                    let address: IpAddr = server.server.parse().with_context(|| {
                        format!(
                            "dns server \"{}\" server \"{}\" must be an IP address",
                            server.tag, server.server
                        )
                    })?;
                    Transport::Udp {
                        tag: server.tag.clone(),
                        address: SocketAddr::new(address, server.server_port),
                        mark,
                    }
                }
                "tcp" => Transport::Tcp {
                    tag: server.tag.clone(),
                    host: parse_dns_host(server, 53)?,
                    mark,
                },
                "tls" => {
                    let server_name = dns_server_name(server);
                    Transport::Tls {
                        tag: server.tag.clone(),
                        host: parse_dns_host(server, 853)?,
                        server_name,
                        insecure: server.tls.insecure,
                        mark,
                    }
                }
                "https" => {
                    let path = server
                        .path
                        .first()
                        .map(str::to_string)
                        .unwrap_or_else(|| "/dns-query".to_string());
                    let server_name = dns_server_name(server);
                    if !server.detour.is_empty() {
                        log::debug(&format!(
                            "dns server \"{}\" detour \"{}\" is not supported, querying directly",
                            server.tag, server.detour
                        ));
                    }
                    Transport::Https {
                        tag: server.tag.clone(),
                        host: parse_dns_host(server, 443)?,
                        server_name,
                        insecure: server.tls.insecure,
                        path,
                        mark,
                    }
                }
                "hosts" => Transport::Hosts {
                    tag: server.tag.clone(),
                    table: HostsTable::new(&server.path.0, &server.predefined),
                },
                "fakeip" => {
                    let range = if server.inet4_range.is_empty() {
                        "28.0.0.0/8"
                    } else {
                        server.inet4_range.as_str()
                    };
                    let capacity = if server.cache_capacity > 0 {
                        server.cache_capacity as usize
                    } else {
                        fakeip::DEFAULT_FAKEIP_CAPACITY
                    };
                    let store = FakeIpStore::from_cidr_with_capacity(range, capacity)
                        .with_context(|| {
                            format!("dns server \"{}\" invalid inet4_range", server.tag)
                        })?;
                    fakeips.insert(server.tag.clone(), store);
                    Transport::FakeIp {
                        tag: server.tag.clone(),
                    }
                }
                other => bail!(
                    "dns server \"{}\" type \"{other}\" is not supported by this kernel",
                    server.tag
                ),
            };
            if transports.insert(server.tag.clone(), transport).is_some() {
                bail!("duplicate dns server tag \"{}\"", server.tag);
            }
        }

        let rules = rules::compile_all(&dns.rules, &rule_sets)?;
        let default_server = if dns.dns_final.is_empty() {
            None
        } else {
            Some(dns.dns_final.clone())
        };
        if let Some(server) = &default_server {
            if !transports.contains_key(server) {
                bail!("dns final references unknown server \"{server}\"");
            }
        }
        let cache_capacity = if dns.cache_capacity > 0 {
            dns.cache_capacity as usize
        } else {
            DEFAULT_CACHE_CAPACITY
        };
        let resolver_server = if route.default_domain_resolver.is_empty() {
            None
        } else {
            Some(route.default_domain_resolver.clone())
        };
        if let Some(server) = &resolver_server {
            if !transports.contains_key(server) {
                bail!("route default_domain_resolver references unknown dns server \"{server}\"");
            }
        }

        let transport_list: Vec<String> = transports
            .values()
            .map(|transport| format!("{}={}", transport.tag(), transport.display_address()))
            .collect();
        log::debug(&format!(
            "dns: {} server(s) [{}], {} rule(s), fakeip={:?}, independent_cache={}, reverse_mapping={}",
            transports.len(),
            transport_list.join(", "),
            rules.len(),
            fakeips.keys().collect::<Vec<_>>(),
            dns.independent_cache,
            dns.reverse_mapping
        ));

        Ok(Self {
            transports,
            rules,
            default_server,
            default_strategy: Strategy::parse(&dns.strategy)?,
            resolver_server,
            rule_sets,
            cache: Mutex::new(DnsCache::new(cache_capacity, dns.independent_cache)),
            reverse: Mutex::new(HashMap::new()),
            fakeips: Mutex::new(fakeips),
            reverse_mapping_enabled: dns.reverse_mapping,
            query_id: AtomicU16::new(0x1000),
            server_addr_cache: Mutex::new(HashMap::new()),
        })
    }

    pub fn is_empty(&self) -> bool {
        self.transports.is_empty()
    }

    /// fakeip 反查：地址 → 域名。
    /// WAN 切换等场景主动清空 DNS 与上游连接缓存。
    pub fn clear_caches(&self) {
        if let Ok(mut cache) = self.cache.lock() {
            cache.entries.clear();
        }
        if let Ok(mut cache) = self.server_addr_cache.lock() {
            cache.clear();
        }
        if let Ok(mut reverse) = self.reverse.lock() {
            reverse.clear();
        }
    }

    pub fn fakeip_domain(&self, address: IpAddr) -> Option<String> {
        let IpAddr::V4(address) = address else {
            return None;
        };
        let stores = self.fakeips.lock().ok()?;
        for store in stores.values() {
            if store.contains(address) {
                if let Some(domain) = store.lookup(address) {
                    return Some(domain);
                }
            }
        }
        None
    }

    /// 地址是否落在 fake-ip 地址段内（即使已经没有域名映射，例如内核重启后的陈旧地址）。
    pub fn is_fakeip_address(&self, address: IpAddr) -> bool {
        let IpAddr::V4(address) = address else {
            return false;
        };
        let Ok(stores) = self.fakeips.lock() else {
            return false;
        };
        stores.values().any(|store| store.contains(address))
    }

    /// reverse_mapping 反查（真实 IP → 域名）。
    pub fn reverse_lookup(&self, address: IpAddr) -> Option<String> {
        let mut reverse = self.reverse.lock().ok()?;
        let entry = reverse.get(&address)?;
        if entry.1 <= Instant::now() {
            reverse.remove(&address);
            return None;
        }
        Some(entry.0.clone())
    }

    /// 处理一条 UDP DNS 查询。
    pub async fn handle_query(&self, payload: &[u8], ctx: &DnsQueryContext) -> Vec<u8> {
        let query = match wire::parse_query(payload) {
            Ok(query) => query,
            Err(err) => {
                log::debug(&format!("dns: bad query: {err}"));
                return Vec::new();
            }
        };
        let domain = query.domain();
        let qtype = query.question.qtype;
        let qclass = query.question.qclass;

        let mut rule_index = 0usize;
        loop {
            let mut options = QueryOptions {
                strategy: self.default_strategy,
                rewrite_ttl: None,
                disable_cache: false,
            };
            // 1. 依次匹配规则，直到命中路由/拒绝动作。
            let mut cursor = rule_index;
            let mut selection: Option<(String, Option<usize>)> = None;
            let mut rejected = false;
            while cursor < self.rules.len() {
                let rule = &self.rules[cursor];
                if rule.address_limited() && !is_address_query(qtype) {
                    cursor += 1;
                    continue;
                }
                if !rule.matches(&domain, qtype, &ctx.inbound, &self.rule_sets) {
                    cursor += 1;
                    continue;
                }
                match &rule.action {
                    DnsAction::Server {
                        server,
                        strategy,
                        rewrite_ttl,
                        disable_cache,
                    } => {
                        if let Some(strategy) = strategy {
                            options.strategy = *strategy;
                        }
                        if rewrite_ttl.is_some() {
                            options.rewrite_ttl = *rewrite_ttl;
                        }
                        options.disable_cache |= *disable_cache;
                        selection = Some((server.clone(), Some(cursor)));
                        break;
                    }
                    DnsAction::Reject => {
                        rejected = true;
                        break;
                    }
                    DnsAction::RouteOptions {
                        strategy,
                        rewrite_ttl,
                        disable_cache,
                    } => {
                        if let Some(strategy) = strategy {
                            options.strategy = *strategy;
                        }
                        if rewrite_ttl.is_some() {
                            options.rewrite_ttl = *rewrite_ttl;
                        }
                        options.disable_cache |= *disable_cache;
                        cursor += 1;
                    }
                }
            }
            if rejected {
                log::debug(&format!("dns: {domain} rejected by rule[{rule_index}]"));
                return wire::error_response(&query, RCODE_REFUSED);
            }
            let (server_tag, rule_index_used) = match selection {
                Some(selection) => selection,
                None => match &self.default_server {
                    Some(server) => (server.clone(), None),
                    None => {
                        log::error(&format!("dns: no server available for {domain}"));
                        return wire::error_response(&query, RCODE_SERVFAIL);
                    }
                },
            };
            let next_start = match rule_index_used {
                Some(index) => index + 1,
                None => self.rules.len(),
            };
            let Some(transport) = self.transports.get(&server_tag) else {
                log::error(&format!(
                    "dns: rule selected unknown server \"{server_tag}\" for {domain}"
                ));
                rule_index = next_start;
                if rule_index >= self.rules.len() {
                    return wire::error_response(&query, RCODE_SERVFAIL);
                }
                continue;
            };

            // 2. 策略提前返回（ipv4_only 下 AAAA 直接空响应）。
            if (qtype == TYPE_AAAA && options.strategy == Strategy::IPv4Only)
                || (qtype == TYPE_A && options.strategy == Strategy::UnsupportedIPv6)
            {
                return wire::empty_response(&query);
            }

            // 3. 缓存。
            let cache_key = CacheKey {
                domain: domain.clone(),
                qtype,
                qclass,
                transport: if self.cache_independent() {
                    Some(transport.tag().to_string())
                } else {
                    None
                },
            };
            if !options.disable_cache && !transport.is_fakeip() {
                if let Some(mut response) = self
                    .cache
                    .lock()
                    .ok()
                    .and_then(|mut cache| cache.get(&cache_key))
                {
                    wire::set_id(&mut response, query.id);
                    log::debug(&format!(
                        "dns: cached {domain} type={qtype} server={}",
                        transport.tag()
                    ));
                    return response;
                }
            }

            // 4. 交换。
            let (mut response, ttl, addresses) = match self
                .exchange(transport, &query, payload, &options, &domain)
                .await
            {
                Ok(result) => result,
                Err(err) => {
                    log::error(&format!(
                        "dns: exchange {domain} via {} failed: {err:#}",
                        transport.tag()
                    ));
                    // 一个上游失败不能直接拖死整条查询：继续尝试下一条规则；
                    // 所有规则都失败后，若配置了不同的 default_server，再兜底一次。
                    if rule_index_used.is_none() {
                        return wire::error_response(&query, RCODE_SERVFAIL);
                    }
                    rule_index = next_start;
                    if rule_index >= self.rules.len() {
                        let default_is_different = self
                            .default_server
                            .as_deref()
                            .is_some_and(|server| server != server_tag);
                        if !default_is_different {
                            return wire::error_response(&query, RCODE_SERVFAIL);
                        }
                    }
                    continue;
                }
            };
            wire::set_id(&mut response, query.id);

            // 5. 地址限制检查（ip_accept_any / ip_cidr / 规则集 IP 规则）。
            if let Some(index) = rule_index_used {
                let rule = &self.rules[index];
                let address_ips: Vec<IpAddr> =
                    addresses.iter().map(|(address, _)| *address).collect();
                if rule.address_limited()
                    && !rule.address_limit_matches(&domain, &address_ips, &self.rule_sets)
                {
                    log::debug(&format!(
                        "dns: response for {domain} from {} rejected by rule[{index}] address limit",
                        transport.tag()
                    ));
                    rule_index = next_start;
                    if rule_index >= self.rules.len() {
                        return wire::error_response(&query, RCODE_SERVFAIL);
                    }
                    continue;
                }
            }

            // 6. reverse_mapping。
            if self.reverse_mapping_enabled && !transport.is_fakeip() && ttl > 0 {
                if let Ok(mut reverse) = self.reverse.lock() {
                    let expires = Instant::now() + Duration::from_secs(ttl as u64);
                    for (address, owner) in &addresses {
                        reverse.insert(*address, (owner.clone(), expires));
                    }
                    if reverse.len() > 4096 {
                        let now = Instant::now();
                        reverse.retain(|_, (_, expires)| *expires > now);
                    }
                }
            }

            // 7. 写缓存。
            if !options.disable_cache && !transport.is_fakeip() {
                let rcode = wire::response_rcode(&response);
                if rcode == RCODE_SUCCESS || rcode == RCODE_NXDOMAIN {
                    let cache_ttl = if rcode == RCODE_NXDOMAIN {
                        ttl.min(NEGATIVE_CACHE_TTL_SECS)
                    } else {
                        ttl
                    };
                    if let Ok(mut cache) = self.cache.lock() {
                        cache.put(cache_key, response.clone(), cache_ttl);
                    }
                }
            }

            log::debug(&format!(
                "dns: {domain} type={qtype} -> {} rcode={} ttl={ttl}",
                transport.tag(),
                wire::response_rcode(&response)
            ));
            return response;
        }
    }

    fn cache_independent(&self) -> bool {
        self.cache
            .lock()
            .map(|cache| cache.independent)
            .unwrap_or(false)
    }

    /// 处理一条 DNS-over-TCP 连接（长度前缀分帧）。
    pub async fn handle_tcp_connection<S>(
        &self,
        mut conn: S,
        ctx: &DnsQueryContext,
    ) -> std::io::Result<()>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let mut length_buffer = [0u8; 2];
        loop {
            if conn.read_exact(&mut length_buffer).await.is_err() {
                return Ok(());
            }
            let length = u16::from_be_bytes(length_buffer) as usize;
            if length == 0 || length > MAX_DNS_MESSAGE {
                return Ok(());
            }
            let mut payload = vec![0u8; length];
            conn.read_exact(&mut payload).await?;
            let response = self.handle_query(&payload, ctx).await;
            if response.is_empty() {
                return Ok(());
            }
            conn.write_all(&(response.len() as u16).to_be_bytes())
                .await?;
            conn.write_all(&response).await?;
            conn.flush().await?;
        }
    }

    /// 解析 DoT/DoH 上游的域名（用 `domain_resolver` 或默认解析器，走普通 UDP 上游）。
    async fn resolve_dns_server(&self, host: &DnsHost) -> Result<SocketAddr> {
        let DnsHost::Name {
            host,
            port,
            resolver,
        } = host
        else {
            return Ok(match host {
                DnsHost::Ip(address) => *address,
                DnsHost::Name { .. } => unreachable!(),
            });
        };
        let cache_key = format!("{host}:{port}");
        if let Some(address) = self.server_addr_cache.lock().ok().and_then(|cache| {
            cache
                .get(&cache_key)
                .and_then(|(address, expires)| (*expires > Instant::now()).then_some(*address))
        }) {
            return Ok(address);
        }
        let transport = resolver
            .as_deref()
            .and_then(|tag| self.transports.get(tag))
            .filter(|transport| transport.is_udp())
            .or_else(|| {
                self.resolver_server
                    .as_deref()
                    .and_then(|tag| self.transports.get(tag))
                    .filter(|transport| transport.is_udp())
            })
            .or_else(|| {
                self.transports
                    .values()
                    .find(|transport| transport.is_udp())
            })
            .ok_or_else(|| anyhow::anyhow!("no udp dns server available to resolve {host}"))?;
        let Transport::Udp { address, mark, .. } = transport else {
            unreachable!("filtered to udp transport")
        };
        let id = self.query_id.fetch_add(1, Ordering::Relaxed);
        let payload = wire::build_query(id, host, TYPE_A);
        let response = self
            .exchange_udp_raw(*address, *mark, &payload, host)
            .await
            .with_context(|| format!("resolve dns server host {host}"))?;
        let addresses = wire::extract_addresses(&response);
        let address = addresses
            .iter()
            .find(|(address, _)| address.is_ipv4())
            .or_else(|| addresses.first())
            .map(|(address, _)| *address)
            .ok_or_else(|| anyhow::anyhow!("no address found for dns server host {host}"))?;
        let address = SocketAddr::new(address, *port);
        if let Ok(mut cache) = self.server_addr_cache.lock() {
            cache.insert(
                cache_key,
                (
                    address,
                    Instant::now() + Duration::from_secs(SERVER_ADDR_CACHE_TTL_SECS),
                ),
            );
        }
        log::debug(&format!("dns: resolved server host {host} -> {address}"));
        Ok(address)
    }

    async fn exchange_udp_raw(
        &self,
        address: SocketAddr,
        mark: u32,
        payload: &[u8],
        domain: &str,
    ) -> Result<Vec<u8>> {
        log::debug(&format!("dns: query {domain} via udp://{address}"));
        // 单 socket 多路复用 + ID 重写；内部会在发送/接收失败或超时后换新 socket 重试。
        let response = udp_transport::exchange(address, mark, payload, DNS_TIMEOUT).await?;
        // UDP 响应被截断（TC=1）时，对齐 sing-box 自动用 TCP 重查，避免把残缺应答交给客户端。
        if udp_transport::is_truncated(&response) {
            log::debug(&format!(
                "dns: response for {domain} via udp://{address} truncated, retrying over tcp"
            ));
            return crate::dns::upstream::exchange_tcp(address, payload, mark)
                .await
                .context("dns tcp fallback after truncated udp response");
        }
        Ok(response)
    }

    async fn exchange(
        &self,
        transport: &Transport,
        query: &wire::Query,
        payload: &[u8],
        options: &QueryOptions,
        domain: &str,
    ) -> Result<(Vec<u8>, u32, Vec<(IpAddr, String)>)> {
        match transport {
            Transport::Udp { address, mark, tag } => {
                log::debug(&format!(
                    "dns: query {domain} via udp://{address} (tag={tag})"
                ));
                let mut response = self
                    .exchange_udp_raw(*address, *mark, payload, domain)
                    .await?;
                let mut parsed =
                    parse_checked_response(&mut response, query).context("parse dns response")?;
                let ttl = parsed.apply_ttl(options.rewrite_ttl);
                let addresses = parsed.addresses();
                Ok((response, ttl, addresses))
            }
            Transport::Tcp { host, mark, tag } => {
                let address = self.resolve_dns_server(host).await?;
                log::debug(&format!(
                    "dns: query {domain} via tcp://{address} (tag={tag})"
                ));
                let response = tokio::time::timeout(
                    DNS_TIMEOUT,
                    upstream::exchange_tcp(address, payload, *mark),
                )
                .await
                .map_err(|_| anyhow::anyhow!("dns tcp upstream timeout"))??;
                let mut response = response;
                let mut parsed =
                    parse_checked_response(&mut response, query).context("parse dns response")?;
                let ttl = parsed.apply_ttl(options.rewrite_ttl);
                let addresses = parsed.addresses();
                Ok((response, ttl, addresses))
            }
            Transport::Tls {
                host,
                server_name,
                insecure,
                mark,
                tag,
            } => {
                let address = self.resolve_dns_server(host).await?;
                log::debug(&format!(
                    "dns: query {domain} via tls://{server_name}@{address} (tag={tag})"
                ));
                let response = tokio::time::timeout(
                    DNS_TIMEOUT,
                    upstream::exchange_tls(address, server_name, *insecure, payload, *mark),
                )
                .await
                .map_err(|_| anyhow::anyhow!("dns tls upstream timeout"))??;
                let mut response = response;
                let mut parsed =
                    parse_checked_response(&mut response, query).context("parse dns response")?;
                let ttl = parsed.apply_ttl(options.rewrite_ttl);
                let addresses = parsed.addresses();
                Ok((response, ttl, addresses))
            }
            Transport::Https {
                host,
                server_name,
                insecure,
                path,
                mark,
                tag,
            } => {
                let address = self.resolve_dns_server(host).await?;
                log::debug(&format!(
                    "dns: query {domain} via https://{server_name}{path}@{address} (tag={tag})"
                ));
                let response = tokio::time::timeout(
                    DNS_TIMEOUT,
                    upstream::exchange_https(address, server_name, *insecure, path, payload, *mark),
                )
                .await
                .map_err(|_| anyhow::anyhow!("dns https upstream timeout"))??;
                let mut response = response;
                let mut parsed =
                    parse_checked_response(&mut response, query).context("parse dns response")?;
                let ttl = parsed.apply_ttl(options.rewrite_ttl);
                let addresses = parsed.addresses();
                Ok((response, ttl, addresses))
            }
            Transport::FakeIp { tag } => {
                log::debug(&format!("dns: fakeip {domain} (tag={tag})"));
                let address = {
                    let mut stores = self
                        .fakeips
                        .lock()
                        .map_err(|_| anyhow::anyhow!("fakeip lock"))?;
                    let store = stores
                        .get_mut(tag)
                        .ok_or_else(|| anyhow::anyhow!("fakeip store \"{tag}\" missing"))?;
                    store.create(domain)
                };
                let ttl = options.rewrite_ttl.unwrap_or(DEFAULT_TTL);
                let answers = if query.question.qtype == TYPE_A {
                    vec![AnswerRecord::a(&query.question.name, address, ttl)]
                } else {
                    Vec::new()
                };
                let response = wire::build_response(query, RCODE_SUCCESS, &answers);
                Ok((response, ttl, Vec::new()))
            }
            Transport::Hosts { tag, table } => {
                log::debug(&format!("dns: hosts {domain} (tag={tag})"));
                let ttl = options.rewrite_ttl.unwrap_or(DEFAULT_TTL);
                match table.lookup(domain) {
                    Some(addresses) => {
                        let mut answers = Vec::new();
                        let mut answer_addresses = Vec::new();
                        for address in addresses {
                            match (address, query.question.qtype) {
                                (IpAddr::V4(address), TYPE_A) => {
                                    answers.push(AnswerRecord::a(
                                        &query.question.name,
                                        *address,
                                        DEFAULT_TTL,
                                    ));
                                    answer_addresses
                                        .push((IpAddr::V4(*address), domain.to_string()));
                                }
                                (IpAddr::V6(address), TYPE_AAAA) => {
                                    answers.push(AnswerRecord::aaaa(
                                        &query.question.name,
                                        *address,
                                        DEFAULT_TTL,
                                    ));
                                    answer_addresses
                                        .push((IpAddr::V6(*address), domain.to_string()));
                                }
                                _ => {}
                            }
                        }
                        if answers.is_empty() {
                            let response = wire::build_response(query, RCODE_NXDOMAIN, &[]);
                            return Ok((response, 0, Vec::new()));
                        }
                        let response = wire::build_response(query, RCODE_SUCCESS, &answers);
                        Ok((response, ttl, answer_addresses))
                    }
                    None => {
                        let response = wire::build_response(query, RCODE_NXDOMAIN, &[]);
                        Ok((response, 0, Vec::new()))
                    }
                }
            }
        }
    }

    /// 解析域名到真实 IP（出站建连用）。只使用普通 UDP 上游，跳过 fakeip/hosts。
    pub async fn resolve(&self, domain: &str, server_tag: Option<&str>) -> Result<Vec<IpAddr>> {
        if !wire::valid_domain(domain) {
            bail!(
                "invalid domain name for dns resolution (len={})",
                domain.len()
            );
        }
        let preferred = server_tag
            .map(str::to_string)
            .or_else(|| self.resolver_server.clone())
            .or_else(|| self.default_server.clone());
        let transport = preferred
            .as_deref()
            .and_then(|tag| self.transports.get(tag))
            .filter(|transport| transport.is_udp())
            .or_else(|| {
                self.transports
                    .values()
                    .find(|transport| transport.is_udp())
            })
            .ok_or_else(|| anyhow::anyhow!("no udp dns server available to resolve {domain}"))?;
        let id = self.query_id.fetch_add(1, Ordering::Relaxed);
        let query_payload = wire::build_query(id, domain, TYPE_A);
        let query = wire::parse_query(&query_payload)?;
        let options = QueryOptions {
            strategy: Strategy::IPv4Only,
            rewrite_ttl: None,
            disable_cache: false,
        };
        // 缓存键与 handle_query 保持一致（independent 时带 transport tag）。
        let cache_key = CacheKey {
            domain: domain.to_string(),
            qtype: TYPE_A,
            qclass: wire::CLASS_IN,
            transport: if self.cache_independent() {
                Some(transport.tag().to_string())
            } else {
                None
            },
        };
        if let Some(response) = self
            .cache
            .lock()
            .ok()
            .and_then(|mut cache| cache.get(&cache_key))
        {
            let cached: Vec<IpAddr> = wire::extract_addresses(&response)
                .into_iter()
                .map(|(address, _)| address)
                .filter(|address| address.is_ipv4())
                .collect();
            if !cached.is_empty() {
                return Ok(cached);
            }
        }
        let (mut response, ttl, addresses) = self
            .exchange(transport, &query, &query_payload, &options, domain)
            .await?;
        if ttl > 0 {
            if let Ok(mut cache) = self.cache.lock() {
                cache.put(cache_key, response.clone(), ttl);
            }
        }
        wire::set_id(&mut response, id);
        let mut result: Vec<IpAddr> = addresses
            .into_iter()
            .map(|(address, _)| address)
            .filter(|address| address.is_ipv4())
            .collect();
        result.dedup();
        if result.is_empty() {
            log::debug(&format!(
                "dns: resolve {domain} via {} returned no IPv4 address",
                transport.tag()
            ));
        }
        Ok(result)
    }

    /// 给 Router 用的 resolver 工厂（默认域名解析器）。
    pub fn default_resolver(self: &Arc<Self>) -> Resolver {
        Resolver::new(self.clone(), self.resolver_server.clone())
    }

    pub fn resolver_with(self: &Arc<Self>, server: Option<String>) -> Resolver {
        Resolver::new(self.clone(), server)
    }
}

/// 解析 DNS 服务器地址（IP 或域名）。
fn parse_dns_host(server: &config::DnsServer, default_port: u16) -> Result<DnsHost> {
    if server.server.is_empty() {
        bail!("dns server \"{}\" server is required", server.tag);
    }
    let port = if server.server_port != 0 {
        server.server_port
    } else {
        default_port
    };
    if let Ok(address) = server.server.parse::<IpAddr>() {
        return Ok(DnsHost::Ip(SocketAddr::new(address, port)));
    }
    Ok(DnsHost::Name {
        host: server.server.clone(),
        port,
        resolver: if server.domain_resolver.is_empty() {
            None
        } else {
            Some(server.domain_resolver.clone())
        },
    })
}

/// DoT/DoH 的 TLS SNI：优先 `tls.server_name`，否则用 server 主机名。
fn dns_server_name(server: &config::DnsServer) -> String {
    if !server.tls.server_name.is_empty() {
        return server.tls.server_name.clone();
    }
    server.server.clone()
}

/// 解析上游应答并校验它属于本次查询（ID/QR/opcode/QNAME/QTYPE/QCLASS）。
fn parse_checked_response<'a>(
    response: &'a mut [u8],
    query: &wire::Query,
) -> anyhow::Result<wire::ParsedResponse<'a>> {
    let parsed = wire::ParsedResponse::new(response)?;
    if !parsed.matches_query(query) {
        anyhow::bail!("dns response does not match query (possible spoofing)");
    }
    Ok(parsed)
}

fn is_address_query(qtype: u16) -> bool {
    qtype == TYPE_A || qtype == TYPE_AAAA
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn make_service(dns_json: serde_json::Value, route_json: serde_json::Value) -> Arc<DnsService> {
        let dns: config::DnsOptions = serde_json::from_value(dns_json).unwrap();
        let route: config::RouteOptions = serde_json::from_value(route_json).unwrap();
        Arc::new(DnsService::new(&dns, &route, Arc::new(RuleSetStore::default())).unwrap())
    }

    #[tokio::test]
    async fn fakeip_rule_answers_with_synthetic_address() {
        let dns = make_service(
            serde_json::json!({
                "servers": [
                    {"tag": "fake", "type": "fakeip", "inet4_range": "28.0.0.0/8"},
                    {"tag": "direct", "type": "udp", "server": "223.5.5.5", "server_port": 53}
                ],
                "rules": [{"query_type": ["A"], "server": "fake"}],
                "final": "direct",
                "strategy": "ipv4_only"
            }),
            serde_json::json!({}),
        );
        let payload = wire::build_query(7, "google.com", TYPE_A);
        let response = dns
            .handle_query(&payload, &DnsQueryContext::default())
            .await;
        let addresses = wire::extract_addresses(&response);
        assert_eq!(addresses.len(), 1);
        assert_eq!(addresses[0].0, IpAddr::V4(Ipv4Addr::new(28, 0, 0, 2)));
        assert_eq!(
            dns.fakeip_domain(addresses[0].0).as_deref(),
            Some("google.com")
        );
        assert_eq!(wire::response_rcode(&response), RCODE_SUCCESS);
    }

    #[tokio::test]
    async fn fakeip_honors_rewrite_ttl() {
        let dns = make_service(
            serde_json::json!({
                "servers": [
                    {"tag": "fake", "type": "fakeip", "inet4_range": "28.0.0.0/8"},
                    {"tag": "direct", "type": "udp", "server": "223.5.5.5", "server_port": 53}
                ],
                "rules": [{"query_type": ["A"], "server": "fake", "rewrite_ttl": 1}],
                "final": "direct",
                "strategy": "ipv4_only"
            }),
            serde_json::json!({}),
        );
        let payload = wire::build_query(21, "example.org", TYPE_A);
        let mut response = dns
            .handle_query(&payload, &DnsQueryContext::default())
            .await;
        let parsed = wire::ParsedResponse::new(&mut response).unwrap();
        let answer_ttl = parsed
            .records
            .iter()
            .find(|record| record.rtype == TYPE_A)
            .map(|record| record.ttl)
            .unwrap();
        assert_eq!(answer_ttl, 1, "fakeip 响应必须应用规则的 rewrite_ttl");
    }

    #[tokio::test]
    async fn ipv4_only_returns_empty_for_aaaa() {
        let dns = make_service(
            serde_json::json!({
                "servers": [{"tag": "direct", "type": "udp", "server": "223.5.5.5", "server_port": 53}],
                "final": "direct",
                "strategy": "ipv4_only"
            }),
            serde_json::json!({}),
        );
        let payload = wire::build_query(9, "example.com", TYPE_AAAA);
        let response = dns
            .handle_query(&payload, &DnsQueryContext::default())
            .await;
        assert_eq!(wire::response_rcode(&response), RCODE_SUCCESS);
        assert_eq!(wire::answer_count(&response), 0);
    }

    #[tokio::test]
    async fn hosts_answers_and_unknown_goes_nxdomain() {
        let mut predefined = serde_json::Map::new();
        predefined.insert(
            "time.android.com".to_string(),
            serde_json::json!("203.107.6.88"),
        );
        let dns = make_service(
            serde_json::json!({
                "servers": [
                    {"tag": "hosts", "type": "hosts", "predefined": predefined},
                    {"tag": "fake", "type": "fakeip", "inet4_range": "28.0.0.0/8"}
                ],
                "rules": [
                    {"ip_accept_any": true, "server": "hosts"},
                    {"query_type": ["A"], "server": "fake"}
                ],
                "final": "fake",
                "strategy": "ipv4_only"
            }),
            serde_json::json!({}),
        );
        let payload = wire::build_query(11, "time.android.com", TYPE_A);
        let response = dns
            .handle_query(&payload, &DnsQueryContext::default())
            .await;
        let addresses = wire::extract_addresses(&response);
        assert_eq!(addresses.len(), 1);
        assert_eq!(addresses[0].0, IpAddr::V4(Ipv4Addr::new(203, 107, 6, 88)));

        // 未知域名：hosts 返回 NXDOMAIN，因 ip_accept_any 限制换下一条 fakeip 规则。
        let payload = wire::build_query(12, "unknown.example", TYPE_A);
        let response = dns
            .handle_query(&payload, &DnsQueryContext::default())
            .await;
        let addresses = wire::extract_addresses(&response);
        assert_eq!(addresses.len(), 1);
        assert!(addresses[0].0.to_string().starts_with("28."));
    }

    #[tokio::test]
    async fn truncated_udp_response_falls_back_to_tcp() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // UDP 与 TCP 监听在同一端口：UDP 先返回 TC=1，TCP 返回真实 A 记录。
        let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = tcp_listener.local_addr().unwrap().port();
        let udp_socket = tokio::net::UdpSocket::bind(("127.0.0.1", port))
            .await
            .unwrap();

        let udp_task = tokio::spawn(async move {
            let mut buffer = [0u8; 512];
            let (length, peer) = udp_socket.recv_from(&mut buffer).await.unwrap();
            let id = [buffer[0], buffer[1]];
            let mut response = vec![0u8; 12];
            response[0..2].copy_from_slice(&id);
            response[2] = 0x83; // QR=1, TC=1, RD=1
            response[3] = 0x80; // RA=1
            response[4..6].copy_from_slice(&[0, 1]); // qdcount=1，其余为 0
            response.extend_from_slice(&buffer[12..length]);
            udp_socket.send_to(&response, peer).await.unwrap();
        });

        let tcp_task = tokio::spawn(async move {
            let (mut stream, _) = tcp_listener.accept().await.unwrap();
            let mut length = [0u8; 2];
            stream.read_exact(&mut length).await.unwrap();
            let mut query = vec![0u8; u16::from_be_bytes(length) as usize];
            stream.read_exact(&mut query).await.unwrap();
            let mut response = vec![0u8; 12];
            response[0..2].copy_from_slice(&query[0..2]);
            response[2] = 0x81; // QR=1, RD=1
            response[3] = 0x80; // RA=1
            response[4..6].copy_from_slice(&[0, 1]); // qdcount=1
            response[6..8].copy_from_slice(&[0, 1]); // ancount=1
            response.extend_from_slice(&query[12..]);
            response.extend_from_slice(&[
                0xC0, 0x0C, // name pointer -> question
                0x00, 0x01, // type A
                0x00, 0x01, // class IN
                0x00, 0x00, 0x00, 0x3C, // ttl 60
                0x00, 0x04, // rdlen 4
                1, 2, 3, 4,
            ]);
            let mut frame = Vec::with_capacity(2 + response.len());
            frame.extend_from_slice(&(response.len() as u16).to_be_bytes());
            frame.extend_from_slice(&response);
            stream.write_all(&frame).await.unwrap();
        });

        let dns = make_service(
            serde_json::json!({
                "servers": [
                    {"tag": "u", "type": "udp", "server": "127.0.0.1", "server_port": port}
                ],
                "rules": [],
                "final": "u",
                "strategy": "ipv4_only"
            }),
            serde_json::json!({}),
        );
        let payload = wire::build_query(21, "tc.example", TYPE_A);
        let response = dns
            .handle_query(&payload, &DnsQueryContext::default())
            .await;
        assert!(
            !udp_transport::is_truncated(&response),
            "不应把 TC=1 的 UDP 响应透传给客户端"
        );
        let addresses = wire::extract_addresses(&response);
        assert_eq!(addresses.len(), 1);
        assert_eq!(addresses[0].0, IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)));
        udp_task.await.unwrap();
        tcp_task.await.unwrap();
    }
}
