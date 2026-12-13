//! 路由：规则匹配 + 动作分发（route / hijack-dns / sniff / reject）。
//!
//! 覆盖生产配置实际用到的形状：
//! - `route.rules[].inbound` 匹配 + `action: hijack-dns`
//! - `action: sniff`（M4 前先当「继续匹配」处理）
//! - `route.final` 默认出站
//!
//! 以及 domain / port / ip_cidr / rule_set / network / protocol 等常用条件。
//!
//! 另外负责 fake-ip / reverse_mapping 反查：入站拿到的是 IP（可能是 fake IP），
//! 路由前需要换成域名，才能按域名规则匹配并交给 hysteria2（M5）。

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use regex::Regex;

use crate::cidr::Cidr;
use crate::config;
use crate::dns::{DnsQueryContext, DnsService, Resolver};
use crate::log;
use crate::outbound::{Endpoint, Outbound};
use crate::ruleset::RuleSetStore;
use crate::sniff::{self, Sniffer};

/// 网络类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    Tcp,
    Udp,
}

impl Network {
    pub fn as_str(&self) -> &'static str {
        match self {
            Network::Tcp => "tcp",
            Network::Udp => "udp",
        }
    }
}

/// 一次连接/流的元数据。
#[derive(Debug, Clone)]
pub struct ConnMeta {
    pub inbound: String,
    pub inbound_type: String,
    pub source: SocketAddr,
    pub destination: Endpoint,
    /// fake-ip 原始地址（路由时 destination 已被换成域名）。
    pub origin_destination: Option<SocketAddr>,
    pub network: Network,
    /// 用于规则匹配的域名：嗅探 / fake-ip 反查 / reverse_mapping 得到。
    pub sniffed_domain: Option<String>,
    pub sniffed_protocol: Option<String>,
}

impl ConnMeta {
    fn match_domain(&self) -> Option<&str> {
        if let Some(domain) = self.sniffed_domain.as_deref() {
            return Some(domain);
        }
        self.destination.domain()
    }

    fn destination_ip(&self) -> Option<IpAddr> {
        match &self.destination {
            Endpoint::Ip(addr) => Some(addr.ip()),
            Endpoint::Domain(_, _) => None,
        }
    }

    /// DNS 查询上下文。
    pub fn dns_context(&self) -> DnsQueryContext {
        DnsQueryContext {
            inbound: self.inbound.clone(),
            source: Some(self.source),
        }
    }
}

/// 路由决策。
pub enum RouteDecision {
    Route(Arc<Outbound>),
    HijackDns,
    Reject,
}

#[derive(Debug)]
enum CompiledAction {
    Route(String),
    HijackDns,
    Sniff {
        timeout: Duration,
        sniffers: Vec<Sniffer>,
    },
    Reject,
}

struct CompiledRule {
    index: usize,
    action: CompiledAction,
    inbound: Vec<String>,
    network: Vec<String>,
    domain: Vec<String>,
    domain_suffix: Vec<String>,
    domain_keyword: Vec<String>,
    domain_regex: Vec<Regex>,
    ip_cidr: Vec<Cidr>,
    port: config::PortRanges,
    port_range: config::PortRanges,
    rule_set: Vec<String>,
    protocol: Vec<String>,
}

impl CompiledRule {
    fn compile(index: usize, rule: &config::RouteRule) -> Result<Self> {
        let action = match rule.action.as_str() {
            // sing-box 1.11 起 `outbound` 字段被 action 取代，但仍兼容旧配置。
            "" => {
                let outbound = rule.outbound.trim();
                if outbound.is_empty() {
                    bail!("route rule[{index}] has no action and no outbound");
                }
                CompiledAction::Route(outbound.to_string())
            }
            "route" => {
                let outbound = rule.outbound.trim();
                if outbound.is_empty() {
                    bail!("route rule[{index}] action \"route\" requires outbound");
                }
                CompiledAction::Route(outbound.to_string())
            }
            "hijack-dns" => CompiledAction::HijackDns,
            "sniff" => {
                let timeout = rule.timeout.or(sniff::DEFAULT_TIMEOUT);
                let mut sniffers = Vec::new();
                if rule.sniffer.is_empty() {
                    // 默认同时启用 TCP 的 TLS/HTTP 与 UDP 的 QUIC 嗅探（对齐 sing-box）。
                    sniffers.push(Sniffer::Tls);
                    sniffers.push(Sniffer::Http);
                    sniffers.push(Sniffer::Quic);
                } else {
                    for name in &rule.sniffer.0 {
                        match Sniffer::parse(name) {
                            Some(sniffer) => sniffers.push(sniffer),
                            None => {
                                // 仅 UDP 生效或本内核未实现的嗅探器：跳过但保留配置兼容性。
                                if !matches!(
                                    name.as_str(),
                                    "quic"
                                        | "dns"
                                        | "stun"
                                        | "bittorrent"
                                        | "dtls"
                                        | "ssh"
                                        | "rdp"
                                        | "ntp"
                                ) {
                                    bail!("route rule[{index}] unknown sniffer \"{name}\"");
                                }
                                log::debug(&format!(
                                    "route rule[{index}] sniffer \"{name}\" is not implemented (UDP-only or M4 out of scope), skipped"
                                ));
                            }
                        }
                    }
                }
                CompiledAction::Sniff { timeout, sniffers }
            }
            "reject" => CompiledAction::Reject,
            other => {
                bail!("route rule[{index}] action \"{other}\" is not supported by this kernel")
            }
        };

        let mut domain_regex = Vec::new();
        for pattern in &rule.domain_regex.0 {
            domain_regex.push(Regex::new(pattern).with_context(|| {
                format!("route rule[{index}] invalid domain_regex \"{pattern}\"")
            })?);
        }
        let mut ip_cidr = Vec::new();
        for text in &rule.ip_cidr.0 {
            ip_cidr.push(Cidr::parse(text).with_context(|| format!("route rule[{index}]"))?);
        }

        Ok(Self {
            index,
            action,
            inbound: rule.inbound.0.clone(),
            network: rule.network.0.clone(),
            domain: rule.domain.0.clone(),
            domain_suffix: rule
                .domain_suffix
                .0
                .iter()
                .map(|item| item.to_ascii_lowercase())
                .collect(),
            domain_keyword: rule
                .domain_keyword
                .0
                .iter()
                .map(|item| item.to_ascii_lowercase())
                .collect(),
            domain_regex,
            ip_cidr,
            port: rule.port.clone(),
            port_range: rule.port_range.clone(),
            rule_set: rule.rule_set.0.clone(),
            protocol: rule.protocol.0.clone(),
        })
    }

    fn matches(&self, meta: &ConnMeta, rule_sets: &RuleSetStore) -> bool {
        if !self.inbound.is_empty() && !self.inbound.iter().any(|item| item == &meta.inbound) {
            return false;
        }
        if !self.network.is_empty()
            && !self
                .network
                .iter()
                .any(|item| item == meta.network.as_str())
        {
            return false;
        }
        let port = meta.destination.port();
        if !self.port.is_empty() && !self.port.contains(port) {
            return false;
        }
        if !self.port_range.is_empty() && !self.port_range.contains(port) {
            return false;
        }
        let has_domain_conditions = !self.domain.is_empty()
            || !self.domain_suffix.is_empty()
            || !self.domain_keyword.is_empty()
            || !self.domain_regex.is_empty();
        if has_domain_conditions {
            let Some(domain) = meta.match_domain().map(str::to_ascii_lowercase) else {
                return false;
            };
            if !self.domain.is_empty()
                && !self
                    .domain
                    .iter()
                    .any(|item| item.eq_ignore_ascii_case(&domain))
            {
                return false;
            }
            if !self.domain_suffix.is_empty() && !match_domain_suffix(&domain, &self.domain_suffix)
            {
                return false;
            }
            if !self.domain_keyword.is_empty()
                && !self
                    .domain_keyword
                    .iter()
                    .any(|item| domain.contains(item.as_str()))
            {
                return false;
            }
            if !self.domain_regex.is_empty()
                && !self
                    .domain_regex
                    .iter()
                    .any(|regex| regex.is_match(&domain))
            {
                return false;
            }
        }
        if !self.ip_cidr.is_empty() {
            let Some(address) = meta.destination_ip() else {
                return false;
            };
            if !self.ip_cidr.iter().any(|cidr| cidr.contains(address)) {
                return false;
            }
        }
        if !self.rule_set.is_empty() {
            let domain = meta.match_domain().map(str::to_ascii_lowercase);
            let address = meta.destination_ip();
            let matched = self.rule_set.iter().any(|tag| {
                let Some(set) = rule_sets.get(tag) else {
                    return false;
                };
                match (&domain, address) {
                    (Some(domain), Some(address)) => set.match_addresses(Some(domain), &[address]),
                    (Some(domain), None) => set.match_domain(domain),
                    (None, Some(address)) => set.match_addresses(None, &[address]),
                    (None, None) => false,
                }
            });
            if !matched {
                return false;
            }
        }
        if !self.protocol.is_empty() {
            let Some(protocol) = meta.sniffed_protocol.as_deref() else {
                return false;
            };
            if !self.protocol.iter().any(|item| item == protocol) {
                return false;
            }
        }
        true
    }
}

/// 域名后缀匹配：`example.com` 命中 `example.com` 与其子域。
fn match_domain_suffix(domain: &str, suffixes: &[String]) -> bool {
    suffixes
        .iter()
        .any(|suffix| crate::dns::rules::domain_suffix_match(domain, suffix))
}

/// 路由实例。
pub struct Router {
    rules: Vec<CompiledRule>,
    outbounds: HashMap<String, Arc<Outbound>>,
    default_outbound: Arc<Outbound>,
    dns: Arc<DnsService>,
    rule_sets: Arc<RuleSetStore>,
    default_resolver: Option<String>,
    /// 本进程所有入站的监听端口：目标是这些端口时要拒绝，否则会形成自环
    /// （客户端代理到路由器自己的代理端口 → 再被本进程接住 → 再代理……）。
    inbound_ports: Vec<u16>,
}

impl Router {
    pub fn new(
        config: &config::Config,
        dns: Arc<DnsService>,
        rule_sets: Arc<RuleSetStore>,
    ) -> Result<Self> {
        if config.outbounds.is_empty() {
            bail!("missing outbounds");
        }
        let mark = config.route.default_mark;

        // 1. 先建基础出站。
        let mut outbounds: HashMap<String, Arc<Outbound>> = HashMap::new();
        let mut selectors: Vec<&config::Outbound> = Vec::new();
        let mut first_tag: Option<String> = None;
        for outbound in &config.outbounds {
            if outbound.tag.is_empty() {
                bail!("outbound tag is required");
            }
            if first_tag.is_none() {
                first_tag = Some(outbound.tag.clone());
            }
            match outbound.kind.as_str() {
                "direct" => {
                    let outbound_mark = if outbound.routing_mark != 0 {
                        outbound.routing_mark
                    } else {
                        mark
                    };
                    outbounds.insert(
                        outbound.tag.clone(),
                        Arc::new(Outbound::Direct {
                            tag: outbound.tag.clone(),
                            mark: outbound_mark,
                            domain_resolver: if outbound.domain_resolver.is_empty() {
                                None
                            } else {
                                Some(outbound.domain_resolver.clone())
                            },
                        }),
                    );
                }
                "block" => {
                    outbounds.insert(
                        outbound.tag.clone(),
                        Arc::new(Outbound::Block {
                            tag: outbound.tag.clone(),
                        }),
                    );
                }
                "hysteria2" => {
                    let options = crate::hysteria2::Hysteria2Options::from_config(outbound, mark)
                        .with_context(|| format!("outbound \"{}\"", outbound.tag))?;
                    outbounds.insert(
                        outbound.tag.clone(),
                        Arc::new(Outbound::Hysteria2 {
                            tag: outbound.tag.clone(),
                            client: crate::hysteria2::Hysteria2Client::new(options),
                        }),
                    );
                }
                "selector" => selectors.push(outbound),
                other => bail!(
                    "outbound \"{}\" type \"{other}\" is not supported by this kernel",
                    outbound.tag
                ),
            }
        }

        // 2. 展开 selector（固定选第一个已加载的成员；M5 之前没有切换 API）。
        for selector in selectors {
            let mut chosen: Option<Arc<Outbound>> = None;
            for member in &selector.outbounds {
                if let Some(outbound) = outbounds.get(member) {
                    chosen = Some(outbound.clone());
                    break;
                }
            }
            let Some(member) = chosen else {
                bail!(
                    "selector \"{}\" has no available member (outbounds: {:?})",
                    selector.tag,
                    selector.outbounds
                );
            };
            log::debug(&format!(
                "selector \"{}\" selected \"{}\"",
                selector.tag,
                member.tag()
            ));
            outbounds.insert(selector.tag.clone(), member);
        }

        // 3. 默认出站 = route.final，未配置时取第一个出站。
        let default_tag = if config.route.route_final.is_empty() {
            first_tag.expect("checked non-empty")
        } else {
            config.route.route_final.clone()
        };
        let default_outbound = outbounds
            .get(&default_tag)
            .with_context(|| format!("route final references unknown outbound \"{default_tag}\""))?
            .clone();

        // 4. 编译路由规则，校验出站引用。
        let mut rules = Vec::with_capacity(config.route.rules.len());
        for (index, rule) in config.route.rules.iter().enumerate() {
            let compiled = CompiledRule::compile(index, rule).context("parse route rule")?;
            if let CompiledAction::Route(tag) = &compiled.action {
                if !outbounds.contains_key(tag) {
                    bail!("route rule[{index}] references unknown outbound \"{tag}\"");
                }
            }
            rules.push(compiled);
        }

        let default_resolver = if config.route.default_domain_resolver.is_empty() {
            None
        } else {
            Some(config.route.default_domain_resolver.clone())
        };
        let inbound_ports = config
            .inbounds
            .iter()
            .filter(|inbound| inbound.listen_port != 0)
            .map(|inbound| inbound.listen_port)
            .collect();
        Ok(Self {
            rules,
            outbounds,
            default_outbound,
            dns,
            rule_sets,
            default_resolver,
            inbound_ports,
        })
    }

    pub fn dns(&self) -> Arc<DnsService> {
        self.dns.clone()
    }

    pub fn default_outbound(&self) -> &Arc<Outbound> {
        &self.default_outbound
    }

    /// 为某个出站构造域名解析器（出站自带 `domain_resolver` 优先）。
    pub fn resolver_for(&self, outbound: &Outbound) -> Resolver {
        let server = outbound
            .domain_resolver()
            .map(str::to_string)
            .or_else(|| self.default_resolver.clone());
        self.dns.resolver_with(server)
    }

    /// 入站 IP → fake-ip/reverse_mapping 反查，必要时把 destination 换成域名。
    pub fn translate_destination(&self, meta: &mut ConnMeta) {
        let Endpoint::Ip(address) = meta.destination.clone() else {
            return;
        };
        if let Some(domain) = self.dns.fakeip_domain(address.ip()) {
            log::debug(&format!(
                "found fakeip domain: {domain} ({}:{})",
                address.ip(),
                address.port()
            ));
            meta.origin_destination = Some(address);
            meta.destination = Endpoint::Domain(domain.clone(), address.port());
            meta.sniffed_domain = Some(domain);
            return;
        }
        if meta.sniffed_domain.is_none() {
            if let Some(domain) = self.dns.reverse_lookup(address.ip()) {
                log::debug(&format!(
                    "found reserve mapped domain: {domain} ({})",
                    address.ip()
                ));
                meta.sniffed_domain = Some(domain);
            }
        }
    }

    /// 依次匹配路由规则，返回决策。
    ///
    /// `sniff` 动作在 M3 只表示「继续匹配」；M4 会在匹配过程中真正执行嗅探。
    pub fn decide(&self, meta: &ConnMeta) -> RouteDecision {
        for rule in &self.rules {
            if !rule.matches(meta, &self.rule_sets) {
                continue;
            }
            match &rule.action {
                CompiledAction::Route(tag) => {
                    let outbound = self
                        .outbounds
                        .get(tag)
                        .expect("validated outbound reference")
                        .clone();
                    log::debug(&format!(
                        "route rule[{}] -> outbound \"{tag}\" for {} {} -> {}",
                        rule.index,
                        meta.network.as_str(),
                        meta.source,
                        meta.destination
                    ));
                    return RouteDecision::Route(outbound);
                }
                CompiledAction::HijackDns => {
                    log::debug(&format!(
                        "route rule[{}] -> hijack-dns for {} {}",
                        rule.index, meta.inbound, meta.source
                    ));
                    return RouteDecision::HijackDns;
                }
                CompiledAction::Sniff { .. } => {
                    log::debug(&format!(
                        "route rule[{}] -> sniff (not applicable for udp)",
                        rule.index
                    ));
                    continue;
                }
                CompiledAction::Reject => return RouteDecision::Reject,
            }
        }
        RouteDecision::Route(self.default_outbound.clone())
    }

    /// UDP 数据报的嗅探计划：按规则顺序找到第一个 `sniff` 动作，返回超时与
    /// 需要执行的嗅探器（当前仅支持 QUIC）。命中 route/reject/hijack-dns 时返回 None。
    pub fn packet_sniff_plan(&self, meta: &ConnMeta) -> Option<(Duration, Vec<Sniffer>)> {
        if meta.sniffed_protocol.is_some() {
            return None;
        }
        for rule in &self.rules {
            if !rule.matches(meta, &self.rule_sets) {
                continue;
            }
            match &rule.action {
                CompiledAction::Route(_) | CompiledAction::HijackDns | CompiledAction::Reject => {
                    return None;
                }
                CompiledAction::Sniff { timeout, sniffers } => {
                    let packet_sniffers: Vec<Sniffer> = sniffers
                        .iter()
                        .copied()
                        .filter(|sniffer| *sniffer == Sniffer::Quic)
                        .collect();
                    if packet_sniffers.is_empty() {
                        continue;
                    }
                    return Some((*timeout, packet_sniffers));
                }
            }
        }
        None
    }

    /// 地址是否属于 fake-ip 段（用于陈旧 fake-ip 的兜底覆盖判断）。
    pub fn is_fakeip_address(&self, address: std::net::IpAddr) -> bool {
        self.dns.is_fakeip_address(address)
    }

    /// 目标端口是不是本进程某个入站的监听端口。
    ///
    /// 命中时拒绝转发（fail closed）：允许转发会让流量绕回自己，形成自环
    /// （最多被连接上限挡住，但会白占连接/CPU，局域网扫描即可触发）。
    /// 代价是无法通过代理访问"远端主机恰好也用 7890/7893/1053 端口"的服务，
    /// 这在本项目的部署场景里可以接受。
    pub fn is_self_port(&self, port: u16) -> bool {
        self.inbound_ports.contains(&port)
    }

    /// TCP 连接的路由：在匹配过程中执行 `sniff` 动作。
    ///
    /// 返回路由决策 + 嗅探时读出的字节（调用方必须先消费它）。
    pub async fn decide_tcp(
        &self,
        meta: &mut ConnMeta,
        stream: &mut tokio::net::TcpStream,
    ) -> (RouteDecision, Vec<u8>) {
        let mut prefetched: Vec<u8> = Vec::new();
        for rule in &self.rules {
            if !rule.matches(meta, &self.rule_sets) {
                continue;
            }
            match &rule.action {
                CompiledAction::Route(tag) => {
                    let outbound = self
                        .outbounds
                        .get(tag)
                        .expect("validated outbound reference")
                        .clone();
                    log::debug(&format!(
                        "route rule[{}] -> outbound \"{tag}\" for tcp {} -> {}",
                        rule.index, meta.source, meta.destination
                    ));
                    return (RouteDecision::Route(outbound), prefetched);
                }
                CompiledAction::HijackDns => {
                    log::debug(&format!(
                        "route rule[{}] -> hijack-dns for {} {}",
                        rule.index, meta.inbound, meta.source
                    ));
                    return (RouteDecision::HijackDns, prefetched);
                }
                CompiledAction::Reject => return (RouteDecision::Reject, prefetched),
                CompiledAction::Sniff { timeout, sniffers } => {
                    if meta.sniffed_protocol.is_some() {
                        log::debug(&format!(
                            "route rule[{}] -> sniff skipped (already sniffed)",
                            rule.index
                        ));
                        continue;
                    }
                    if sniffers.is_empty() {
                        continue;
                    }
                    let port = meta.destination.port();
                    if sniff::should_skip(port) {
                        log::debug(&format!(
                            "route rule[{}] -> sniff skipped for server-first port {port}",
                            rule.index
                        ));
                        continue;
                    }
                    let stream_sniffers: Vec<Sniffer> = sniffers
                        .iter()
                        .copied()
                        .filter(|sniffer| *sniffer != Sniffer::Quic)
                        .collect();
                    if stream_sniffers.is_empty() {
                        continue;
                    }
                    let result = sniff::peek(stream, *timeout, &stream_sniffers).await;
                    if !prefetched.is_empty() {
                        // 理论上前面的 sniff 已经处理过；保守合并。
                        let mut merged = prefetched;
                        merged.extend_from_slice(&result.bytes);
                        prefetched = merged;
                    } else {
                        prefetched = result.bytes;
                    }
                    if let Some(sniffed) = result.sniffed {
                        log::debug(&format!(
                            "sniffed protocol={} domain={:?} for {} -> {}",
                            sniffed.protocol, sniffed.domain, meta.source, meta.destination
                        ));
                        meta.sniffed_protocol = Some(sniffed.protocol.to_string());
                        if let Some(domain) = sniffed.domain {
                            if !domain.is_empty() {
                                meta.sniffed_domain = Some(domain.to_ascii_lowercase());
                            }
                        }
                    }
                }
            }
        }
        (
            RouteDecision::Route(self.default_outbound.clone()),
            prefetched,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn router(config_json: serde_json::Value) -> Router {
        let config: Config = serde_json::from_value(config_json).unwrap();
        let rule_sets = Arc::new(RuleSetStore::default());
        let dns = Arc::new(DnsService::new(&config.dns, &config.route, rule_sets.clone()).unwrap());
        Router::new(&config, dns, rule_sets).unwrap()
    }

    fn base_config() -> serde_json::Value {
        serde_json::json!({
            "inbounds": [
                {"type": "tproxy", "tag": "tproxy-in", "listen_port": 7893},
                {"type": "direct", "tag": "dns-in", "listen_port": 1053}
            ],
            "outbounds": [
                {"type": "selector", "tag": "proxy", "outbounds": ["node"]},
                {"type": "hysteria2", "tag": "node", "server": "example.com", "server_port": 443,
                 "tls": {"enabled": true, "server_name": "example.com", "insecure": true, "alpn": "h3"}},
                {"type": "direct", "tag": "DIRECT"},
                {"type": "block", "tag": "REJECT"}
            ],
            "route": {
                "default_mark": 7894,
                "final": "DIRECT",
                "rules": [
                    {"inbound": ["dns-in"], "action": "hijack-dns"},
                    {"action": "sniff"},
                    {"domain_suffix": ["example.com"], "outbound": "REJECT"}
                ]
            }
        })
    }

    fn meta(inbound: &str, dest: &str, network: Network) -> ConnMeta {
        ConnMeta {
            inbound: inbound.to_string(),
            inbound_type: "tproxy".to_string(),
            source: "192.168.1.60:12345".parse().unwrap(),
            destination: dest.parse().map(Endpoint::Ip).unwrap(),
            origin_destination: None,
            network,
            sniffed_domain: None,
            sniffed_protocol: None,
        }
    }

    #[test]
    fn inbound_ports_are_rejected_as_self_loops() {
        let router = router(base_config());
        assert!(router.is_self_port(7893), "tproxy 监听端口应被判为自环");
        assert!(router.is_self_port(1053), "direct 监听端口应被判为自环");
        assert!(!router.is_self_port(8080));
        assert!(!router.is_self_port(443));
    }

    #[test]
    fn hijack_dns_matches_inbound() {
        let router = router(base_config());
        let decision = router.decide(&meta("dns-in", "8.8.8.8:53", Network::Udp));
        assert!(matches!(decision, RouteDecision::HijackDns));
    }

    #[test]
    fn default_route_applies_to_tproxy() {
        let router = router(base_config());
        match router.decide(&meta("tproxy-in", "1.1.1.1:443", Network::Tcp)) {
            RouteDecision::Route(outbound) => assert_eq!(outbound.tag(), "DIRECT"),
            _ => panic!("expected route decision"),
        }
    }

    #[test]
    fn domain_rule_matches_sniffed_domain() {
        let router = router(base_config());
        let mut meta = meta("tproxy-in", "1.1.1.1:443", Network::Tcp);
        meta.sniffed_domain = Some("www.example.com".to_string());
        match router.decide(&meta) {
            RouteDecision::Route(outbound) => assert_eq!(outbound.tag(), "REJECT"),
            _ => panic!("expected reject route"),
        }
    }

    #[test]
    fn ip_cidr_rule_matches() {
        let mut config = base_config();
        config["route"]["rules"] = serde_json::json!([
            {"ip_cidr": ["10.0.0.0/8"], "outbound": "REJECT"}
        ]);
        let router = router(config);
        match router.decide(&meta("tproxy-in", "10.1.2.3:80", Network::Tcp)) {
            RouteDecision::Route(outbound) => assert_eq!(outbound.tag(), "REJECT"),
            _ => panic!("expected route decision"),
        }
        match router.decide(&meta("tproxy-in", "11.1.2.3:80", Network::Tcp)) {
            RouteDecision::Route(outbound) => assert_eq!(outbound.tag(), "DIRECT"),
            _ => panic!("expected route decision"),
        }
    }

    #[test]
    fn fakeip_destination_is_translated_to_domain() {
        let mut config = base_config();
        config["dns"] = serde_json::json!({
            "servers": [
                {"tag": "fake", "type": "fakeip", "inet4_range": "28.0.0.0/8"},
                {"tag": "direct", "type": "udp", "server": "223.5.5.5", "server_port": 53}
            ],
            "rules": [{"query_type": ["A"], "server": "fake"}],
            "final": "direct",
            "strategy": "ipv4_only"
        });
        let router = router(config);
        // 先通过 DNS 查询分配 fake IP
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let payload = crate::dns::wire::build_query(1, "google.com", crate::dns::wire::TYPE_A);
            let response = router
                .dns()
                .handle_query(&payload, &DnsQueryContext::default())
                .await;
            let addresses = crate::dns::wire::extract_addresses(&response);
            assert_eq!(addresses.len(), 1);
            let fake = addresses[0].0;
            let mut meta = meta("tproxy-in", &format!("{fake}:443"), Network::Tcp);
            router.translate_destination(&mut meta);
            assert_eq!(
                meta.destination,
                Endpoint::Domain("google.com".to_string(), 443)
            );
            assert!(meta.origin_destination.is_some());
        });
    }
}
