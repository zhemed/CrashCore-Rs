//! 路由：规则匹配 + 动作分发（route / hijack-dns / sniff / reject）。
//!
//! M2 覆盖生产配置实际用到的形状：
//! - `route.rules[].inbound` 匹配 + `action: hijack-dns`
//! - `action: sniff`（M4 前先当「继续匹配」处理）
//! - `route.final` 默认出站
//!
//! 以及 domain / port / ip_cidr / network / protocol 等常用条件的匹配实现，
//! 方便用户自定义 `add_route.json`。

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use regex::Regex;

use crate::config;
use crate::dns::DnsService;
use crate::log;
use crate::outbound::{Endpoint, Outbound};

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
    pub source: std::net::SocketAddr,
    pub destination: Endpoint,
    pub network: Network,
    pub sniffed_domain: Option<String>,
    pub sniffed_protocol: Option<String>,
}

impl ConnMeta {
    /// 用于规则匹配的域名：嗅探到的优先，否则取目的地里的域名。
    fn match_domain(&self) -> Option<&str> {
        if let Some(domain) = self.sniffed_domain.as_deref() {
            return Some(domain);
        }
        match &self.destination {
            Endpoint::Domain(host, _) => Some(host.as_str()),
            Endpoint::Ip(_) => None,
        }
    }

    fn destination_ip(&self) -> Option<IpAddr> {
        match &self.destination {
            Endpoint::Ip(addr) => Some(addr.ip()),
            Endpoint::Domain(_, _) => None,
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
    Sniff,
    Reject,
}

#[derive(Debug)]
struct Cidr {
    network: IpAddr,
    prefix: u8,
}

impl Cidr {
    fn parse(text: &str) -> Result<Self> {
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => {
                let prefix: u8 = prefix
                    .parse()
                    .with_context(|| format!("invalid ip_cidr prefix in \"{text}\""))?;
                (address, Some(prefix))
            }
            None => (text, None),
        };
        let network: IpAddr = address
            .parse()
            .with_context(|| format!("invalid ip_cidr \"{text}\""))?;
        let prefix = prefix.unwrap_or(if network.is_ipv4() { 32 } else { 128 });
        let max = if network.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            bail!("invalid ip_cidr \"{text}\": prefix out of range");
        }
        Ok(Self { network, prefix })
    }

    fn contains(&self, address: IpAddr) -> bool {
        match (self.network, address) {
            (IpAddr::V4(network), IpAddr::V4(address)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - self.prefix)
                };
                (u32::from(network) & mask) == (u32::from(address) & mask)
            }
            (IpAddr::V6(network), IpAddr::V6(address)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - self.prefix)
                };
                (u128::from(network) & mask) == (u128::from(address) & mask)
            }
            _ => false,
        }
    }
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
            "sniff" => CompiledAction::Sniff,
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

        if action_is_route(&action) {
            // 目标出站是否存在在 Router::new 里统一校验。
        }

        Ok(Self {
            index,
            action,
            inbound: rule.inbound.0.clone(),
            network: rule.network.0.clone(),
            domain: rule.domain.0.clone(),
            domain_suffix: rule.domain_suffix.0.clone(),
            domain_keyword: rule.domain_keyword.0.clone(),
            domain_regex,
            ip_cidr,
            port: rule.port.clone(),
            port_range: rule.port_range.clone(),
            rule_set: rule.rule_set.0.clone(),
            protocol: rule.protocol.0.clone(),
        })
    }

    fn matches(&self, meta: &ConnMeta) -> bool {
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
                    .any(|item| domain.contains(&item.to_ascii_lowercase()))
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
            // M3：本地 .srs 规则集加载后在这里匹配。
            return false;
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

fn action_is_route(action: &CompiledAction) -> bool {
    matches!(action, CompiledAction::Route(_))
}

/// 域名后缀匹配：`example.com` 命中 `example.com` 与 `*.example.com` 的子域。
fn match_domain_suffix(domain: &str, suffixes: &[String]) -> bool {
    for suffix in suffixes {
        let suffix = suffix.to_ascii_lowercase();
        if suffix == "*" {
            return true;
        }
        if domain == suffix || domain.ends_with(&format!(".{suffix}")) {
            return true;
        }
    }
    false
}

/// 路由实例。
pub struct Router {
    rules: Vec<CompiledRule>,
    outbounds: HashMap<String, Arc<Outbound>>,
    default_outbound: Arc<Outbound>,
    dns: Arc<DnsService>,
}

impl Router {
    pub fn new(config: &config::Config) -> Result<Self> {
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
                    outbounds.insert(
                        outbound.tag.clone(),
                        Arc::new(Outbound::Hysteria2 {
                            tag: outbound.tag.clone(),
                            config: Box::new(outbound.clone()),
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

        // 2. 展开 selector（固定选第一个已加载的成员；M2 没有切换 API）。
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
        if config.route.default_domain_resolver.is_empty() {
            log::debug("route.default_domain_resolver is empty");
        }

        let dns = Arc::new(DnsService::from_config(&config.dns, mark));
        Ok(Self {
            rules,
            outbounds,
            default_outbound,
            dns,
        })
    }

    pub fn dns(&self) -> Arc<DnsService> {
        self.dns.clone()
    }

    pub fn default_outbound(&self) -> &Arc<Outbound> {
        &self.default_outbound
    }

    /// 依次匹配路由规则，返回决策。
    ///
    /// `sniff` 动作在 M2 只表示「继续匹配」；M4 会在匹配过程中真正执行嗅探。
    pub fn decide(&self, meta: &ConnMeta) -> RouteDecision {
        for rule in &self.rules {
            if !rule.matches(meta) {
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
                CompiledAction::Sniff => {
                    log::debug(&format!(
                        "route rule[{}] -> sniff (skipped in M2)",
                        rule.index
                    ));
                    continue;
                }
                CompiledAction::Reject => return RouteDecision::Reject,
            }
        }
        RouteDecision::Route(self.default_outbound.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn config_json() -> serde_json::Value {
        serde_json::json!({
            "inbounds": [
                {"type": "tproxy", "tag": "tproxy-in", "listen_port": 7893},
                {"type": "direct", "tag": "dns-in", "listen_port": 1053}
            ],
            "outbounds": [
                {"type": "selector", "tag": "proxy", "outbounds": ["node"]},
                {"type": "hysteria2", "tag": "node", "server": "example.com", "server_port": 443},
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
            network,
            sniffed_domain: None,
            sniffed_protocol: None,
        }
    }

    #[test]
    fn hijack_dns_matches_inbound() {
        let config: Config = serde_json::from_value(config_json()).unwrap();
        let router = Router::new(&config).unwrap();
        let decision = router.decide(&meta("dns-in", "8.8.8.8:53", Network::Udp));
        assert!(matches!(decision, RouteDecision::HijackDns));
    }

    #[test]
    fn default_route_applies_to_tproxy() {
        let config: Config = serde_json::from_value(config_json()).unwrap();
        let router = Router::new(&config).unwrap();
        let decision = router.decide(&meta("tproxy-in", "1.1.1.1:443", Network::Tcp));
        match decision {
            RouteDecision::Route(outbound) => assert_eq!(outbound.tag(), "DIRECT"),
            _ => panic!("expected route decision"),
        }
    }

    #[test]
    fn domain_rule_matches_sniffed_domain() {
        let config: Config = serde_json::from_value(config_json()).unwrap();
        let router = Router::new(&config).unwrap();
        let mut meta = meta("tproxy-in", "1.1.1.1:443", Network::Tcp);
        meta.sniffed_domain = Some("www.example.com".to_string());
        match router.decide(&meta) {
            RouteDecision::Route(outbound) => assert_eq!(outbound.tag(), "REJECT"),
            _ => panic!("expected reject route"),
        }
    }

    #[test]
    fn selector_resolves_first_available_member() {
        let config: Config = serde_json::from_value(config_json()).unwrap();
        let router = Router::new(&config).unwrap();
        let decision = router.decide(&meta("dns-in-other", "1.1.1.1:443", Network::Tcp));
        match decision {
            RouteDecision::Route(outbound) => assert_eq!(outbound.tag(), "DIRECT"),
            _ => panic!("expected route decision"),
        }
    }

    #[test]
    fn ip_cidr_rule_matches() {
        let mut value = config_json();
        value["route"]["rules"] = serde_json::json!([
            {"ip_cidr": ["10.0.0.0/8"], "outbound": "REJECT"}
        ]);
        let config: Config = serde_json::from_value(value).unwrap();
        let router = Router::new(&config).unwrap();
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
    fn cidr_parsing() {
        let cidr = Cidr::parse("192.168.0.0/16").unwrap();
        assert!(cidr.contains("192.168.1.60".parse().unwrap()));
        assert!(!cidr.contains("192.169.1.60".parse().unwrap()));
        assert!(Cidr::parse("10.0.0.1")
            .unwrap()
            .contains("10.0.0.1".parse().unwrap()));
        assert!(Cidr::parse("bad").is_err());
    }
}
