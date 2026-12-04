//! DNS 规则编译与匹配。

use std::net::IpAddr;
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use regex::Regex;

use crate::cidr::CidrSet;
use crate::config;
use crate::ruleset::RuleSetStore;

/// 域名策略（IPv4-only 内核只支持前三个）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Strategy {
    #[default]
    AsIs,
    PreferIPv4,
    IPv4Only,
    /// 兼容解析，但运行期会被当作 AsIs（IPv4-only 内核不支持 IPv6 优先）。
    UnsupportedIPv6,
}

impl Strategy {
    pub fn parse(text: &str) -> Result<Self> {
        match text {
            "" => Ok(Strategy::AsIs),
            "prefer_ipv4" => Ok(Strategy::PreferIPv4),
            "ipv4_only" => Ok(Strategy::IPv4Only),
            "prefer_ipv6" | "ipv6_only" => Ok(Strategy::UnsupportedIPv6),
            other => bail!("dns strategy \"{other}\" is not supported"),
        }
    }
}

#[derive(Debug)]
pub enum DnsAction {
    /// 路由到指定 DNS 服务器，可带策略/TTL/缓存覆盖（sing-box 的 route action 选项）。
    Server {
        server: String,
        strategy: Option<Strategy>,
        rewrite_ttl: Option<u32>,
        disable_cache: bool,
    },
    Reject,
    RouteOptions {
        strategy: Option<Strategy>,
        rewrite_ttl: Option<u32>,
        disable_cache: bool,
    },
}

#[derive(Debug)]
pub struct DnsRule {
    pub index: usize,
    pub inbound: Vec<String>,
    pub domain: Vec<String>,
    pub domain_suffix: Vec<String>,
    pub domain_keyword: Vec<String>,
    pub domain_regex: Vec<Regex>,
    pub rule_set: Vec<String>,
    pub query_type: Vec<u16>,
    pub ip_accept_any: bool,
    pub ip_cidr: CidrSet,
    pub action: DnsAction,
    /// 引用的规则集里是否有 IP CIDR（决定是否属于「地址限制」规则）。
    address_limit_from_rule_set: bool,
}

impl DnsRule {
    pub fn compile(index: usize, rule: &config::DnsRule, rule_sets: &RuleSetStore) -> Result<Self> {
        let action = match rule.action.as_str() {
            "" | "route" => {
                if rule.server.is_empty() {
                    bail!("dns rule[{index}] action route requires server");
                }
                DnsAction::Server {
                    server: rule.server.clone(),
                    strategy: Some(
                        Strategy::parse(&rule.strategy)
                            .map_err(|err| anyhow::anyhow!("dns rule[{index}]: {err}"))?,
                    )
                    .filter(|strategy| *strategy != Strategy::AsIs),
                    rewrite_ttl: rule.rewrite_ttl,
                    disable_cache: rule.disable_cache,
                }
            }
            "reject" => DnsAction::Reject,
            "route-options" => DnsAction::RouteOptions {
                strategy: Some(
                    Strategy::parse(&rule.strategy)
                        .map_err(|err| anyhow::anyhow!("dns rule[{index}]: {err}"))?,
                )
                .filter(|strategy| *strategy != Strategy::AsIs),
                rewrite_ttl: rule.rewrite_ttl,
                disable_cache: rule.disable_cache,
            },
            other => bail!("dns rule[{index}] action \"{other}\" is not supported"),
        };

        let mut domain_regex = Vec::new();
        for pattern in &rule.domain_regex.0 {
            domain_regex.push(Regex::new(pattern).with_context(|| {
                format!("dns rule[{index}] invalid domain_regex \"{pattern}\"")
            })?);
        }

        let mut address_limit_from_rule_set = false;
        for tag in &rule.rule_set.0 {
            match rule_sets.get(tag) {
                Some(set) => address_limit_from_rule_set |= set.has_ip_cidr(),
                None => bail!("dns rule[{index}] references unknown rule_set \"{tag}\""),
            }
        }

        let mut query_type = Vec::new();
        for text in &rule.query_type.0 {
            query_type.push(
                parse_query_type(text)
                    .with_context(|| format!("dns rule[{index}] invalid query_type \"{text}\""))?,
            );
        }

        let ip_cidr = CidrSet::parse_all(&rule.ip_cidr.0)
            .with_context(|| format!("dns rule[{index}] invalid ip_cidr"))?;

        Ok(Self {
            index,
            inbound: rule.inbound.0.clone(),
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
            rule_set: rule.rule_set.0.clone(),
            query_type,
            ip_accept_any: rule.ip_accept_any,
            ip_cidr,
            action,
            address_limit_from_rule_set,
        })
    }

    /// 该规则是否只能在「地址查询」上生效（带 IP 条件）。
    pub fn address_limited(&self) -> bool {
        self.ip_accept_any || !self.ip_cidr.is_empty() || self.address_limit_from_rule_set
    }

    fn domain_conditions_match(&self, domain: &str, rule_sets: &RuleSetStore) -> bool {
        if !self.domain.is_empty()
            && !self
                .domain
                .iter()
                .any(|item| item.eq_ignore_ascii_case(domain))
        {
            return false;
        }
        if !self.domain_suffix.is_empty()
            && !self
                .domain_suffix
                .iter()
                .any(|suffix| domain_suffix_match(domain, suffix))
        {
            return false;
        }
        if !self.domain_keyword.is_empty()
            && !self
                .domain_keyword
                .iter()
                .any(|keyword| domain.contains(keyword.as_str()))
        {
            return false;
        }
        if !self.domain_regex.is_empty()
            && !self.domain_regex.iter().any(|regex| regex.is_match(domain))
        {
            return false;
        }
        if !self.rule_set.is_empty()
            && !self.rule_set.iter().any(|tag| {
                rule_sets
                    .get(tag)
                    .map(|set| set.match_domain(domain))
                    .unwrap_or(false)
            })
        {
            return false;
        }
        true
    }

    /// 初次匹配：只做「非地址条件」（与 sing-box 忽略 destination ip_cidr 的行为一致）。
    pub fn matches(
        &self,
        domain: &str,
        qtype: u16,
        inbound: &str,
        rule_sets: &RuleSetStore,
    ) -> bool {
        if !self.inbound.is_empty() && !self.inbound.iter().any(|item| item == inbound) {
            return false;
        }
        if !self.query_type.is_empty() && !self.query_type.contains(&qtype) {
            return false;
        }
        self.domain_conditions_match(domain, rule_sets)
    }

    /// 地址限制检查（用于「这个上游给的结果不满足 ip 条件，换下一条规则」）。
    pub fn address_limit_matches(
        &self,
        domain: &str,
        addresses: &[IpAddr],
        rule_sets: &RuleSetStore,
    ) -> bool {
        if !self.domain_conditions_match(domain, rule_sets) {
            return false;
        }
        if self.ip_accept_any && addresses.is_empty() {
            return false;
        }
        if !self.ip_cidr.is_empty()
            && !addresses
                .iter()
                .any(|address| self.ip_cidr.contains(*address))
        {
            return false;
        }
        if self.address_limit_from_rule_set
            && !self.rule_set.iter().any(|tag| match rule_sets.get(tag) {
                Some(set) => set.match_addresses(Some(domain), addresses),
                None => false,
            })
        {
            return false;
        }
        true
    }
}

/// 域名后缀匹配：`example.com` 命中 `example.com` 与 `*.example.com`。
///
/// 零分配（域名小写化由调用方保证，比较用 ASCII 忽略大小写）；
/// 旧实现每个后缀都 `to_ascii_lowercase` + `format!`，一次未命中的查询会放大成上百次分配。
pub fn domain_suffix_match(domain: &str, suffix: &str) -> bool {
    let domain = domain.as_bytes();
    let suffix = suffix.as_bytes();
    if suffix.is_empty() || domain.len() < suffix.len() {
        return false;
    }
    let start = domain.len() - suffix.len();
    if !domain[start..].eq_ignore_ascii_case(suffix) {
        return false;
    }
    domain.len() == suffix.len() || domain[start - 1] == b'.'
}

pub fn parse_query_type(text: &str) -> Result<u16> {
    let upper = text.to_ascii_uppercase();
    let value = match upper.as_str() {
        "A" => 1,
        "NS" => 2,
        "CNAME" => 5,
        "SOA" => 6,
        "PTR" => 12,
        "MX" => 15,
        "TXT" => 16,
        "AAAA" => 28,
        "SRV" => 33,
        "NAPTR" => 35,
        "CERT" => 37,
        "DNAME" => 39,
        "OPT" => 41,
        "DS" => 43,
        "RRSIG" => 46,
        "NSEC" => 47,
        "DNSKEY" => 48,
        "SVCB" => 64,
        "HTTPS" => 65,
        "ANY" => 255,
        other => bail!("unsupported query type \"{other}\""),
    };
    Ok(value)
}

/// 编译全部 DNS 规则（顺序即匹配顺序）。
pub fn compile_all(rules: &[config::DnsRule], rule_sets: &RuleSetStore) -> Result<Vec<DnsRule>> {
    let mut compiled = Vec::with_capacity(rules.len());
    for (index, rule) in rules.iter().enumerate() {
        compiled.push(DnsRule::compile(index, rule, rule_sets)?);
    }
    Ok(compiled)
}

/// 共享的规则集存储句柄。
pub type SharedRuleSets = Arc<RuleSetStore>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suffix_matching() {
        assert!(domain_suffix_match("example.com", "example.com"));
        assert!(domain_suffix_match("www.example.com", "example.com"));
        assert!(!domain_suffix_match("badexample.com", "example.com"));
        assert!(!domain_suffix_match("example.com.evil", "example.com"));
    }

    #[test]
    fn query_type_parsing() {
        assert_eq!(parse_query_type("A").unwrap(), 1);
        assert_eq!(parse_query_type("aaaa").unwrap(), 28);
        assert_eq!(parse_query_type("HTTPS").unwrap(), 65);
        assert!(parse_query_type("NOPE").is_err());
    }
}
