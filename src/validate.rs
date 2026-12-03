//! 配置校验（`check` 命令）。
//!
//! 只校验本内核支持的子集；遇到不支持的字段类型时给出明确报错，
//! 方便管理器的「自定义配置校验失败 → 回退基础配置」逻辑定位文件。

use std::collections::{HashMap, HashSet};

use anyhow::{bail, Result};

use crate::config::Config;

const SUPPORTED_INBOUNDS: &[&str] = &["tproxy", "direct", "mixed", "socks", "http"];
const SUPPORTED_OUTBOUNDS: &[&str] = &["hysteria2", "direct", "block", "selector", "urltest"];
const SUPPORTED_DNS_SERVERS: &[&str] = &["udp", "hosts", "fakeip"];

pub fn validate(config: &Config) -> Result<()> {
    validate_inbounds(config)?;
    let outbound_tags = validate_outbounds(config)?;
    validate_route(config, &outbound_tags)?;
    validate_dns(config)?;
    Ok(())
}

fn validate_inbounds(config: &Config) -> Result<()> {
    if config.inbounds.is_empty() {
        bail!("missing inbounds");
    }
    let mut listen_ports: HashMap<(String, u16), String> = HashMap::new();
    for inbound in &config.inbounds {
        if inbound.kind.is_empty() {
            bail!("inbound type is required");
        }
        if !SUPPORTED_INBOUNDS.contains(&inbound.kind.as_str()) {
            bail!(
                "inbound type \"{}\" is not supported by this kernel",
                inbound.kind
            );
        }
        if inbound.tag.is_empty() {
            bail!("inbound tag is required");
        }
        if inbound.listen_port == 0 {
            bail!("inbound \"{}\" listen_port is required", inbound.tag);
        }
        let listen = if inbound.listen.is_empty() {
            "0.0.0.0".to_string()
        } else {
            inbound.listen.clone()
        };
        if listen.contains(':') {
            bail!(
                "inbound \"{}\" listens on \"{listen}\": this kernel is IPv4-only",
                inbound.tag
            );
        }
        let key = (listen, inbound.listen_port);
        if let Some(previous) = listen_ports.insert(key.clone(), inbound.tag.clone()) {
            bail!(
                "inbound \"{}\" conflicts with \"{previous}\" on {}:{}",
                inbound.tag,
                key.0,
                key.1
            );
        }
    }
    Ok(())
}

fn validate_outbounds(config: &Config) -> Result<HashSet<String>> {
    if config.outbounds.is_empty() {
        bail!("missing outbounds");
    }
    let mut tags: HashSet<String> = HashSet::new();
    for outbound in &config.outbounds {
        if outbound.kind.is_empty() {
            bail!("outbound type is required");
        }
        if outbound.tag.is_empty() {
            bail!("outbound tag is required");
        }
        if !SUPPORTED_OUTBOUNDS.contains(&outbound.kind.as_str()) {
            bail!(
                "outbound \"{}\" type \"{}\" is not supported by this kernel",
                outbound.tag,
                outbound.kind
            );
        }
        if !tags.insert(outbound.tag.clone()) {
            bail!("duplicate outbound tag \"{}\"", outbound.tag);
        }
    }
    for outbound in &config.outbounds {
        for member in &outbound.outbounds {
            if !tags.contains(member) {
                bail!(
                    "outbound \"{}\" references unknown outbound \"{member}\"",
                    outbound.tag
                );
            }
        }
    }
    Ok(tags)
}

fn validate_route(config: &Config, outbound_tags: &HashSet<String>) -> Result<()> {
    let rule_set_tags: HashSet<&str> = config
        .route
        .rule_set
        .iter()
        .map(|set| set.tag.as_str())
        .collect();
    if !config.route.route_final.is_empty() && !outbound_tags.contains(&config.route.route_final)
    {
        bail!(
            "route final references unknown outbound \"{}\"",
            config.route.route_final
        );
    }
    for rule in &config.route.rules {
        if !rule.outbound.is_empty() && !outbound_tags.contains(&rule.outbound) {
            bail!("route rule references unknown outbound \"{}\"", rule.outbound);
        }
        for tag in &rule.rule_set {
            if !rule_set_tags.contains(tag.as_str()) {
                bail!("route rule references unknown rule_set \"{tag}\"");
            }
        }
    }
    for set in &config.route.rule_set {
        if set.tag.is_empty() {
            bail!("rule_set tag is required");
        }
        match set.kind.as_str() {
            "local" => {
                if set.path.is_empty() {
                    bail!("rule_set \"{}\" type local requires path", set.tag);
                }
                if set.format == "binary" && !set.path.ends_with(".srs") {
                    bail!(
                        "rule_set \"{}\" format binary requires a .srs path, got \"{}\"",
                        set.tag,
                        set.path
                    );
                }
            }
            "remote" => bail!(
                "rule_set \"{}\" type remote is not supported by this kernel (use local)",
                set.tag
            ),
            other => bail!("rule_set \"{}\" type \"{other}\" is not supported", set.tag),
        }
    }
    Ok(())
}

fn validate_dns(config: &Config) -> Result<()> {
    if config.dns.servers.is_empty() && config.dns.rules.is_empty() && config.dns.dns_final.is_empty()
    {
        return Ok(());
    }
    let mut tags: HashSet<&str> = HashSet::new();
    for server in &config.dns.servers {
        if server.tag.is_empty() {
            bail!("dns server tag is required");
        }
        if !SUPPORTED_DNS_SERVERS.contains(&server.kind.as_str()) {
            bail!(
                "dns server \"{}\" type \"{}\" is not supported by this kernel",
                server.tag,
                server.kind
            );
        }
        if !tags.insert(server.tag.as_str()) {
            bail!("duplicate dns server tag \"{}\"", server.tag);
        }
    }
    for rule in &config.dns.rules {
        if !rule.server.is_empty() && !tags.contains(rule.server.as_str()) {
            bail!("dns rule references unknown server \"{}\"", rule.server);
        }
    }
    if !config.dns.dns_final.is_empty() && !tags.contains(config.dns.dns_final.as_str()) {
        bail!("dns final references unknown server \"{}\"", config.dns.dns_final);
    }
    match config.dns.strategy.as_str() {
        "" | "prefer_ipv4" | "ipv4_only" => {}
        other => bail!(
            "dns strategy \"{other}\" is not supported by this kernel (IPv4-only: prefer_ipv4/ipv4_only)"
        ),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal() -> Config {
        let value = serde_json::json!({
            "log": {"level": "info", "timestamp": true},
            "inbounds": [{"type": "tproxy", "tag": "tproxy-in", "listen": "0.0.0.0", "listen_port": 7893}],
            "outbounds": [
                {"type": "selector", "tag": "proxy", "outbounds": ["node"]},
                {"type": "hysteria2", "tag": "node", "server": "example.com", "server_port": 443},
                {"type": "direct", "tag": "DIRECT"}
            ],
            "route": {"final": "proxy"},
            "dns": {
                "servers": [
                    {"tag": "dns_direct", "type": "udp", "server": "223.5.5.5", "server_port": 53},
                    {"tag": "dns_fakeip", "type": "fakeip", "inet4_range": "28.0.0.0/8"}
                ],
                "rules": [{"query_type": ["A"], "server": "dns_fakeip"}],
                "final": "dns_direct",
                "strategy": "ipv4_only"
            }
        });
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn accepts_minimal_config() {
        validate(&minimal()).unwrap();
    }

    #[test]
    fn rejects_ipv6_listen() {
        let mut config = minimal();
        config.inbounds[0].listen = "::".to_string();
        let err = validate(&config).unwrap_err().to_string();
        assert!(err.contains("IPv4-only"), "{err}");
    }

    #[test]
    fn rejects_ipv6_dns_strategy() {
        let mut config = minimal();
        config.dns.strategy = "prefer_ipv6".to_string();
        let err = validate(&config).unwrap_err().to_string();
        assert!(err.contains("IPv4-only"), "{err}");
    }

    #[test]
    fn rejects_unknown_outbound_reference() {
        let mut config = minimal();
        config.outbounds[0].outbounds = vec!["missing".to_string()];
        let err = validate(&config).unwrap_err().to_string();
        assert!(err.contains("unknown outbound"), "{err}");
    }
}
