//! 配置校验（`check` 命令，也是 `run` 启动前的门禁）。
//!
//! 只校验本内核支持的子集；遇到不支持的字段类型时给出明确报错，
//! 方便管理器的「自定义配置校验失败 → 回退基础配置」逻辑定位文件。

use std::collections::{HashMap, HashSet};

use anyhow::{bail, Context, Result};

use crate::config::Config;

const SUPPORTED_INBOUNDS: &[&str] = &["tproxy", "direct", "mixed"];
const SUPPORTED_OUTBOUNDS: &[&str] = &["hysteria2", "direct", "block", "selector"];
const SUPPORTED_DNS_SERVERS: &[&str] = &["udp", "tcp", "tls", "https", "hosts", "fakeip"];

pub fn validate(config: &Config) -> Result<()> {
    validate_log(config)?;
    validate_inbounds(config)?;
    let outbound_tags = validate_outbounds(config)?;
    validate_route(config, &outbound_tags)?;
    validate_dns(config)?;
    Ok(())
}

fn validate_log(config: &Config) -> Result<()> {
    match config.log.level.trim().to_ascii_lowercase().as_str() {
        "" | "trace" | "debug" | "info" | "warn" | "warning" | "error" | "fatal" => Ok(()),
        other => bail!("log level \"{other}\" is not supported"),
    }
}

fn validate_inbounds(config: &Config) -> Result<()> {
    if config.inbounds.is_empty() {
        bail!("missing inbounds");
    }
    // (协议, 监听地址, 端口) 冲突检测；tproxy 的 tcp/udp 共用端口是正常的。
    let mut listeners: HashMap<(String, u16, String), String> = HashMap::new();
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
        let listen = inbound.listen_ip()?;
        if listen.is_ipv6() && !listen.is_unspecified() {
            bail!(
                "inbound \"{}\" listens on {}: this kernel is IPv4-only",
                inbound.tag,
                inbound.listen
            );
        }
        if listen.is_ipv6() {
            bail!(
                "inbound \"{}\" listens on \"::\": this kernel is IPv4-only, use \"0.0.0.0\"",
                inbound.tag
            );
        }
        if !inbound.network.is_empty()
            && inbound
                .network
                .0
                .iter()
                .any(|item| item != "tcp" && item != "udp")
        {
            bail!(
                "inbound \"{}\" network must be tcp/udp, got {:?}",
                inbound.tag,
                inbound.network.0
            );
        }
        // direct / mixed 只有 TCP 时不需要 UDP 冲突判断；统一按网络区分。
        let networks: Vec<&str> = if inbound.network.is_empty() {
            vec!["tcp", "udp"]
        } else {
            inbound.network.0.iter().map(String::as_str).collect()
        };
        for network in networks {
            let key = (
                network.to_string(),
                inbound.listen_port,
                inbound.listen.clone(),
            );
            if let Some(previous) = listeners.insert(key.clone(), inbound.tag.clone()) {
                bail!(
                    "inbound \"{}\" conflicts with \"{previous}\" on {}:{}",
                    inbound.tag,
                    listeners
                        .iter()
                        .find(|(k, _)| **k == key)
                        .map(|(k, _)| if k.2.is_empty() {
                            "0.0.0.0"
                        } else {
                            k.2.as_str()
                        })
                        .unwrap_or("0.0.0.0"),
                    inbound.listen_port
                );
            }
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
        match outbound.kind.as_str() {
            "selector" => {
                if outbound.outbounds.is_empty() {
                    bail!("selector \"{}\" requires outbounds", outbound.tag);
                }
                for member in &outbound.outbounds {
                    if !tags.contains(member)
                        && !config
                            .outbounds
                            .iter()
                            .any(|candidate| &candidate.tag == member)
                    {
                        bail!(
                            "selector \"{}\" references unknown outbound \"{member}\"",
                            outbound.tag
                        );
                    }
                }
            }
            "hysteria2" => {
                if outbound.server.is_empty() {
                    bail!("outbound \"{}\" server is required", outbound.tag);
                }
                if outbound.server_port == 0 {
                    bail!("outbound \"{}\" server_port is required", outbound.tag);
                }
                if !outbound.tls.enabled {
                    bail!(
                        "outbound \"{}\" hysteria2 requires tls.enabled",
                        outbound.tag
                    );
                }
            }
            _ => {}
        }
    }
    // selector 允许引用后面定义的出站，上面已按全量列表校验过。
    for outbound in &config.outbounds {
        if outbound.kind == "selector" {
            for member in &outbound.outbounds {
                if !tags.contains(member) {
                    bail!(
                        "selector \"{}\" references unknown outbound \"{member}\"",
                        outbound.tag
                    );
                }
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
    if !config.route.route_final.is_empty() && !outbound_tags.contains(&config.route.route_final) {
        bail!(
            "route final references unknown outbound \"{}\"",
            config.route.route_final
        );
    }
    for (index, rule) in config.route.rules.iter().enumerate() {
        let action = rule.action.trim();
        match action {
            "" | "route" => {
                if rule.outbound.is_empty() {
                    bail!("route rule[{index}] requires outbound");
                }
                if !outbound_tags.contains(&rule.outbound) {
                    bail!(
                        "route rule[{index}] references unknown outbound \"{}\"",
                        rule.outbound
                    );
                }
            }
            "hijack-dns" | "reject" => {}
            "sniff" => {
                for name in &rule.sniffer.0 {
                    let known = crate::sniff::Sniffer::parse(name).is_some()
                        || matches!(
                            name.as_str(),
                            "quic" | "dns" | "stun" | "bittorrent" | "dtls" | "ssh" | "rdp" | "ntp"
                        );
                    if !known {
                        bail!("route rule[{index}] unknown sniffer \"{name}\"");
                    }
                }
            }
            other => {
                bail!("route rule[{index}] action \"{other}\" is not supported by this kernel")
            }
        }
        for tag in &rule.rule_set.0 {
            if !rule_set_tags.contains(tag.as_str()) {
                bail!("route rule[{index}] references unknown rule_set \"{tag}\"");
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
                if set.format != "binary" {
                    bail!(
                        "rule_set \"{}\" format \"{}\" is not supported (only local binary .srs)",
                        set.tag,
                        set.format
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
    if config.dns.servers.is_empty()
        && config.dns.rules.is_empty()
        && config.dns.dns_final.is_empty()
    {
        return Ok(());
    }
    let mut kinds_by_tag: HashMap<&str, &str> = HashMap::new();
    for server in &config.dns.servers {
        if server.tag.is_empty() {
            bail!("dns server tag is required");
        }
        if !SUPPORTED_DNS_SERVERS.contains(&server.kind.as_str()) {
            bail!(
                "dns server \"{}\" type \"{}\" is not supported by this kernel (DNS runs over udp only)",
                server.tag,
                server.kind
            );
        }
        if kinds_by_tag.insert(&server.tag, &server.kind).is_some() {
            bail!("duplicate dns server tag \"{}\"", server.tag);
        }
        match server.kind.as_str() {
            "udp" => {
                if server.server.is_empty() {
                    bail!("dns server \"{}\" server is required", server.tag);
                }
                if server.server_port == 0 {
                    bail!("dns server \"{}\" server_port is required", server.tag);
                }
                if server.server.parse::<std::net::IpAddr>().is_err() {
                    bail!(
                        "dns server \"{}\" server \"{}\" must be an IP address (udp upstream)",
                        server.tag,
                        server.server
                    );
                }
            }
            "tcp" | "tls" | "https" => {
                if server.server.is_empty() {
                    bail!("dns server \"{}\" server is required", server.tag);
                }
                if server.kind == "https" {
                    // DoH 默认路径 /dns-query，path 可选。
                }
            }
            "fakeip" => {
                if server.inet4_range.is_empty() {
                    bail!(
                        "dns server \"{}\" type fakeip requires inet4_range",
                        server.tag
                    );
                }
                let (address, prefix) = server.inet4_range.split_once('/').ok_or_else(|| {
                    anyhow::anyhow!("invalid inet4_range \"{}\"", server.inet4_range)
                })?;
                if address.parse::<std::net::Ipv4Addr>().is_err() || prefix.parse::<u8>().is_err() {
                    bail!(
                        "dns server \"{}\" invalid inet4_range \"{}\"",
                        server.tag,
                        server.inet4_range
                    );
                }
            }
            "hosts" if server.path.is_empty() && server.predefined.is_empty() => {
                bail!(
                    "dns server \"{}\" type hosts requires path or predefined",
                    server.tag
                );
            }
            "hosts" => {}
            _ => {}
        }
    }
    for (index, rule) in config.dns.rules.iter().enumerate() {
        match rule.action.as_str() {
            "" | "route" => {
                if rule.server.is_empty() {
                    bail!("dns rule[{index}] action route requires server");
                }
                if !kinds_by_tag.contains_key(rule.server.as_str()) {
                    bail!(
                        "dns rule[{index}] references unknown server \"{}\"",
                        rule.server
                    );
                }
            }
            "reject" => {}
            "route-options" => match rule.strategy.as_str() {
                "" | "prefer_ipv4" | "ipv4_only" => {}
                other => {
                    bail!("dns rule[{index}] strategy \"{other}\" is not supported (IPv4-only)")
                }
            },
            other => bail!("dns rule[{index}] action \"{other}\" is not supported"),
        }
        for cidr in &rule.ip_cidr.0 {
            crate::cidr::Cidr::parse(cidr)
                .with_context(|| format!("dns rule[{index}] invalid ip_cidr \"{cidr}\""))?;
        }
        for query_type in &rule.query_type.0 {
            crate::dns::rules::parse_query_type(query_type)
                .with_context(|| format!("dns rule[{index}] invalid query_type"))?;
        }
        for tag in &rule.rule_set.0 {
            if !config.route.rule_set.iter().any(|set| &set.tag == tag) {
                bail!("dns rule[{index}] references unknown rule_set \"{tag}\"");
            }
        }
    }
    if !config.dns.dns_final.is_empty() && !kinds_by_tag.contains_key(config.dns.dns_final.as_str())
    {
        bail!(
            "dns final references unknown server \"{}\"",
            config.dns.dns_final
        );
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
                {"type": "hysteria2", "tag": "node", "server": "example.com", "server_port": 443,
                 "tls": {"enabled": true, "server_name": "example.com", "insecure": true, "alpn": "h3"}},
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

    #[test]
    fn accepts_https_dns_server() {
        let mut config = minimal();
        config.dns.servers[0].kind = "https".to_string();
        config.dns.servers[0].server = "583320.alidns.com".to_string();
        config.dns.servers[0].server_port = 443;
        validate(&config).unwrap();
    }

    #[test]
    fn rejects_unsupported_dns_server() {
        let mut config = minimal();
        config.dns.servers[0].kind = "quic".to_string();
        let err = validate(&config).unwrap_err().to_string();
        assert!(err.contains("not supported"), "{err}");
    }

    #[test]
    fn rejects_remote_rule_set() {
        let mut config = minimal();
        config.route.rule_set.push(serde_json::from_value(serde_json::json!({
            "tag": "cn", "type": "remote", "format": "binary", "url": "https://example.com/cn.srs"
        })).unwrap());
        let err = validate(&config).unwrap_err().to_string();
        assert!(err.contains("use local"), "{err}");
    }

    #[test]
    fn duplicate_listen_is_rejected() {
        let mut config = minimal();
        config.inbounds.push(
            serde_json::from_value(serde_json::json!({
                "type": "mixed", "tag": "mixed-in", "listen": "0.0.0.0", "listen_port": 7893
            }))
            .unwrap(),
        );
        let err = validate(&config).unwrap_err().to_string();
        assert!(err.contains("conflicts"), "{err}");
    }

    #[test]
    fn tproxy_tcp_udp_same_port_is_ok() {
        let mut config = minimal();
        config.inbounds[0].network = crate::config::ListOrString(vec!["tcp".into(), "udp".into()]);
        validate(&config).unwrap();
    }
}
