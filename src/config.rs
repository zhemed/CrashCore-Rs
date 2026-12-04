//! 配置加载与合并。
//!
//! 管理器（ShellCrash-Rs）启动内核时用 `-C <tmp>/jsons`，目录里是多个 JSON 片段：
//! 数组追加、对象递归合并、标量后者覆盖（与 sing-box 的多配置文件合并语义一致）。
//!
//! 这里只建模内核实际用到的字段；其余字段走 `#[serde(flatten)] extra` 宽容保留，
//! 保证用户自定义配置（`cust_*.json`）不会因为不认识字段而加载失败。

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Config {
    pub log: LogOptions,
    pub dns: DnsOptions,
    pub inbounds: Vec<Inbound>,
    pub outbounds: Vec<Outbound>,
    pub route: RouteOptions,
    pub certificate: CertificateOptions,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct LogOptions {
    pub level: String,
    pub timestamp: bool,
    pub output: String,
}

impl Default for LogOptions {
    fn default() -> Self {
        Self {
            level: "info".to_string(),
            timestamp: true,
            output: String::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct CertificateOptions {
    pub store: String,
}

// ---------------------------------------------------------------------------
// 通用字段类型
// ---------------------------------------------------------------------------

/// sing-box 的「字符串或字符串数组」字段，例如 `network` / `alpn` / `query_type`。
#[derive(Debug, Clone, Default)]
pub struct ListOrString(pub Vec<String>);

impl ListOrString {
    pub fn contains(&self, value: &str) -> bool {
        self.0.iter().any(|item| item == value)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn first(&self) -> Option<&str> {
        self.0.first().map(String::as_str)
    }
}

impl<'de> Deserialize<'de> for ListOrString {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Helper;
        impl<'de> Visitor<'de> for Helper {
            type Value = ListOrString;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a string or an array of strings")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(ListOrString(vec![value.to_string()]))
            }

            fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
                Ok(ListOrString(vec![value]))
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(item) = seq.next_element::<String>()? {
                    out.push(item);
                }
                Ok(ListOrString(out))
            }

            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(ListOrString::default())
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(ListOrString::default())
            }
        }
        deserializer.deserialize_any(Helper)
    }
}

/// sing-box 的时长字段：JSON 里是 `"500ms"` / `"5m"` / `"1h30m"` 这样的字符串。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DurationField(pub Option<Duration>);

impl DurationField {
    pub fn or(&self, default: Duration) -> Duration {
        self.0.unwrap_or(default)
    }
}

impl<'de> Deserialize<'de> for DurationField {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Helper;
        impl<'de> Visitor<'de> for Helper {
            type Value = DurationField;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a duration string like \"500ms\" or a number of seconds")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                parse_duration(value)
                    .map(|duration| DurationField(Some(duration)))
                    .map_err(|err| E::custom(err.to_string()))
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
                Ok(DurationField(Some(Duration::from_secs(value))))
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
                if value < 0 {
                    return Err(E::custom("negative duration"));
                }
                Ok(DurationField(Some(Duration::from_secs(value as u64))))
            }

            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(DurationField(None))
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(DurationField(None))
            }
        }
        deserializer.deserialize_any(Helper)
    }
}

/// 解析 Go 风格时长字符串（支持 `ns`/`us`/`ms`/`s`/`m`/`h` 组合，如 `1h30m`）。
pub fn parse_duration(text: &str) -> Result<Duration> {
    let text = text.trim();
    if text.is_empty() {
        bail!("empty duration");
    }
    if let Ok(seconds) = text.parse::<u64>() {
        return Ok(Duration::from_secs(seconds));
    }
    let mut total = Duration::ZERO;
    let mut rest = text;
    let mut matched_any = false;
    while !rest.is_empty() {
        let number_len = rest
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .ok_or_else(|| anyhow::anyhow!("invalid duration \"{text}\""))?;
        if number_len == 0 {
            bail!("invalid duration \"{text}\"");
        }
        let (number, tail) = rest.split_at(number_len);
        let (unit_len, unit) = if tail.starts_with("ns") {
            (2, 1e-9)
        } else if tail.starts_with("us") || tail.starts_with("µs") {
            (if tail.starts_with("µs") { 4 } else { 2 }, 1e-6)
        } else if tail.starts_with("ms") {
            (2, 1e-3)
        } else if tail.starts_with('s') {
            (1, 1.0)
        } else if tail.starts_with('m') {
            (1, 60.0)
        } else if tail.starts_with('h') {
            (1, 3600.0)
        } else {
            bail!("invalid duration unit in \"{text}\"");
        };
        let value: f64 = number
            .parse()
            .with_context(|| format!("invalid duration number in \"{text}\""))?;
        total += Duration::from_secs_f64(value * unit);
        rest = &tail[unit_len..];
        matched_any = true;
    }
    if !matched_any {
        bail!("invalid duration \"{text}\"");
    }
    Ok(total)
}

/// 端口或端口数组，元素可以是数字、`"1000"`、`"1000-2000"`、`"1000:2000"`。
#[derive(Debug, Clone, Default)]
pub struct PortRanges(pub Vec<(u16, u16)>);

impl PortRanges {
    pub fn contains(&self, port: u16) -> bool {
        self.0
            .iter()
            .any(|(start, end)| port >= *start && port <= *end)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

fn parse_port_range(text: &str) -> Result<(u16, u16)> {
    let text = text.trim();
    for sep in ["-", ":", "~"] {
        if let Some((start, end)) = text.split_once(sep) {
            let start: u16 = start.trim().parse().context("invalid port range start")?;
            let end: u16 = end.trim().parse().context("invalid port range end")?;
            return Ok((start, end));
        }
    }
    let port: u16 = text.parse().context("invalid port")?;
    Ok((port, port))
}

impl<'de> Deserialize<'de> for PortRanges {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Helper;
        impl<'de> Visitor<'de> for Helper {
            type Value = PortRanges;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a port, a port range string, or an array of them")
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
                let port = u16::try_from(value).map_err(|_| E::custom("port out of range"))?;
                Ok(PortRanges(vec![(port, port)]))
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
                if value < 0 || value > u16::MAX as i64 {
                    return Err(E::custom("port out of range"));
                }
                Ok(PortRanges(vec![(value as u16, value as u16)]))
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                parse_port_range(value)
                    .map(|range| PortRanges(vec![range]))
                    .map_err(|err| E::custom(err.to_string()))
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut ranges = Vec::new();
                while let Some(value) = seq.next_element::<Value>()? {
                    match value {
                        Value::Number(number) => {
                            let port = number
                                .as_u64()
                                .and_then(|value| u16::try_from(value).ok())
                                .ok_or_else(|| de::Error::custom("port out of range"))?;
                            ranges.push((port, port));
                        }
                        Value::String(text) => ranges.push(
                            parse_port_range(&text)
                                .map_err(|err| de::Error::custom(err.to_string()))?,
                        ),
                        other => {
                            return Err(de::Error::custom(format!(
                                "unsupported port value: {other}"
                            )))
                        }
                    }
                }
                Ok(PortRanges(ranges))
            }

            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(PortRanges::default())
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(PortRanges::default())
            }
        }
        deserializer.deserialize_any(Helper)
    }
}

// ---------------------------------------------------------------------------
// 入站
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Inbound {
    #[serde(rename = "type")]
    pub kind: String,
    pub tag: String,
    pub listen: String,
    pub listen_port: u16,
    pub network: ListOrString,
    pub users: Vec<InboundUser>,
    pub udp_timeout: DurationField,
    pub override_address: String,
    pub override_port: u16,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Inbound {
    /// 监听端口：没有 `listen` 时等同 `0.0.0.0`。
    pub fn listen_ip(&self) -> Result<std::net::IpAddr> {
        if self.listen.is_empty() {
            return Ok(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        }
        self.listen
            .parse()
            .with_context(|| format!("invalid listen address \"{}\"", self.listen))
    }

    /// tproxy 默认同时监听 TCP + UDP；`network` 显式指定时按指定来。
    pub fn network_enabled(&self, network: &str) -> bool {
        self.network.is_empty() || self.network.contains(network)
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct InboundUser {
    pub username: String,
    pub password: String,
}

// ---------------------------------------------------------------------------
// 出站
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Outbound {
    #[serde(rename = "type")]
    pub kind: String,
    pub tag: String,
    pub outbounds: Vec<String>,
    pub server: String,
    pub server_port: u16,
    pub password: String,
    pub up_mbps: u32,
    pub down_mbps: u32,
    pub tls: TlsOptions,
    pub obfs: ObfsOptions,
    pub server_ports: ListOrString,
    pub hop_interval: DurationField,
    pub network: ListOrString,
    pub routing_mark: u32,
    pub bind_interface: String,
    pub detour: String,
    pub domain_resolver: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct TlsOptions {
    pub enabled: bool,
    pub server_name: String,
    pub insecure: bool,
    pub alpn: ListOrString,
    pub min_version: String,
    pub max_version: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ObfsOptions {
    #[serde(rename = "type")]
    pub kind: String,
    pub password: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

// ---------------------------------------------------------------------------
// DNS
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct DnsOptions {
    pub servers: Vec<DnsServer>,
    pub rules: Vec<DnsRule>,
    #[serde(rename = "final")]
    pub dns_final: String,
    pub strategy: String,
    pub independent_cache: bool,
    pub reverse_mapping: bool,
    pub disable_cache: bool,
    pub cache_capacity: u32,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct DnsServer {
    pub tag: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub server: String,
    pub server_port: u16,
    pub path: ListOrString,
    pub predefined: HashMap<String, ListOrString>,
    pub inet4_range: String,
    pub inet6_range: String,
    /// fakeip 映射容量上限（0 = 默认 16384）；只对 `type: fakeip` 的 DNS server 生效。
    pub cache_capacity: u32,
    pub routing_mark: u32,
    pub detour: String,
    pub domain_resolver: String,
    pub tls: TlsOptions,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct DnsRule {
    pub action: String,
    pub server: String,
    pub domain: ListOrString,
    pub domain_suffix: ListOrString,
    pub domain_keyword: ListOrString,
    pub domain_regex: ListOrString,
    pub rule_set: ListOrString,
    pub query_type: ListOrString,
    pub strategy: String,
    pub rewrite_ttl: Option<u32>,
    pub ip_accept_any: bool,
    pub ip_cidr: ListOrString,
    pub inbound: ListOrString,
    pub client_subnet: String,
    pub disable_cache: bool,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

// ---------------------------------------------------------------------------
// 路由
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct RouteOptions {
    pub rules: Vec<RouteRule>,
    #[serde(rename = "final")]
    pub route_final: String,
    pub rule_set: Vec<RuleSet>,
    pub default_mark: u32,
    pub default_domain_resolver: String,
    pub default_interface: String,
    pub auto_detect_interface: bool,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct RouteRule {
    pub action: String,
    pub outbound: String,
    pub inbound: ListOrString,
    pub rule_set: ListOrString,
    pub domain: ListOrString,
    pub domain_suffix: ListOrString,
    pub domain_keyword: ListOrString,
    pub domain_regex: ListOrString,
    pub ip_cidr: ListOrString,
    pub port: PortRanges,
    pub port_range: PortRanges,
    pub network: ListOrString,
    pub protocol: ListOrString,
    pub query_type: ListOrString,
    pub timeout: DurationField,
    pub override_address: String,
    pub override_port: u16,
    pub method: String,
    pub no_drop: bool,
    pub sniffer: ListOrString,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct RuleSet {
    pub tag: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub format: String,
    pub path: String,
    pub url: String,
    pub download_detour: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

// ---------------------------------------------------------------------------
// 加载与合并
// ---------------------------------------------------------------------------

/// 从单文件加载配置。
pub fn load_file(path: &Path) -> Result<Config> {
    let value = load_file_value(path)?;
    deserialize(value).with_context(|| format!("decode config file \"{}\"", path.display()))
}

/// 从目录加载并合并多个配置文件。
pub fn load_dir(dir: &Path) -> Result<Config> {
    let value = load_dir_value(dir)?;
    deserialize(value).with_context(|| format!("decode config directory \"{}\"", dir.display()))
}

fn deserialize(value: Value) -> Result<Config> {
    serde_json::from_value(value).context("decode config")
}

pub fn load_file_value(path: &Path) -> Result<Value> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("read config file \"{}\"", path.display()))?;
    let value: Value = serde_json::from_str(&text)
        .with_context(|| format!("decode config file \"{}\"", path.display()))?;
    if !value.is_object() {
        bail!("config file \"{}\" is not a JSON object", path.display());
    }
    Ok(value)
}

pub fn load_dir_value(dir: &Path) -> Result<Value> {
    let files = config_files(dir)?;
    if files.is_empty() {
        bail!("no config files found in \"{}\"", dir.display());
    }
    let mut merged = Value::Object(Map::new());
    for file in &files {
        let value = load_file_value(file)?;
        merge_value(&mut merged, value);
    }
    Ok(merged)
}

/// sing-box 语义的配置合并：对象递归、数组追加、其余覆盖。
pub fn merge_value(base: &mut Value, other: Value) {
    match (base, other) {
        (Value::Object(base_map), Value::Object(other_map)) => {
            for (key, value) in other_map {
                match base_map.get_mut(&key) {
                    Some(slot) => merge_value(slot, value),
                    None => {
                        base_map.insert(key, value);
                    }
                }
            }
        }
        (Value::Array(base_array), Value::Array(other_array)) => base_array.extend(other_array),
        (slot, value) => *slot = value,
    }
}

/// 列出目录下的配置文件（按文件名排序，只取 .json）。
pub fn config_files(dir: &Path) -> Result<Vec<PathBuf>> {
    if !dir.is_dir() {
        bail!("config directory does not exist: {}", dir.display());
    }
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .with_context(|| format!("read config directory \"{}\"", dir.display()))?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|path| {
            path.is_file()
                && path
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .map(|ext| ext.eq_ignore_ascii_case("json"))
                    .unwrap_or(false)
        })
        .collect();
    files.sort();
    Ok(files)
}

/// 合并给定文件列表的配置值（用于错误归因：排除某个文件后再校验）。
pub fn load_files_value(files: &[PathBuf]) -> Result<Value> {
    if files.is_empty() {
        bail!("no config files");
    }
    let mut merged = Value::Object(Map::new());
    for file in files {
        let value = load_file_value(file)?;
        merge_value(&mut merged, value);
    }
    Ok(merged)
}

/// 合并给定文件列表为配置对象（错误归因用）。
pub fn load_files(files: &[PathBuf]) -> Result<Config> {
    let value = load_files_value(files)?;
    deserialize(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_appends_arrays_and_merges_objects() {
        let mut base = serde_json::json!({
            "outbounds": [{"type": "direct", "tag": "DIRECT"}],
            "route": {"final": "DIRECT"}
        });
        let other = serde_json::json!({
            "outbounds": [{"type": "block", "tag": "REJECT"}],
            "route": {"default_mark": 7894}
        });
        merge_value(&mut base, other);
        assert_eq!(base["outbounds"].as_array().unwrap().len(), 2);
        assert_eq!(base["route"]["final"], "DIRECT");
        assert_eq!(base["route"]["default_mark"], 7894);
    }

    #[test]
    fn merge_scalar_overrides() {
        let mut base = serde_json::json!({"log": {"level": "info"}});
        merge_value(&mut base, serde_json::json!({"log": {"level": "debug"}}));
        assert_eq!(base["log"]["level"], "debug");
    }

    #[test]
    fn parse_duration_forms() {
        assert_eq!(parse_duration("500ms").unwrap(), Duration::from_millis(500));
        assert_eq!(parse_duration("5m").unwrap(), Duration::from_secs(300));
        assert_eq!(parse_duration("1h30m").unwrap(), Duration::from_secs(5400));
        assert_eq!(parse_duration("30").unwrap(), Duration::from_secs(30));
        assert!(parse_duration("abc").is_err());
    }

    #[test]
    fn network_accepts_string_or_array() {
        let plain: Inbound = serde_json::from_value(serde_json::json!({
            "type": "tproxy", "listen_port": 7893
        }))
        .unwrap();
        assert!(plain.network_enabled("tcp"));
        assert!(plain.network_enabled("udp"));

        let tcp_only: Inbound = serde_json::from_value(serde_json::json!({
            "type": "tproxy", "listen_port": 7893, "network": "tcp"
        }))
        .unwrap();
        assert!(tcp_only.network_enabled("tcp"));
        assert!(!tcp_only.network_enabled("udp"));

        let both: Inbound = serde_json::from_value(serde_json::json!({
            "type": "tproxy", "listen_port": 7893, "network": ["tcp", "udp"]
        }))
        .unwrap();
        assert!(both.network_enabled("udp"));
    }

    #[test]
    fn unknown_fields_are_tolerated() {
        let config: Config = serde_json::from_value(serde_json::json!({
            "inbounds": [{"type": "tproxy", "tag": "t", "listen_port": 7893, "some_future_field": 1}],
            "experimental": {"clash_api": {"external_controller": "127.0.0.1:9090"}}
        }))
        .unwrap();
        assert_eq!(config.inbounds.len(), 1);
        assert!(config.extra.contains_key("experimental"));
    }
}
