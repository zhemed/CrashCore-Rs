//! 配置加载与合并。
//!
//! 管理器（ShellCrash-Rs）启动内核时用 `-C <tmp>/jsons`，目录里是多个 JSON 片段：
//! 数组追加、对象递归合并、标量后者覆盖（与 sing-box 的多配置文件合并语义一致）。

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use serde_json::{Map, Value};

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Config {
    pub log: LogOptions,
    pub dns: DnsOptions,
    pub inbounds: Vec<Inbound>,
    pub outbounds: Vec<Outbound>,
    pub route: RouteOptions,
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
pub struct Inbound {
    #[serde(rename = "type")]
    pub kind: String,
    pub tag: String,
    pub listen: String,
    pub listen_port: u16,
    pub users: Vec<InboundUser>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct InboundUser {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Outbound {
    #[serde(rename = "type")]
    pub kind: String,
    pub tag: String,
    pub outbounds: Vec<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct DnsOptions {
    pub servers: Vec<DnsServer>,
    pub rules: Vec<DnsRule>,
    #[serde(rename = "final")]
    pub dns_final: String,
    pub strategy: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct DnsServer {
    pub tag: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub server: String,
    pub server_port: u16,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct DnsRule {
    pub server: String,
    pub rule_set: Vec<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct RouteOptions {
    pub rules: Vec<RouteRule>,
    #[serde(rename = "final")]
    pub route_final: String,
    pub rule_set: Vec<RuleSet>,
    pub default_domain_resolver: String,
    pub default_mark: u32,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct RouteRule {
    pub action: String,
    pub outbound: String,
    pub inbound: Vec<String>,
    pub rule_set: Vec<String>,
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
}

/// 从单文件加载配置。
pub fn load_file(path: &Path) -> Result<Config> {
    let value = load_file_value(path)?;
    deserialize(value)
}

/// 从目录加载并合并多个配置文件。
pub fn load_dir(dir: &Path) -> Result<Config> {
    let value = load_dir_value(dir)?;
    deserialize(value)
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

/// 读取 `configs/command.env` 风格的键值（暂未使用，留给启动期）。
pub fn parse_env_file(text: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            map.insert(key.trim().to_string(), value.trim().to_string());
        }
    }
    map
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
}
