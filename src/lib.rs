//! sing-box 兼容内核的 Rust 重写（子集）。
//!
//! 范围（见 docs/scope.md §1.5）：
//! - 入站：tproxy（TCP+UDP，IPv4）、direct（DNS 劫持口）、mixed（SOCKS5）
//! - 出站：hysteria2（全功能）、direct、block、selector
//! - DNS：udp 上游 + fakeip + hosts + 域名规则 + 本地 .srs
//! - 路由：hijack-dns + sniff + final

pub mod cidr;
pub mod cli;
pub mod config;
pub mod crash;
pub mod dns;
pub mod hysteria2;
pub mod inbound;
pub mod log;
pub mod net;
pub mod outbound;
pub mod router;
pub mod ruleset;
pub mod runtime;
pub mod sniff;
pub mod srs;
pub mod tls_client;
pub mod validate;

/// 兼容的 sing-box 版本（管理器 probe_version 读取这个值，必须与上游发行版一致，
/// 否则管理器更新检查会认为内核过期并重新下载官方 Go 版）。
pub const VERSION: &str = "1.13.18";

/// Rust 内核自身版本。
pub const KERNEL_VERSION: &str = "0.7.2";
