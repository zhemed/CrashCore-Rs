//! sing-box 兼容内核的 Rust 重写（子集）。
//!
//! 范围（见 docs/scope.md）：
//! - 入站：tproxy（TCP+UDP，IPv4）、direct（DNS 劫持口）、mixed（HTTP + SOCKS5）
//! - 出站：hysteria2（全功能）、direct、block、selector
//! - DNS：udp/tcp/DoT/DoH 上游 + fakeip + hosts + 域名规则 + 本地 .srs
//! - 路由：hijack-dns + sniff（TLS / HTTP / QUIC）+ final

pub mod allocator;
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
pub mod quic_sniff;
pub mod router;
pub mod ruleset;
pub mod runtime;
pub mod sniff;
pub mod srs;
pub mod tls_client;
pub mod validate;

/// 全局分配器：≥128KiB 走 mmap/munmap，其余交给 musl（详见 allocator 模块）。
#[global_allocator]
static GLOBAL_ALLOCATOR: allocator::LargeMmapAlloc = allocator::LargeMmapAlloc;

/// 内核自身版本（唯一对外版本号；管理器 probe_version 读取 `rust kernel <ver>` 行）。
pub const KERNEL_VERSION: &str = "0.13.12";
