//! hysteria2 出站（M5 规划，0.11.0 补完 M13 部分）。
//!
//! - QUIC + h3 鉴权 + TLS，TCP 流转发；
//! - UDP datagram（会话 / 分片 / 重组）；
//! - Brutal 拥塞控制、TLS 会话恢复 / 0-RTT、QUIC 连接复用。
//!
//! salamander 混淆与端口跳跃（server_ports）按决定不做。

pub mod brutal;
pub mod client;
pub mod packet;
pub mod protocol;

pub use client::{Hysteria2Client, Hysteria2Options, Hysteria2Stream, Hysteria2UdpSession};
