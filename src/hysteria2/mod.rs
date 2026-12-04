//! hysteria2 出站（M5）。
//!
//! - 阶段 1：QUIC + h3 鉴权 + TCP 流转发（当前）
//! - 阶段 2：UDP datagram（会话/分片/重组）
//! - 阶段 3：Brutal 拥塞控制 / salamander 混淆 / 0-RTT
//!
//! 端口跳跃（server_ports）按用户决定不做。

pub mod brutal;
pub mod client;
pub mod packet;
pub mod protocol;

pub use client::{Hysteria2Client, Hysteria2Options, Hysteria2Stream, Hysteria2UdpSession};
