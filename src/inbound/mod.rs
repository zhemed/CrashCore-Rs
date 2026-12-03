//! 入站（inbounds）实现。
//!
//! M2 实现三个：
//! - `tproxy`：TCP + UDP 透明代理（IP_TRANSPARENT / IP_RECVORIGDSTADDR）；
//! - `direct`：DNS 劫持口，iptables REDIRECT 进来的 DNS 查询走 `hijack-dns`；
//! - `mixed`：SOCKS5 的 CONNECT 部分（手动设代理的客户端）。

pub mod direct;
pub mod handler;
pub mod mixed;
pub mod tproxy;
