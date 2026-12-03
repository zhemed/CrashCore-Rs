//! DNS 子系统。
//!
//! M2 只实现「能把查询转发到 UDP 上游」的最小闭环，用于真机验证 DNS 劫持链路；
//! M3 再补齐 fakeip / hosts / 域名规则 / 本地 .srs / reverse_mapping / 缓存。
//!
//! sing-box 的 DNS 劫持语义：路由规则 `action: hijack-dns` 把查询交给 DNS 路由器，
//! DNS 路由器按 `dns.rules` 选择上游。M2 阶段先固定选第一个 `udp` 上游。

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use anyhow::Result;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::config;
use crate::log;
use crate::net;

const DNS_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_DNS_MESSAGE: usize = 65535;

/// RCODE 常量。
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_FORMERR: u8 = 1;

pub struct DnsService {
    upstream: Option<SocketAddr>,
    mark: u32,
}

impl DnsService {
    pub fn from_config(dns: &config::DnsOptions, default_mark: u32) -> Self {
        for server in &dns.servers {
            if server.kind != "udp" || server.server.is_empty() || server.server_port == 0 {
                continue;
            }
            if let Ok(ip) = server.server.parse::<std::net::IpAddr>() {
                let mark = if server.routing_mark != 0 {
                    server.routing_mark
                } else {
                    default_mark
                };
                log::debug(&format!(
                    "dns: using udp upstream {}:{} (tag={}, mark={mark})",
                    server.server, server.server_port, server.tag
                ));
                return Self {
                    upstream: Some(SocketAddr::new(ip, server.server_port)),
                    mark,
                };
            }
        }
        log::debug("dns: no udp upstream found, hijack-dns will answer SERVFAIL");
        Self {
            upstream: None,
            mark: default_mark,
        }
    }

    /// 处理一条 UDP DNS 查询，返回响应报文。
    pub async fn handle_query(&self, query: &[u8]) -> Vec<u8> {
        if query.len() < 12 {
            return Vec::new();
        }
        let Some(upstream) = self.upstream else {
            return build_error_response(query, RCODE_SERVFAIL);
        };
        match self.forward(upstream, query).await {
            Ok(response) => response,
            Err(err) => {
                log::debug(&format!("dns: forward to {upstream} failed: {err}"));
                build_error_response(query, RCODE_SERVFAIL)
            }
        }
    }

    async fn forward(&self, upstream: SocketAddr, query: &[u8]) -> Result<Vec<u8>> {
        let socket = net::dial_udp(upstream, self.mark).await?;
        socket.send(query).await?;
        let mut buffer = vec![0u8; MAX_DNS_MESSAGE];
        loop {
            let n = tokio::time::timeout(DNS_TIMEOUT, socket.recv(&mut buffer))
                .await
                .map_err(|_| anyhow::anyhow!("dns upstream timeout"))??;
            if n < 12 {
                continue;
            }
            // 校验事务 ID，防止串包。
            if buffer[..2] == query[..2] {
                buffer.truncate(n);
                return Ok(buffer);
            }
        }
    }

    /// 处理一条 DNS-over-TCP 连接（长度前缀分帧，可多条查询）。
    pub async fn handle_tcp_connection(&self, mut conn: TcpStream) -> io::Result<()> {
        let mut length_buffer = [0u8; 2];
        loop {
            if conn.read_exact(&mut length_buffer).await.is_err() {
                return Ok(());
            }
            let length = u16::from_be_bytes(length_buffer) as usize;
            if length == 0 || length > MAX_DNS_MESSAGE {
                return Ok(());
            }
            let mut query = vec![0u8; length];
            conn.read_exact(&mut query).await?;
            let response = self.handle_query(&query).await;
            if response.is_empty() {
                return Ok(());
            }
            conn.write_all(&(response.len() as u16).to_be_bytes())
                .await?;
            conn.write_all(&response).await?;
            conn.flush().await?;
        }
    }
}

/// 构造错误响应：保留问题段，设置 QR/RA 与 RCODE。
pub fn build_error_response(query: &[u8], rcode: u8) -> Vec<u8> {
    if query.len() < 12 {
        return Vec::new();
    }
    let question_count = u16::from_be_bytes([query[4], query[5]]) as usize;
    let mut offset = 12;
    for _ in 0..question_count {
        // 跳过域名（支持压缩指针，正常查询不会压缩，但防御一下）。
        loop {
            if offset >= query.len() {
                return Vec::new();
            }
            let length = query[offset];
            if length == 0 {
                offset += 1;
                break;
            }
            if length & 0xC0 == 0xC0 {
                offset += 2;
                break;
            }
            offset += 1 + length as usize;
        }
        offset += 4; // qtype + qclass
    }
    if offset > query.len() {
        return Vec::new();
    }
    let mut response = Vec::with_capacity(offset);
    response.extend_from_slice(&query[..offset]);
    // 头：ID 不变，QR=1、RA=1，RCODE=rcode；QDCOUNT 保留，AN/NS/AR 清零。
    response[2] = 0x80 | (query[2] & 0x01); // opcode 保留
    response[3] = 0x80 | (rcode & 0x0F);
    response[6] = 0;
    response[7] = 0;
    response[8] = 0;
    response[9] = 0;
    response[10] = 0;
    response[11] = 0;
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query_packet() -> Vec<u8> {
        // 最小查询：id=0x1234, flags=0x0100, qd=1, 问 example.com A IN
        let mut packet = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in ["example", "com"] {
            packet.push(label.len() as u8);
            packet.extend_from_slice(label.as_bytes());
        }
        packet.push(0);
        packet.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        packet
    }

    #[test]
    fn servfail_keeps_question() {
        let query = query_packet();
        let response = build_error_response(&query, RCODE_SERVFAIL);
        assert_eq!(response.len(), query.len());
        assert_eq!(response[0], 0x12);
        assert_eq!(response[1], 0x34);
        assert_eq!(response[2] & 0x80, 0x80, "QR must be set");
        assert_eq!(response[3] & 0x0F, RCODE_SERVFAIL);
        assert_eq!(u16::from_be_bytes([response[4], response[5]]), 1);
    }

    #[test]
    fn short_packet_is_ignored() {
        assert!(build_error_response(&[0u8; 4], RCODE_SERVFAIL).is_empty());
    }
}
