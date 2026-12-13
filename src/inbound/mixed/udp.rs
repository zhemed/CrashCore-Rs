//! `mixed` 入站的 SOCKS5 UDP ASSOCIATE 中继（RFC 1928）。
//!
//! 流程：
//! 1. 客户端在 TCP 控制连接上发争 UDP ASSOCIATE，服务端绑定一个临时 UDP 端口并返回；
//! 2. 客户端把 `RSV|RSV|FRAG|ATYP|ADDR|PORT|DATA` 数据报发到该端口；
//! 3. 按目标地址走路由/出站（direct/hysteria2 等都复用现有 UDP 会话），
//!    回包加上 SOCKS5 UDP 头后发回客户端；
//! 4. TCP 控制连接关闭即结束中继并清理所有 UDP 流。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::time::timeout;

use crate::log;
use crate::outbound::{Endpoint, UdpReturn, UdpSession};
use crate::router::{ConnMeta, Network, RouteDecision, Router};

const UDP_CHANNEL_SIZE: usize = 128;
/// 单条 UDP ASSOCIATE 的流上限：每条流占 1 个出站 socket + 任务，不设上限时
/// 一个客户端就能把 fd 用光（DNS 与代理同进程，会连带整机断网）。
const MAX_UDP_FLOWS: usize = 256;
const UDP_FLOW_TIMEOUT: Duration = Duration::from_secs(300);
/// 单个 SOCKS5 UDP 数据报上限（IPv4 理论 65507）。
const MAX_UDP_DATAGRAM: usize = 65535;

type FlowKey = (SocketAddr, Endpoint);

/// 流表打满的计数（日志限速用）。
static FLOW_REJECTS: AtomicU64 = AtomicU64::new(0);

pub async fn associate(
    router: Arc<Router>,
    tag: String,
    mut control: TcpStream,
    peer: SocketAddr,
) -> Result<()> {
    let local = control.local_addr().context("udp associate local addr")?;
    let bind_ip = if local.ip().is_unspecified() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        local.ip()
    };
    let socket = Arc::new(
        UdpSocket::bind(SocketAddr::new(bind_ip, 0))
            .await
            .context("bind socks5 udp relay")?,
    );
    let relay = socket.local_addr()?;
    super::socks5::write_reply_addr(&mut control, super::socks5::REPLY_SUCCEEDED, relay).await?;
    log::debug(&format!("socks5 udp associate from {peer} relay={relay}"));

    let flows: Arc<Mutex<HashMap<FlowKey, mpsc::Sender<Vec<u8>>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let relay_task = tokio::spawn(relay_loop(router, tag, socket, peer, flows.clone()));

    // SOCKS5 规范：UDP ASSOCIATE 的生命周期绑定在这条 TCP 控制连接上。
    let mut buffer = [0u8; 64];
    loop {
        match control.read(&mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
    relay_task.abort();
    if let Ok(mut flows) = flows.lock() {
        flows.clear();
    }
    Ok(())
}

async fn relay_loop(
    router: Arc<Router>,
    tag: String,
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    flows: Arc<Mutex<HashMap<FlowKey, mpsc::Sender<Vec<u8>>>>>,
) {
    let mut buffer = vec![0u8; MAX_UDP_DATAGRAM];
    loop {
        let (length, source) = match socket.recv_from(&mut buffer).await {
            Ok(result) => result,
            Err(err) => {
                log::debug(&format!("socks5 udp relay recv failed: {err}"));
                break;
            }
        };
        // 只接受同一客户端 IP（防止把中继当开放代理）。
        if source.ip() != peer.ip() {
            continue;
        }
        let Some((destination, header_length)) = parse_datagram(&buffer[..length]) else {
            continue;
        };
        let payload = buffer[header_length..length].to_vec();
        dispatch(
            router.clone(),
            tag.clone(),
            socket.clone(),
            flows.clone(),
            source,
            destination,
            payload,
        )
        .await;
    }
}

async fn dispatch(
    router: Arc<Router>,
    tag: String,
    socket: Arc<UdpSocket>,
    flows: Arc<Mutex<HashMap<FlowKey, mpsc::Sender<Vec<u8>>>>>,
    source: SocketAddr,
    destination: Endpoint,
    payload: Vec<u8>,
) {
    // 先做便宜的 fakeip/反向映射翻译，再用翻译后的目标查流表。
    // 之前每个数据报都要先跑完整路由决策（规则、.srs、正则），多包场景下 CPU 放大 10~100 倍。
    let mut meta = ConnMeta {
        inbound: tag.clone(),
        inbound_type: "mixed".to_string(),
        source,
        destination,
        origin_destination: None,
        network: Network::Udp,
        sniffed_domain: None,
        sniffed_protocol: None,
    };
    router.translate_destination(&mut meta);
    let destination = meta.destination.clone();
    let key = (source, destination.clone());

    // 已有流：直接投递，不再跑路由。
    let existing = flows.lock().ok().and_then(|flows| flows.get(&key).cloned());
    if let Some(sender) = existing {
        let _ = sender.try_send(payload);
        return;
    }

    {
        let flows = flows.lock().expect("socks5 udp flow table poisoned");
        if flows.len() >= MAX_UDP_FLOWS {
            let count = FLOW_REJECTS.fetch_add(1, Ordering::Relaxed) + 1;
            if count <= 3 || count % 1000 == 0 {
                log::debug(&format!(
                    "socks5 udp: too many flows (>= {MAX_UDP_FLOWS}), dropping datagram to {destination} (rejected={count})"
                ));
            }
            return;
        }
    }

    if router.is_self_port(destination.port()) {
        log::debug(&format!(
            "socks5 udp from {source}: reject self-loop to {destination}"
        ));
        return;
    }

    let outbound = match router.decide(&meta) {
        RouteDecision::Route(outbound) => outbound,
        RouteDecision::Reject => {
            log::debug(&format!(
                "socks5 udp from {source}: destination {destination} rejected by route"
            ));
            return;
        }
        RouteDecision::HijackDns => {
            log::debug(&format!(
                "socks5 udp from {source}: hijack-dns is not supported"
            ));
            return;
        }
    };

    let resolver = router.resolver_for(&outbound);
    let writer = Arc::new(UdpReturn::Framed {
        socket: socket.clone(),
        client: source,
        prefix: reply_prefix(&destination),
    });
    let session = match outbound.open_udp(&destination, writer, &resolver).await {
        Ok(Some(session)) => session,
        Ok(None) => {
            log::debug(&format!(
                "socks5 udp: outbound[{}] has no udp session for {destination}",
                outbound.tag()
            ));
            return;
        }
        Err(err) => {
            log::debug(&format!(
                "socks5 udp: outbound[{}] open flow to {destination} failed: {err:#}",
                outbound.tag()
            ));
            return;
        }
    };

    let (sender, receiver) = mpsc::channel(UDP_CHANNEL_SIZE);
    if let Ok(mut flows) = flows.lock() {
        flows.insert(key.clone(), sender.clone());
    }
    let _ = sender.try_send(payload);
    tokio::spawn(send_flow(
        session,
        receiver,
        flows,
        key,
        destination.to_string(),
    ));
}

/// 每条 UDP 流的发送任务：无数据超过 `UDP_FLOW_TIMEOUT` 回收。
async fn send_flow(
    session: UdpSession,
    mut receiver: mpsc::Receiver<Vec<u8>>,
    flows: Arc<Mutex<HashMap<FlowKey, mpsc::Sender<Vec<u8>>>>>,
    key: FlowKey,
    destination: String,
) {
    while let Ok(Some(payload)) = timeout(UDP_FLOW_TIMEOUT, receiver.recv()).await {
        if let Err(err) = session.send(&payload).await {
            log::debug(&format!(
                "socks5 udp flow to {destination} send failed: {err}"
            ));
            break;
        }
    }
    if let Ok(mut flows) = flows.lock() {
        flows.remove(&key);
    }
}

/// 解析 SOCKS5 UDP 请求头，返回 (目标地址, 头部长度)。
fn parse_datagram(data: &[u8]) -> Option<(Endpoint, usize)> {
    if data.len() < 4 || data[0] != 0 || data[1] != 0 {
        return None;
    }
    if data[2] != 0 {
        // 不支持分片。
        return None;
    }
    let address_type = data[3];
    let mut offset = 4;
    let destination = match address_type {
        0x01 => {
            if data.len() < offset + 4 + 2 {
                return None;
            }
            let address = Ipv4Addr::new(
                data[offset],
                data[offset + 1],
                data[offset + 2],
                data[offset + 3],
            );
            offset += 4;
            let port = u16::from_be_bytes([data[offset], data[offset + 1]]);
            offset += 2;
            Endpoint::Ip(SocketAddr::new(IpAddr::V4(address), port))
        }
        0x04 => {
            if data.len() < offset + 16 + 2 {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&data[offset..offset + 16]);
            offset += 16;
            let port = u16::from_be_bytes([data[offset], data[offset + 1]]);
            offset += 2;
            Endpoint::Ip(SocketAddr::new(IpAddr::V6(octets.into()), port))
        }
        0x03 => {
            if data.len() < offset + 1 {
                return None;
            }
            let length = data[offset] as usize;
            offset += 1;
            if data.len() < offset + length + 2 {
                return None;
            }
            let host = String::from_utf8_lossy(&data[offset..offset + length]).to_string();
            offset += length;
            let port = u16::from_be_bytes([data[offset], data[offset + 1]]);
            offset += 2;
            Endpoint::Domain(host, port)
        }
        _ => return None,
    };
    Some((destination, offset))
}

/// SOCKS5 UDP 回包前缀（RSV RSV FRAG ATYP ADDR PORT）。
fn reply_prefix(destination: &Endpoint) -> Vec<u8> {
    let mut prefix = vec![0u8, 0, 0];
    match destination {
        Endpoint::Ip(SocketAddr::V4(address)) => {
            prefix.push(0x01);
            prefix.extend_from_slice(&address.ip().octets());
            prefix.extend_from_slice(&address.port().to_be_bytes());
        }
        Endpoint::Ip(SocketAddr::V6(address)) => {
            prefix.push(0x04);
            prefix.extend_from_slice(&address.ip().octets());
            prefix.extend_from_slice(&address.port().to_be_bytes());
        }
        Endpoint::Domain(host, port) => {
            prefix.push(0x03);
            prefix.push(host.len().min(255) as u8);
            prefix.extend_from_slice(&host.as_bytes()[..host.len().min(255)]);
            prefix.extend_from_slice(&port.to_be_bytes());
        }
    }
    prefix
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_udp_datagram() {
        let mut data = vec![0, 0, 0, 1, 127, 0, 0, 1, 0x1F, 0x90];
        data.extend_from_slice(b"hello");
        let (destination, header) = parse_datagram(&data).unwrap();
        assert_eq!(destination, Endpoint::Ip("127.0.0.1:8080".parse().unwrap()));
        assert_eq!(&data[header..], b"hello");
    }

    #[test]
    fn rejects_fragment_and_short_datagram() {
        assert!(parse_datagram(&[0, 0, 1, 1]).is_none());
        assert!(parse_datagram(&[0, 0, 0, 1, 127]).is_none());
    }

    #[test]
    fn reply_prefix_layout() {
        let prefix = reply_prefix(&Endpoint::Ip("1.2.3.4:53".parse().unwrap()));
        assert_eq!(&prefix[..4], &[0, 0, 0, 1]);
        assert_eq!(&prefix[4..8], &[1, 2, 3, 4]);
        assert_eq!(&prefix[8..10], &53u16.to_be_bytes());
    }
}
