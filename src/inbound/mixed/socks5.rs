//! `mixed` 入站的 SOCKS5 部分：CONNECT + UDP ASSOCIATE，支持用户名密码认证。

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use anyhow::{bail, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::config;
use crate::log;
use crate::outbound::Endpoint;
use crate::router::{ConnMeta, Network, RouteDecision, Router};

const SOCKS_VERSION: u8 = 5;
const AUTH_VERSION: u8 = 1;
const METHOD_NO_AUTH: u8 = 0x00;
const METHOD_USER_PASS: u8 = 0x02;
const METHOD_NO_ACCEPTABLE: u8 = 0xFF;
const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;

pub(super) const REPLY_SUCCEEDED: u8 = 0x00;
pub(super) const REPLY_NOT_ALLOWED: u8 = 0x02;
pub(super) const REPLY_HOST_UNREACHABLE: u8 = 0x04;
pub(super) const REPLY_CMD_NOT_SUPPORTED: u8 = 0x07;
pub(super) const REPLY_ADDR_NOT_SUPPORTED: u8 = 0x08;

pub async fn handle(
    router: Arc<Router>,
    tag: String,
    mut stream: TcpStream,
    peer: SocketAddr,
    users: Vec<config::InboundUser>,
) -> Result<()> {
    // 握手阶段（协商/认证/请求头/目标地址）统一限时；建立后的中继不受影响。
    let handshake = tokio::time::timeout(super::HANDSHAKE_TIMEOUT, async {
        authenticate(&mut stream, &users).await?;
        let mut request = [0u8; 4];
        stream.read_exact(&mut request).await?;
        if request[0] != SOCKS_VERSION {
            bail!("unsupported socks version {}", request[0]);
        }
        match request[1] {
            CMD_CONNECT => {
                let destination = read_destination(&mut stream, request[3]).await?;
                Ok(Handshake::Connect(destination))
            }
            CMD_UDP_ASSOCIATE => Ok(Handshake::UdpAssociate),
            other => Ok(Handshake::Unsupported(other)),
        }
    })
    .await;
    let handshake = match handshake {
        Ok(result) => result?,
        Err(_) => bail!("socks5 handshake timeout"),
    };
    match handshake {
        Handshake::Connect(destination) => {
            handle_connect(router, tag, stream, peer, destination).await
        }
        Handshake::UdpAssociate => super::udp::associate(router, tag, stream, peer).await,
        Handshake::Unsupported(other) => {
            write_reply(
                &mut stream,
                REPLY_CMD_NOT_SUPPORTED,
                SocketAddr::from(([0, 0, 0, 0], 0)),
            )
            .await?;
            bail!("unsupported socks command {other}");
        }
    }
}

enum Handshake {
    Connect(Endpoint),
    UdpAssociate,
    Unsupported(u8),
}

/// 读 SOCKS5 请求里的目标地址（ATYP + ADDR + PORT）。
async fn read_destination(stream: &mut TcpStream, address_type: u8) -> Result<Endpoint> {
    match address_type {
        0x01 => {
            let mut address = [0u8; 4];
            stream.read_exact(&mut address).await?;
            let port = read_port(stream).await?;
            Ok(Endpoint::Ip(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::from(address)),
                port,
            )))
        }
        0x04 => {
            let mut address = [0u8; 16];
            stream.read_exact(&mut address).await?;
            let port = read_port(stream).await?;
            Ok(Endpoint::Ip(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(address)),
                port,
            )))
        }
        0x03 => {
            let mut length = [0u8; 1];
            stream.read_exact(&mut length).await?;
            let mut host = vec![0u8; length[0] as usize];
            stream.read_exact(&mut host).await?;
            let port = read_port(stream).await?;
            Ok(Endpoint::Domain(
                String::from_utf8_lossy(&host).to_string(),
                port,
            ))
        }
        other => {
            write_reply(
                stream,
                REPLY_ADDR_NOT_SUPPORTED,
                SocketAddr::from(([0, 0, 0, 0], 0)),
            )
            .await?;
            bail!("unsupported socks address type {other}");
        }
    }
}

async fn authenticate(stream: &mut TcpStream, users: &[config::InboundUser]) -> Result<()> {
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await?;
    if header[0] != SOCKS_VERSION {
        bail!("unsupported socks version {}", header[0]);
    }
    let method_count = header[1] as usize;
    let mut methods = vec![0u8; method_count];
    stream.read_exact(&mut methods).await?;
    let require_auth = !users.is_empty();

    if require_auth {
        if !methods.contains(&METHOD_USER_PASS) {
            stream
                .write_all(&[SOCKS_VERSION, METHOD_NO_ACCEPTABLE])
                .await?;
            bail!("client does not support username/password auth");
        }
        stream.write_all(&[SOCKS_VERSION, METHOD_USER_PASS]).await?;
        let mut auth_header = [0u8; 2];
        stream.read_exact(&mut auth_header).await?;
        if auth_header[0] != AUTH_VERSION {
            bail!("unsupported auth version {}", auth_header[0]);
        }
        let mut username = vec![0u8; auth_header[1] as usize];
        stream.read_exact(&mut username).await?;
        let mut password_length = [0u8; 1];
        stream.read_exact(&mut password_length).await?;
        let mut password = vec![0u8; password_length[0] as usize];
        stream.read_exact(&mut password).await?;
        let username = String::from_utf8_lossy(&username).to_string();
        let password = String::from_utf8_lossy(&password).to_string();
        let accepted = users
            .iter()
            .any(|user| user.username == username && user.password == password);
        if !accepted {
            stream.write_all(&[AUTH_VERSION, 0x01]).await?;
            bail!("authentication failed for user \"{username}\"");
        }
        stream.write_all(&[AUTH_VERSION, 0x00]).await?;
    } else {
        if !methods.contains(&METHOD_NO_AUTH) {
            stream
                .write_all(&[SOCKS_VERSION, METHOD_NO_ACCEPTABLE])
                .await?;
            bail!("client does not support no-auth");
        }
        stream.write_all(&[SOCKS_VERSION, METHOD_NO_AUTH]).await?;
    }
    Ok(())
}

async fn handle_connect(
    router: Arc<Router>,
    tag: String,
    mut stream: TcpStream,
    peer: SocketAddr,
    destination: Endpoint,
) -> Result<()> {
    let mut meta = ConnMeta {
        inbound: tag.clone(),
        inbound_type: "mixed".to_string(),
        source: peer,
        destination: destination.clone(),
        origin_destination: None,
        network: Network::Tcp,
        sniffed_domain: None,
        sniffed_protocol: None,
    };
    router.translate_destination(&mut meta);
    let destination = meta.destination.clone();
    if router.is_self_port(destination.port()) {
        write_reply(
            &mut stream,
            REPLY_NOT_ALLOWED,
            SocketAddr::from(([0, 0, 0, 0], 0)),
        )
        .await?;
        bail!("destination {destination} is a local inbound port (self-loop)");
    }
    let outbound = match router.decide(&meta) {
        RouteDecision::Route(outbound) => outbound,
        RouteDecision::Reject => {
            write_reply(
                &mut stream,
                REPLY_NOT_ALLOWED,
                SocketAddr::from(([0, 0, 0, 0], 0)),
            )
            .await?;
            bail!("destination {destination} rejected by route");
        }
        RouteDecision::HijackDns => {
            write_reply(
                &mut stream,
                REPLY_NOT_ALLOWED,
                SocketAddr::from(([0, 0, 0, 0], 0)),
            )
            .await?;
            bail!("hijack-dns is not supported on socks5 inbound");
        }
    };

    let resolver = router.resolver_for(&outbound);
    let mut upstream = match outbound.dial_tcp(&destination, &resolver).await {
        Ok(upstream) => upstream,
        Err(err) => {
            write_reply(
                &mut stream,
                REPLY_HOST_UNREACHABLE,
                SocketAddr::from(([0, 0, 0, 0], 0)),
            )
            .await?;
            return Err(err.context("socks5 outbound connection failed"));
        }
    };
    write_reply(
        &mut stream,
        REPLY_SUCCEEDED,
        SocketAddr::from(([0, 0, 0, 0], 0)),
    )
    .await?;
    log::debug(&format!(
        "inbound connection from {peer} to {destination} using inbound[{tag}] (socks5)"
    ));
    let _ = crate::net::relay(&mut stream, &mut upstream).await;
    Ok(())
}

pub(super) async fn write_reply(
    stream: &mut TcpStream,
    reply: u8,
    bind: SocketAddr,
) -> io::Result<()> {
    write_reply_addr(stream, reply, bind).await
}

/// 按地址类型编码 SOCKS5 应答（CONNECT 与 UDP ASSOCIATE 共用）。
pub(super) async fn write_reply_addr(
    stream: &mut TcpStream,
    reply: u8,
    bind: SocketAddr,
) -> io::Result<()> {
    let mut response = vec![SOCKS_VERSION, reply, 0x00];
    match bind {
        SocketAddr::V4(address) => {
            response.push(0x01);
            response.extend_from_slice(&address.ip().octets());
            response.extend_from_slice(&address.port().to_be_bytes());
        }
        SocketAddr::V6(address) => {
            response.push(0x04);
            response.extend_from_slice(&address.ip().octets());
            response.extend_from_slice(&address.port().to_be_bytes());
        }
    }
    stream.write_all(&response).await
}

async fn read_port(stream: &mut TcpStream) -> io::Result<u16> {
    let mut buffer = [0u8; 2];
    stream.read_exact(&mut buffer).await?;
    Ok(u16::from_be_bytes(buffer))
}
