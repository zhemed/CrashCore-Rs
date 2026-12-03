//! `mixed` 入站的 SOCKS5 部分（CONNECT）。
//!
//! 生产配置里 7890 是手动设代理用的 SOCKS5 口；HTTP CONNECT 属于 L1 增补，M2 未做。
//! 支持：
//! - 无认证 / 用户名密码认证（`users` 非空时强制认证）；
//! - CONNECT（IPv4 / 域名 / IPv6 目标）。
//!
//! 不支持：UDP ASSOCIATE（返回 command not supported）。

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::config;
use crate::log;
use crate::net;
use crate::outbound::Endpoint;
use crate::router::{ConnMeta, Network, RouteDecision, Router};

const SOCKS_VERSION: u8 = 5;
const AUTH_VERSION: u8 = 1;
const METHOD_NO_AUTH: u8 = 0x00;
const METHOD_USER_PASS: u8 = 0x02;
const METHOD_NO_ACCEPTABLE: u8 = 0xFF;
const CMD_CONNECT: u8 = 0x01;

const REPLY_SUCCEEDED: u8 = 0x00;
const REPLY_NOT_ALLOWED: u8 = 0x02;
const REPLY_HOST_UNREACHABLE: u8 = 0x04;
const REPLY_CMD_NOT_SUPPORTED: u8 = 0x07;
const REPLY_ADDR_NOT_SUPPORTED: u8 = 0x08;

pub fn start(
    router: Arc<Router>,
    options: &config::Inbound,
) -> Result<Vec<tokio::task::JoinHandle<()>>> {
    let listen = SocketAddr::new(options.listen_ip()?, options.listen_port);
    let tag = options.tag.clone();
    let users = options.users.clone();
    let listener = net::create_tcp_listener(listen, false)
        .with_context(|| format!("create mixed tcp listener at {listen}"))?;
    let listener = tokio::net::TcpListener::from_std(listener)?;
    log::info(&format!(
        "mixed inbound[{tag}]: socks5 server started at {listen}"
    ));
    Ok(vec![tokio::spawn(serve_tcp(router, tag, listener, users))])
}

async fn serve_tcp(
    router: Arc<Router>,
    tag: String,
    listener: tokio::net::TcpListener,
    users: Vec<config::InboundUser>,
) {
    let mut failures: u32 = 0;
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                failures = 0;
                let users = users.clone();
                let router = router.clone();
                let tag = tag.clone();
                tokio::spawn(async move {
                    if let Err(err) = handle_socks5(router, tag, stream, peer, users).await {
                        log::debug(&format!("socks5 connection from {peer} closed: {err:#}"));
                    }
                });
            }
            Err(err) => {
                failures += 1;
                log::error(&format!("mixed inbound tcp accept failed: {err}"));
                if failures > 32 {
                    log::error("mixed inbound: too many accept failures, listener stopped");
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        }
    }
}

async fn write_reply(stream: &mut TcpStream, reply: u8) -> io::Result<()> {
    let response = [SOCKS_VERSION, reply, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    stream.write_all(&response).await
}

async fn handle_socks5(
    router: Arc<Router>,
    tag: String,
    mut stream: TcpStream,
    peer: SocketAddr,
    users: Vec<config::InboundUser>,
) -> Result<()> {
    // --- 握手 ---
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

    // --- 请求 ---
    let mut request = [0u8; 4];
    stream.read_exact(&mut request).await?;
    if request[0] != SOCKS_VERSION {
        bail!("unsupported socks version {}", request[0]);
    }
    if request[1] != CMD_CONNECT {
        write_reply(&mut stream, REPLY_CMD_NOT_SUPPORTED).await?;
        bail!("unsupported socks command {}", request[1]);
    }
    let destination = match request[3] {
        0x01 => {
            let mut address = [0u8; 4];
            stream.read_exact(&mut address).await?;
            let port = read_port(&mut stream).await?;
            Endpoint::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(address)), port))
        }
        0x04 => {
            let mut address = [0u8; 16];
            stream.read_exact(&mut address).await?;
            let port = read_port(&mut stream).await?;
            Endpoint::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(address)), port))
        }
        0x03 => {
            let mut length = [0u8; 1];
            stream.read_exact(&mut length).await?;
            let mut host = vec![0u8; length[0] as usize];
            stream.read_exact(&mut host).await?;
            let port = read_port(&mut stream).await?;
            Endpoint::Domain(String::from_utf8_lossy(&host).to_string(), port)
        }
        other => {
            write_reply(&mut stream, REPLY_ADDR_NOT_SUPPORTED).await?;
            bail!("unsupported socks address type {other}");
        }
    };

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
    let outbound = match router.decide(&meta) {
        RouteDecision::Route(outbound) => outbound,
        RouteDecision::Reject => {
            write_reply(&mut stream, REPLY_NOT_ALLOWED).await?;
            bail!("destination {destination} rejected by route");
        }
        RouteDecision::HijackDns => {
            write_reply(&mut stream, REPLY_NOT_ALLOWED).await?;
            bail!("hijack-dns is not supported on socks5 inbound");
        }
    };

    let resolver = router.resolver_for(&outbound);
    let mut upstream = match outbound.dial_tcp(&destination, &resolver).await {
        Ok(upstream) => upstream,
        Err(err) => {
            write_reply(&mut stream, REPLY_HOST_UNREACHABLE).await?;
            return Err(err.context("socks5 outbound connection failed"));
        }
    };
    write_reply(&mut stream, REPLY_SUCCEEDED).await?;
    log::info(&format!(
        "inbound connection from {peer} to {destination} using inbound[{tag}] (socks5)"
    ));
    let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
    Ok(())
}

async fn read_port(stream: &mut TcpStream) -> io::Result<u16> {
    let mut buffer = [0u8; 2];
    stream.read_exact(&mut buffer).await?;
    Ok(u16::from_be_bytes(buffer))
}
