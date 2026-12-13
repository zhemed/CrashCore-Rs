//! 出站：直连 / 拦截 / 选择器（+ M5 的 hysteria2）。
//!
//! 内核只需要处理「一个 TCP 连接 / 一个 UDP 流」的转发，因此出站抽象保持很小：
//! - `dial_tcp`：建立到目标的 TCP 连接；
//! - `open_udp`：建立到目标的 UDP 会话，回包交给调用方给的写回器。
//!
//! 目标是域名时（SOCKS 入站 / fakeip 反查出来的域名）通过 DNS 引擎解析成真实 IP。

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use tokio::net::{TcpStream, UdpSocket};

use crate::dns::Resolver;
use crate::log;
use crate::net;

/// 目标地址：tproxy/direct 入站拿到的是 IP，SOCKS 入站可能是域名。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Endpoint {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl Endpoint {
    pub fn port(&self) -> u16 {
        match self {
            Endpoint::Ip(addr) => addr.port(),
            Endpoint::Domain(_, port) => *port,
        }
    }

    pub fn is_ip(&self) -> bool {
        matches!(self, Endpoint::Ip(_))
    }

    pub fn domain(&self) -> Option<&str> {
        match self {
            Endpoint::Domain(host, _) => Some(host.as_str()),
            Endpoint::Ip(_) => None,
        }
    }

    /// 解析成可连接的 IP 地址（IPv4-only 内核优先取 IPv4）。
    pub async fn resolve_ip(&self, resolver: &Resolver) -> Result<SocketAddr> {
        match self {
            Endpoint::Ip(addr) => Ok(*addr),
            Endpoint::Domain(host, port) => {
                let addresses = resolver.resolve(host).await?;
                let address = addresses
                    .iter()
                    .find(|address| address.is_ipv4())
                    .or_else(|| addresses.first())
                    .with_context(|| format!("no address found for {host}"))?;
                Ok(SocketAddr::new(*address, *port))
            }
        }
    }
}

impl std::fmt::Display for Endpoint {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Endpoint::Ip(addr) => write!(formatter, "{addr}"),
            Endpoint::Domain(host, port) => write!(formatter, "{host}:{port}"),
        }
    }
}

/// UDP 回包写回入口。
pub enum UdpReturn {
    /// tproxy：透明 socket（绑定原始目的地址）发给客户端。
    Tproxy {
        socket: UdpSocket,
        client: SocketAddr,
    },
    /// direct 入站：监听 socket 直接发回客户端。
    Listener {
        socket: Arc<UdpSocket>,
        client: SocketAddr,
    },
    /// SOCKS5 UDP ASSOCIATE：回包前加 SOCKS5 UDP 头（`prefix`）再发给客户端。
    Framed {
        socket: Arc<UdpSocket>,
        client: SocketAddr,
        prefix: Vec<u8>,
    },
}

impl UdpReturn {
    pub async fn write_back(&self, payload: &[u8]) -> io::Result<()> {
        match self {
            UdpReturn::Tproxy { socket, client } => {
                socket.send_to(payload, *client).await.map(|_| ())
            }
            UdpReturn::Listener { socket, client } => {
                socket.send_to(payload, *client).await.map(|_| ())
            }
            UdpReturn::Framed {
                socket,
                client,
                prefix,
            } => {
                let mut framed = Vec::with_capacity(prefix.len() + payload.len());
                framed.extend_from_slice(prefix);
                framed.extend_from_slice(payload);
                socket.send_to(&framed, *client).await.map(|_| ())
            }
        }
    }

    pub fn client(&self) -> SocketAddr {
        match self {
            UdpReturn::Tproxy { client, .. } => *client,
            UdpReturn::Listener { client, .. } => *client,
            UdpReturn::Framed { client, .. } => *client,
        }
    }
}

/// 出站返回的连接：直连是 TCP，hysteria2 是 QUIC 流。
pub enum OutboundStream {
    Tcp(TcpStream),
    Hysteria2(crate::hysteria2::Hysteria2Stream),
}

impl tokio::io::AsyncRead for OutboundStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            OutboundStream::Tcp(stream) => {
                tokio::io::AsyncRead::poll_read(std::pin::Pin::new(stream), context, buffer)
            }
            OutboundStream::Hysteria2(stream) => {
                tokio::io::AsyncRead::poll_read(std::pin::Pin::new(stream), context, buffer)
            }
        }
    }
}

impl tokio::io::AsyncWrite for OutboundStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        buffer: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            OutboundStream::Tcp(stream) => {
                tokio::io::AsyncWrite::poll_write(std::pin::Pin::new(stream), context, buffer)
            }
            OutboundStream::Hysteria2(stream) => {
                tokio::io::AsyncWrite::poll_write(std::pin::Pin::new(stream), context, buffer)
            }
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            OutboundStream::Tcp(stream) => {
                tokio::io::AsyncWrite::poll_flush(std::pin::Pin::new(stream), context)
            }
            OutboundStream::Hysteria2(stream) => {
                tokio::io::AsyncWrite::poll_flush(std::pin::Pin::new(stream), context)
            }
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            OutboundStream::Tcp(stream) => {
                tokio::io::AsyncWrite::poll_shutdown(std::pin::Pin::new(stream), context)
            }
            OutboundStream::Hysteria2(stream) => {
                tokio::io::AsyncWrite::poll_shutdown(std::pin::Pin::new(stream), context)
            }
        }
    }
}

/// 一个到目标的 UDP 会话。
pub enum UdpSession {
    /// direct 出站 = 一个 connected socket + 收包任务。
    Direct {
        socket: Arc<UdpSocket>,
        /// drop 时通知收包任务退出。
        _closer: Option<tokio::sync::oneshot::Sender<()>>,
    },
    Hysteria2(crate::hysteria2::Hysteria2UdpSession),
}

impl UdpSession {
    pub async fn send(&self, payload: &[u8]) -> io::Result<()> {
        match self {
            UdpSession::Direct { socket, .. } => socket.send(payload).await.map(|_| ()),
            UdpSession::Hysteria2(session) => session.send(payload).await,
        }
    }

    /// 非阻塞发送：给 tproxy 的收包循环内联调用，避免每包一次任务唤醒。
    ///
    /// - direct 用 `try_send`：发送缓冲满时直接丢弃（UDP 语义，交给上层重传）；
    /// - hysteria2 的 `send_datagram` 本身就是同步的。
    pub fn try_send(&self, payload: &[u8]) -> io::Result<()> {
        match self {
            UdpSession::Direct { socket, .. } => socket.try_send(payload).map(|_| ()),
            UdpSession::Hysteria2(session) => session.send_now(payload),
        }
    }
}

/// 出站实例。`selector` 在启动阶段就被展开成真正的出站，因此这里没有 selector 变体。
pub enum Outbound {
    Direct {
        tag: String,
        mark: u32,
        domain_resolver: Option<String>,
    },
    Block {
        tag: String,
    },
    Hysteria2 {
        tag: String,
        client: Arc<crate::hysteria2::Hysteria2Client>,
    },
}

impl Outbound {
    pub fn tag(&self) -> &str {
        match self {
            Outbound::Direct { tag, .. } => tag,
            Outbound::Block { tag } => tag,
            Outbound::Hysteria2 { tag, .. } => tag,
        }
    }

    /// 出站自带的域名解析器（`domain_resolver` 字段）。
    pub fn domain_resolver(&self) -> Option<&str> {
        match self {
            Outbound::Direct {
                domain_resolver, ..
            } => domain_resolver.as_deref(),
            Outbound::Hysteria2 { client, .. } => client.options().domain_resolver.as_deref(),
            _ => None,
        }
    }

    pub fn is_block(&self) -> bool {
        matches!(self, Outbound::Block { .. })
    }

    /// 建 TCP 连接。
    pub async fn dial_tcp(&self, dest: &Endpoint, resolver: &Resolver) -> Result<OutboundStream> {
        match self {
            Outbound::Direct { mark, tag, .. } => {
                let address = dest.resolve_ip(resolver).await?;
                log::debug(&format!("outbound[{tag}] dial tcp {address} (mark={mark})"));
                Ok(OutboundStream::Tcp(net::dial_tcp(address, *mark).await?))
            }
            Outbound::Block { tag } => {
                bail!("rejected by outbound[{tag}]")
            }
            Outbound::Hysteria2 { client, .. } => Ok(OutboundStream::Hysteria2(
                client.dial_tcp(dest, resolver).await?,
            )),
        }
    }

    /// 打开 UDP 会话。返回 `None` 表示丢弃（block 出站）。
    ///
    /// `writer` 负责把上游回包写回客户端；direct 出站会起一个后台任务持续收包。
    pub async fn open_udp(
        &self,
        dest: &Endpoint,
        writer: Arc<UdpReturn>,
        resolver: &Resolver,
    ) -> Result<Option<UdpSession>> {
        match self {
            Outbound::Direct { mark, tag, .. } => {
                let address = dest.resolve_ip(resolver).await?;
                log::debug(&format!(
                    "outbound[{tag}] udp flow to {address} (mark={mark})"
                ));
                let socket = Arc::new(net::dial_udp(address, *mark).await?);
                let receiver = socket.clone();
                let (close_tx, mut close_rx) = tokio::sync::oneshot::channel();
                tokio::spawn(async move {
                    let mut buffer = vec![0u8; 65535];
                    loop {
                        tokio::select! {
                            _ = &mut close_rx => break,
                            result = receiver.recv(&mut buffer) => match result {
                                Ok(n) => {
                                    if let Err(err) = writer.write_back(&buffer[..n]).await {
                                        log::debug(&format!(
                                            "udp write back to {} failed: {err}",
                                            writer.client()
                                        ));
                                        break;
                                    }
                                }
                                Err(err) => {
                                    log::debug(&format!(
                                        "udp flow from {} closed: {err}",
                                        writer.client()
                                    ));
                                    break;
                                }
                            }
                        }
                    }
                });
                Ok(Some(UdpSession::Direct {
                    socket,
                    _closer: Some(close_tx),
                }))
            }
            Outbound::Block { tag } => {
                log::debug(&format!("outbound[{tag}] drops udp flow to {dest}"));
                Ok(None)
            }
            Outbound::Hysteria2 { client, tag } => {
                let session = client
                    .open_udp(dest, writer.clone(), resolver)
                    .await
                    .with_context(|| format!("outbound[{tag}] hysteria2 udp"))?;
                Ok(Some(UdpSession::Hysteria2(session)))
            }
        }
    }
}
