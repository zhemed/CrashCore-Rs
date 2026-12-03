//! 出站：直连 / 拦截 / 选择器（+ M5 的 hysteria2）。
//!
//! 内核只需要处理「一个 TCP 连接 / 一个 UDP 流」的转发，因此出站抽象保持很小：
//! - `dial_tcp`：建立到目标的 TCP 连接；
//! - `open_udp`：建立到目标的 UDP 会话，回包交给调用方给的写回器。

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use tokio::net::{TcpStream, UdpSocket};

use crate::config;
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

    pub async fn resolve_ip(&self) -> Result<SocketAddr> {
        match self {
            Endpoint::Ip(addr) => Ok(*addr),
            Endpoint::Domain(host, port) => {
                // M2 兜底：用系统解析器（managed 配置里 SOCKS 入站很少直接给域名；
                // M3 接入 DNS 引擎后改为走内核自己的 DNS 解析）。
                let mut addresses = tokio::net::lookup_host((host.as_str(), *port))
                    .await
                    .with_context(|| format!("resolve domain {host}"))?;
                addresses
                    .next()
                    .with_context(|| format!("no address found for {host}"))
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
        }
    }

    pub fn client(&self) -> SocketAddr {
        match self {
            UdpReturn::Tproxy { client, .. } => *client,
            UdpReturn::Listener { client, .. } => *client,
        }
    }
}

/// 一个到目标的 UDP 会话（direct 出站 = 一个 connected socket）。
pub struct UdpSession {
    socket: Arc<UdpSocket>,
    /// drop 时通知收包任务退出。
    _closer: Option<tokio::sync::oneshot::Sender<()>>,
}

impl UdpSession {
    pub async fn send(&self, payload: &[u8]) -> io::Result<()> {
        self.socket.send(payload).await.map(|_| ())
    }
}

/// 出站实例。`selector` 在启动阶段就被展开成真正的出站，因此这里没有 selector 变体。
pub enum Outbound {
    Direct {
        tag: String,
        mark: u32,
    },
    Block {
        tag: String,
    },
    /// M5 实现；当前只保留配置，任何路由到它的连接都会返回明确错误。
    Hysteria2 {
        tag: String,
        config: Box<config::Outbound>,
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

    pub fn is_block(&self) -> bool {
        matches!(self, Outbound::Block { .. })
    }

    /// 建 TCP 连接。
    pub async fn dial_tcp(&self, dest: &Endpoint) -> Result<TcpStream> {
        match self {
            Outbound::Direct { mark, tag } => {
                let addr = dest.resolve_ip().await?;
                log::debug(&format!("outbound[{tag}] dial tcp {addr} (mark={mark})"));
                net::dial_tcp(addr, *mark).await
            }
            Outbound::Block { tag } => {
                bail!("rejected by outbound[{tag}]")
            }
            Outbound::Hysteria2 { tag, .. } => {
                bail!("outbound[{tag}] type hysteria2 is not implemented yet (milestone M5)")
            }
        }
    }

    /// 打开 UDP 会话。返回 `None` 表示丢弃（block 出站）。
    ///
    /// `writer` 负责把上游回包写回客户端；direct 出站会起一个后台任务持续收包。
    pub async fn open_udp(
        &self,
        dest: &Endpoint,
        writer: Arc<UdpReturn>,
    ) -> Result<Option<UdpSession>> {
        match self {
            Outbound::Direct { mark, tag } => {
                let addr = dest.resolve_ip().await?;
                log::debug(&format!("outbound[{tag}] udp flow to {addr} (mark={mark})"));
                let socket = Arc::new(net::dial_udp(addr, *mark).await?);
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
                Ok(Some(UdpSession {
                    socket,
                    _closer: Some(close_tx),
                }))
            }
            Outbound::Block { tag } => {
                log::debug(&format!("outbound[{tag}] drops udp flow to {dest}"));
                Ok(None)
            }
            Outbound::Hysteria2 { tag, .. } => {
                bail!("outbound[{tag}] type hysteria2 is not implemented yet (milestone M5)")
            }
        }
    }
}
