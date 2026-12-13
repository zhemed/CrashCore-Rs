//! hysteria2 客户端（M5）。
//!
//! 流程（对照 sing-quic `hysteria2/client.go`）：
//! 1. UDP 打洞到服务器 → QUIC 连接（TLS ALPN=h3，可选 salamander 混淆）；
//! 2. 在 QUIC 上跑 HTTP/3，POST `https://hysteria/auth` 完成鉴权（233 = OK）；
//! 3. 之后每条 TCP 连接开一个 QUIC 双向流，先写 TCP 请求帧（0x401 + 地址 + padding），
//!    读 TCP 响应帧后进入双向数据转发；
//! 4. UDP 走 QUIC datagram（M5 阶段 2）。

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{bail, Context, Result};

use crate::config;
use crate::dns::Resolver;
use crate::log;
use crate::net;
use crate::outbound::{Endpoint, UdpReturn};

use super::brutal::{BrutalConfig, BrutalControllerFactory};
use super::packet::{self, UdpDefragger};
use super::protocol::{self, UdpMessage};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// h3 鉴权（含 0-RTT 重试）的超时。
const AUTH_TIMEOUT: Duration = Duration::from_secs(10);
/// 建立连接（DNS + QUIC + 鉴权）的总超时。
const CONNECT_TIMEOUT: Duration = Duration::from_secs(25);
/// 等待服务端 TCP 响应帧的超时；超时只让当前流失败并把连接标记为不健康。
const TCP_REPLY_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(10);
/// 单流接收窗口必须大于「目标带宽 × RTT」的 BDP，否则单流吞吐被窗口卡死。
/// 200Mbps × 200ms ≈ 5MB；取 8MB 留 1.6× 余量。实测（200ms netem、200/200）：
/// 4MB 时单流 17.3MB/s，8MB 时 22.5–23.8MB/s，与 Go sing-box 持平。
/// 窗口是信用上限而非预分配，实际内存占用由 BDP 决定。
const STREAM_RECEIVE_WINDOW: u64 = 8 * 1024 * 1024;
/// 连接接收窗口：多条流并发时共享，取单流窗口的 2×。
const CONNECTION_RECEIVE_WINDOW: u64 = 16 * 1024 * 1024;
const MBPS_TO_BPS: u64 = 125_000;

#[derive(Debug, Clone)]
pub struct ObfsOptions {
    pub kind: String,
    pub password: String,
}

#[derive(Debug, Clone)]
pub struct Hysteria2Options {
    pub server: String,
    pub server_port: u16,
    pub password: String,
    pub up_mbps: u32,
    pub down_mbps: u32,
    pub server_name: String,
    pub insecure: bool,
    pub alpn: Vec<String>,
    pub obfs: Option<ObfsOptions>,
    pub udp_disabled: bool,
    pub routing_mark: u32,
    pub domain_resolver: Option<String>,
}

impl Hysteria2Options {
    /// 客户端上行带宽（bytes/s），用于 Brutal 初始速率与 auth 上报。
    pub fn send_bps(&self) -> u64 {
        u64::from(self.up_mbps) * MBPS_TO_BPS
    }

    pub fn from_config(outbound: &config::Outbound, default_mark: u32) -> Result<Self> {
        if outbound.server.is_empty() {
            bail!("hysteria2 outbound requires server");
        }
        if outbound.server_port == 0 {
            bail!("hysteria2 outbound requires server_port");
        }
        if !outbound.tls.enabled {
            bail!("hysteria2 outbound requires tls.enabled");
        }
        let alpn = if outbound.tls.alpn.0.is_empty() {
            vec!["h3".to_string()]
        } else {
            outbound.tls.alpn.0.clone()
        };
        let udp_disabled = !outbound.network.is_empty() && !outbound.network.contains("udp");
        let obfs = if outbound.obfs.kind.is_empty() {
            None
        } else {
            if outbound.obfs.kind != "salamander" {
                bail!(
                    "hysteria2 obfs type \"{}\" is not supported (only salamander)",
                    outbound.obfs.kind
                );
            }
            Some(ObfsOptions {
                kind: outbound.obfs.kind.clone(),
                password: outbound.obfs.password.clone(),
            })
        };
        if !outbound.server_ports.is_empty() {
            log::warn("hysteria2 server_ports (port hopping) is not supported, using server_port");
        }
        Ok(Self {
            server: outbound.server.clone(),
            server_port: outbound.server_port,
            password: outbound.password.clone(),
            up_mbps: outbound.up_mbps,
            down_mbps: outbound.down_mbps,
            server_name: outbound.tls.server_name.clone(),
            insecure: outbound.tls.insecure,
            alpn,
            obfs,
            udp_disabled,
            routing_mark: if outbound.routing_mark != 0 {
                outbound.routing_mark
            } else {
                default_mark
            },
            domain_resolver: if outbound.domain_resolver.is_empty() {
                None
            } else {
                Some(outbound.domain_resolver.clone())
            },
        })
    }
}

/// 单调时钟基准（毫秒），用于判断连接是否长时间没有任何成功活动。
fn monotonic_millis() -> u64 {
    static BASE: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    BASE.get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis() as u64
}

/// UDP datagram 发送错误是否意味着"这条连接已经不可用"（值得重连）。
///
/// quinn 的 `send_datagram` 在发送缓冲满时会**丢弃最旧的 datagram 并返回 Ok**
/// （`datagrams().send(data, true)`），所以不存在"缓冲满"错误；真正需要重连的是
/// 连接丢失。`TooLarge`/`Disabled`/`UnsupportedByPeer` 是配置问题，重连也没用。
fn datagram_error_is_fatal(error: &quinn::SendDatagramError) -> bool {
    matches!(error, quinn::SendDatagramError::ConnectionLost(_))
}

/// UDP 发送统计：给健康日志/排障用。
#[derive(Default)]
struct UdpCounters {
    sent: AtomicU64,
    errors: AtomicU64,
}

/// 一条已经完成鉴权、可复用的 QUIC 连接。
pub struct Hysteria2Connection {
    _endpoint: quinn::Endpoint,
    connection: quinn::Connection,
    /// 必须持有：最后一个 SendRequest drop 时 h3 会关闭整条 QUIC 连接。
    _keepalive: h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>,
    _driver: tokio::task::JoinHandle<()>,
    /// UDP 会话表：sessionID → 数据上报通道。
    udp_sessions: Arc<Mutex<HashMap<u32, tokio::sync::mpsc::Sender<Vec<u8>>>>>,
    next_session_id: Arc<AtomicU32>,
    udp_datagram_size: Option<usize>,
    _datagram_task: Option<tokio::task::JoinHandle<()>>,
    /// 连续 TCP 响应超时次数：达到阈值才判定连接不健康（单个慢目标不应触发重连）。
    consecutive_timeouts: AtomicU32,
    /// 最近一次 TCP 流成功收到响应帧的时间（单调毫秒）。
    last_success_ms: std::sync::atomic::AtomicU64,
    /// UDP 发送计数（排障用）。
    udp_counters: UdpCounters,
    /// UDP 活性看门狗（连接被 drop 时中止）。
    _udp_watchdog: Option<tokio::task::JoinHandle<()>>,
    /// 连接不健康标记（watchdog 与 TCP 超时共用）。
    unhealthy: Arc<AtomicBool>,
}

impl Drop for Hysteria2Connection {
    fn drop(&mut self) {
        if let Some(task) = self._udp_watchdog.take() {
            task.abort();
        }
    }
}

impl Hysteria2Connection {
    pub fn udp_enabled(&self) -> bool {
        self.udp_datagram_size.is_some()
    }
}

impl Hysteria2Connection {
    fn is_alive(&self) -> bool {
        !self.unhealthy.load(Ordering::Relaxed) && self.connection.close_reason().is_none()
    }

    /// 记录一次 TCP 响应超时；连续多次才判定连接不健康（避免慢目标引发重连风暴）。
    fn note_stream_timeout(&self, reason: &str) {
        let count = self.consecutive_timeouts.fetch_add(1, Ordering::Relaxed) + 1;
        // 长时间没有成功流量 + 本次超时：很可能是连接已死（服务端重启/链路切换），
        // 立即标记不健康让下一次请求重连；否则按连续超时次数判断，避免慢目标引发重连风暴。
        let idle_ms =
            monotonic_millis().saturating_sub(self.last_success_ms.load(Ordering::Relaxed));
        let stale = idle_ms > 5_000;
        if (stale || count >= 3) && !self.unhealthy.swap(true, Ordering::Relaxed) {
            log::warn(&format!(
                "hysteria2: QUIC connection marked unhealthy ({reason}, idle={idle_ms}ms, timeouts={count}); next request will reconnect"
            ));
        }
    }

    /// 任意 TCP 流成功收到响应帧后重置异常计数。
    fn note_stream_success(&self) {
        self.consecutive_timeouts.store(0, Ordering::Relaxed);
        self.last_success_ms
            .store(monotonic_millis(), Ordering::Relaxed);
    }
}

/// hysteria2 客户端：惰性建立并复用一条 QUIC 连接。
pub struct Hysteria2Client {
    options: Hysteria2Options,
    state: tokio::sync::Mutex<Option<Arc<Hysteria2Connection>>>,
    /// TLS/QUIC 客户端配置（含会话票据缓存）：跨重连复用，支持 TLS 恢复与 0-RTT。
    client_config: tokio::sync::Mutex<Option<quinn::ClientConfig>>,
    /// Brutal 拥塞控制的实时速率（bytes/s；0 = Reno fallback）。
    brutal: BrutalConfig,
    /// 单飞建连锁：同一时刻只允许一个协程建连，其它请求等待结果。
    connect_lock: tokio::sync::Mutex<()>,
    /// 建连完成（成功或失败）时唤醒等待者。
    connect_notify: tokio::sync::Notify,
    /// 最近一次建连失败（时间 + 错误摘要），用于把错误共享给同一批等待者。
    connect_error: tokio::sync::Mutex<Option<(std::time::Instant, String)>>,
}

impl Hysteria2Client {
    pub fn new(options: Hysteria2Options) -> Arc<Self> {
        let brutal = BrutalConfig::new(options.send_bps());
        Arc::new(Self {
            options,
            state: tokio::sync::Mutex::new(None),
            client_config: tokio::sync::Mutex::new(None),
            brutal,
            connect_lock: tokio::sync::Mutex::new(()),
            connect_notify: tokio::sync::Notify::new(),
            connect_error: tokio::sync::Mutex::new(None),
        })
    }

    pub fn options(&self) -> &Hysteria2Options {
        &self.options
    }

    pub fn brutal_rate(&self) -> u64 {
        self.brutal.rate()
    }

    async fn server_address(&self, resolver: &Resolver) -> Result<SocketAddr> {
        if let Ok(address) = self.options.server.parse::<IpAddr>() {
            return Ok(SocketAddr::new(address, self.options.server_port));
        }
        let addresses = resolver.resolve(&self.options.server).await?;
        let address = addresses
            .iter()
            .find(|address| address.is_ipv4())
            .or_else(|| addresses.first())
            .with_context(|| format!("resolve hysteria2 server {}", self.options.server))?;
        Ok(SocketAddr::new(*address, self.options.server_port))
    }

    /// 获取可复用的 QUIC 连接；连接失效时单飞重建，避免并发请求各自握手/重试。
    async fn connection(&self, resolver: &Resolver) -> Result<Arc<Hysteria2Connection>> {
        loop {
            if let Some(connection) = self.state.lock().await.as_ref() {
                if connection.is_alive() {
                    return Ok(connection.clone());
                }
                log::debug("hysteria2: reconnecting (previous QUIC connection closed)");
            }

            // 只有拿到 connect_lock 的协程负责建连；其它协程等通知。
            let Ok(_connector) = self.connect_lock.try_lock() else {
                tokio::select! {
                    _ = self.connect_notify.notified() => {}
                    _ = tokio::time::sleep(Duration::from_secs(CONNECT_TIMEOUT.as_secs() + 2)) => {}
                }
                // 同一批等待者共享最近一次失败，避免失败风暴时各自重试。
                if let Some((at, message)) = self.connect_error.lock().await.as_ref() {
                    if at.elapsed() < Duration::from_secs(2) {
                        return Err(anyhow::anyhow!("{message}"));
                    }
                }
                continue;
            };

            // 拿到建连锁后再确认一次（前一个建连者可能刚刚成功）。
            if let Some(connection) = self.state.lock().await.as_ref() {
                if connection.is_alive() {
                    return Ok(connection.clone());
                }
            }
            log::debug("hysteria2: establishing new QUIC connection (single-flight)");
            let result = tokio::time::timeout(CONNECT_TIMEOUT, self.connect(resolver)).await;
            let result = match result {
                Ok(result) => result,
                Err(_) => Err(anyhow::anyhow!(
                    "hysteria2: connect timeout after {}s",
                    CONNECT_TIMEOUT.as_secs()
                )),
            };
            match result {
                Ok(connection) => {
                    *self.state.lock().await = Some(connection.clone());
                    *self.connect_error.lock().await = None;
                    self.connect_notify.notify_waiters();
                    return Ok(connection);
                }
                Err(err) => {
                    *self.connect_error.lock().await =
                        Some((std::time::Instant::now(), format!("{err:#}")));
                    self.connect_notify.notify_waiters();
                    return Err(err);
                }
            }
        }
    }

    fn build_client_config(&self) -> Result<quinn::ClientConfig> {
        let mut rustls_config = crate::tls_client::build_client_config(
            &self.options.server_name,
            self.options.insecure,
            &self.options.alpn,
        )?;
        // 允许 QUIC 0-RTT：rustls 需要显式开启，quinn 才会在会话恢复时尝试 0-RTT。
        rustls_config.enable_early_data = true;
        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(rustls_config)
            .context("build quinn crypto config")?;
        let mut client_config = quinn::ClientConfig::new(Arc::new(quic_crypto));
        let mut transport = quinn::TransportConfig::default();
        transport.max_idle_timeout(Some(
            MAX_IDLE_TIMEOUT
                .try_into()
                .context("hysteria2 idle timeout")?,
        ));
        transport.keep_alive_interval(Some(KEEP_ALIVE_INTERVAL));
        transport.stream_receive_window(
            STREAM_RECEIVE_WINDOW
                .try_into()
                .context("hysteria2 stream window")?,
        );
        transport.receive_window(
            CONNECTION_RECEIVE_WINDOW
                .try_into()
                .context("hysteria2 connection window")?,
        );
        // Brutal 拥塞控制：速率可在连接建立后由 auth 响应动态更新。
        transport.congestion_controller_factory(Arc::new(BrutalControllerFactory::new(
            self.brutal.clone(),
        )));
        if !self.options.udp_disabled {
            transport.datagram_receive_buffer_size(Some(512 * 1024));
        }
        client_config.transport_config(Arc::new(transport));
        Ok(client_config)
    }

    /// 获取（并缓存）TLS/QUIC 客户端配置：复用同一份 rustls 会话票据缓存，
    /// 让重连走 TLS 恢复（1-RTT / 0-RTT），不再每次重新完整握手。
    async fn client_config(&self) -> Result<quinn::ClientConfig> {
        let mut guard = self.client_config.lock().await;
        if let Some(config) = guard.as_ref() {
            return Ok(config.clone());
        }
        let config = self.build_client_config()?;
        *guard = Some(config.clone());
        Ok(config)
    }

    async fn connect(&self, resolver: &Resolver) -> Result<Arc<Hysteria2Connection>> {
        let (endpoint, connection, authenticated) = self.establish(resolver).await?;
        log::info(&format!(
            "hysteria2: authenticated (udp_enabled={}, server_rx={}, rx_auto={})",
            authenticated.udp_enabled, authenticated.receive_bps, authenticated.rx_auto
        ));
        self.apply_brutal_control(&authenticated);
        let udp_datagram_size = if authenticated.udp_enabled {
            connection.max_datagram_size()
        } else {
            None
        };
        // 排障开关：CRASHCORE_QUIC_STATS=1 时每秒打印 RTT/cwnd/丢包/收发字节，
        // 用于定位「窗口/拥塞/MTU」类吞吐问题；不设置时没有任何额外开销。
        if std::env::var_os("CRASHCORE_QUIC_STATS").is_some() {
            let stats_conn = connection.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    if stats_conn.close_reason().is_some() {
                        break;
                    }
                    let s = stats_conn.stats();
                    log::info(&format!(
                        "quic stats: rtt={:?} min_rtt={:?} cwnd={} sent={} lost={} rx_bytes={} tx_bytes={}",
                        s.path.rtt,
                        s.path.min_rtt,
                        s.path.cwnd,
                        s.path.sent_packets,
                        s.path.lost_packets,
                        s.udp_rx.bytes,
                        s.udp_tx.bytes
                    ));
                }
            });
        }
        let unhealthy = Arc::new(AtomicBool::new(false));
        let udp_watchdog = spawn_udp_watchdog(connection.clone(), unhealthy.clone());
        let udp_sessions = Arc::new(Mutex::new(HashMap::new()));
        let udp_defragger = Arc::new(Mutex::new(UdpDefragger::new()));
        let datagram_task = if udp_datagram_size.is_some() {
            let connection = connection.clone();
            let sessions = udp_sessions.clone();
            let defragger = udp_defragger.clone();
            Some(tokio::spawn(async move {
                datagram_loop(connection, sessions, defragger).await;
            }))
        } else {
            None
        };
        log::debug(&format!(
            "hysteria2: udp datagram size={udp_datagram_size:?}"
        ));
        Ok(Arc::new(Hysteria2Connection {
            _endpoint: endpoint,
            connection,
            _keepalive: authenticated.keepalive,
            _driver: authenticated.driver,
            udp_sessions,
            next_session_id: Arc::new(AtomicU32::new(0)),
            udp_datagram_size,
            _datagram_task: datagram_task,
            consecutive_timeouts: AtomicU32::new(0),
            last_success_ms: std::sync::atomic::AtomicU64::new(monotonic_millis()),
            unhealthy,
            udp_counters: UdpCounters::default(),
            _udp_watchdog: Some(udp_watchdog),
        }))
    }

    /// 建立 QUIC 连接并完成 h3 鉴权。
    ///
    /// 会话票据缓存复用后可尝试 0-RTT；若服务端拒绝 0-RTT（鉴权失败），
    /// 自动回退一次完整握手，保证正确性。
    async fn establish(
        &self,
        resolver: &Resolver,
    ) -> Result<(quinn::Endpoint, quinn::Connection, AuthResult)> {
        let mut allow_0rtt = true;
        loop {
            let (endpoint, connection, used_0rtt) =
                self.establish_connection(resolver, allow_0rtt).await?;
            let auth_result =
                match tokio::time::timeout(AUTH_TIMEOUT, self.authenticate(&connection)).await {
                    Ok(result) => result,
                    Err(_) => Err(anyhow::anyhow!(
                        "hysteria2: authentication timeout after {}s",
                        AUTH_TIMEOUT.as_secs()
                    )),
                };
            match auth_result {
                Ok(authenticated) => return Ok((endpoint, connection, authenticated)),
                Err(err) if used_0rtt => {
                    log::warn(&format!(
                        "hysteria2: 0-RTT authentication failed ({err:#}), retrying with full handshake"
                    ));
                    connection.close(0u32.into(), b"0-rtt rejected");
                    drop(endpoint);
                    if allow_0rtt {
                        allow_0rtt = false;
                        continue;
                    }
                    return Err(err);
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// 只负责 QUIC 连接（不鉴权），返回是否使用了 0-RTT。
    async fn establish_connection(
        &self,
        resolver: &Resolver,
        allow_0rtt: bool,
    ) -> Result<(quinn::Endpoint, quinn::Connection, bool)> {
        if self.options.obfs.is_some() {
            bail!("hysteria2 obfs (salamander) is not implemented yet (M5 stage 3)");
        }
        let server_address = self.server_address(resolver).await?;
        log::info(&format!(
            "hysteria2: connecting to {} ({}:{})",
            server_address, self.options.server, self.options.server_port
        ));

        let socket = net::create_udp_client_socket(self.options.routing_mark)
            .context("create hysteria2 udp socket")?;
        let runtime = Arc::new(quinn::TokioRuntime);
        let mut endpoint =
            quinn::Endpoint::new(quinn::EndpointConfig::default(), None, socket, runtime)
                .context("create quinn endpoint")?;
        let client_config = self.client_config().await?;
        endpoint.set_default_client_config(client_config.clone());

        let server_name = if !self.options.server_name.is_empty() {
            self.options.server_name.clone()
        } else {
            self.options.server.clone()
        };
        let connecting = endpoint
            .connect_with(client_config, server_address, &server_name)
            .with_context(|| format!("start quic connection to {server_address}"))?;

        let (connection, used_0rtt) = if allow_0rtt {
            match connecting.into_0rtt() {
                Ok((connection, accepted)) => {
                    log::debug("hysteria2: attempting 0-RTT (session resumption)");
                    tokio::spawn(async move {
                        if accepted.await {
                            log::debug("hysteria2: 0-RTT accepted by server");
                        } else {
                            log::warn("hysteria2: 0-RTT rejected by server");
                        }
                    });
                    (connection, true)
                }
                Err(connecting) => (
                    tokio::time::timeout(HANDSHAKE_TIMEOUT, connecting)
                        .await
                        .context("quic handshake timeout")?
                        .context("quic handshake")?,
                    false,
                ),
            }
        } else {
            (
                tokio::time::timeout(HANDSHAKE_TIMEOUT, connecting)
                    .await
                    .context("quic handshake timeout")?
                    .context("quic handshake")?,
                false,
            )
        };
        log::debug(&format!(
            "hysteria2: quic connected, remote={server_address}, 0-rtt={used_0rtt}"
        ));
        Ok((endpoint, connection, used_0rtt))
    }

    async fn authenticate(&self, connection: &quinn::Connection) -> Result<AuthResult> {
        let quic_connection = h3_quinn::Connection::new(connection.clone());
        let (mut driver, mut send_request) = h3::client::new(quic_connection)
            .await
            .context("initialize h3 client")?;
        let driver = tokio::spawn(async move {
            let error = std::future::poll_fn(|context| driver.poll_close(context)).await;
            log::debug(&format!("hysteria2: h3 driver finished: {error:?}"));
        });

        let rx_bps = u64::from(self.options.down_mbps) * MBPS_TO_BPS;
        let padding = protocol::auth_request_padding();
        let request = http::Request::builder()
            .method(http::Method::POST)
            .uri(format!(
                "https://{}{}",
                protocol::URL_HOST,
                protocol::URL_PATH
            ))
            .header(protocol::HEADER_AUTH, &self.options.password)
            .header(protocol::HEADER_CC_RX, rx_bps.to_string())
            .header(
                protocol::HEADER_PADDING,
                String::from_utf8_lossy(&padding).to_string(),
            )
            .body(())
            .context("build hysteria2 auth request")?;
        let mut stream = send_request
            .send_request(request)
            .await
            .context("send hysteria2 auth request")?;
        let response = stream
            .recv_response()
            .await
            .context("read hysteria2 auth response")?;
        let status = response.status().as_u16();
        if status != protocol::STATUS_AUTH_OK {
            bail!("hysteria2 authentication failed, status code: {status}");
        }
        let udp_enabled = response
            .headers()
            .get(protocol::HEADER_UDP_ENABLED)
            .and_then(|value| value.to_str().ok())
            .map(|value| value.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let cc_rx = response
            .headers()
            .get(protocol::HEADER_CC_RX)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("");
        let (server_rx, rx_auto) = if cc_rx.eq_ignore_ascii_case("auto") {
            (0, true)
        } else {
            (cc_rx.parse::<u64>().unwrap_or(0), false)
        };
        Ok(AuthResult {
            udp_enabled,
            receive_bps: server_rx,
            rx_auto,
            keepalive: send_request,
            driver,
        })
    }

    /// 根据 auth 响应设置 Brutal 速率（对齐 sing-quic 的 actualTx 规则）。
    ///
    /// - `server_rx` 为服务端接收带宽（0 = 未配置），客户端上报的 `up_mbps` 是上限；
    /// - 服务端明确要求自动探测（`rx_auto`）或速率不可用时，退化为 Reno fallback。
    fn apply_brutal_control(&self, authenticated: &AuthResult) {
        let send_bps = self.options.send_bps();
        let mut actual_tx = authenticated.receive_bps;
        if actual_tx == 0 || actual_tx > send_bps {
            actual_tx = send_bps;
        }
        let rate = if !authenticated.rx_auto && actual_tx > 0 {
            actual_tx
        } else {
            0
        };
        self.brutal.set_rate(rate);
        if rate > 0 {
            log::info(&format!(
                "hysteria2: congestion control = brutal (rate={} B/s, server_rx={}, rx_auto={})",
                rate, authenticated.receive_bps, authenticated.rx_auto
            ));
        } else {
            log::info(&format!(
                "hysteria2: congestion control = reno fallback (server requests auto bandwidth, server_rx={}, rx_auto={})",
                authenticated.receive_bps, authenticated.rx_auto
            ));
        }
    }

    /// 丢弃缓存的 QUIC 连接（仅当它仍是当前连接时），让下一次调用重新握手。
    fn invalidate_connection(&self, connection: &Arc<Hysteria2Connection>) {
        // 这里用同步 try_lock：调用方通常不持有 state 锁；拿不到就交给下一个请求处理。
        if let Ok(mut guard) = self.state.try_lock() {
            if let Some(current) = guard.as_ref() {
                if Arc::ptr_eq(current, connection) {
                    log::debug("hysteria2: cached QUIC connection invalidated, will reconnect");
                    *guard = None;
                }
            }
        }
    }

    /// 通过隧道建立一条 TCP 连接。
    ///
    /// 缓存的 QUIC 连接可能已被对端关闭但本地尚未感知；开流/等待响应失败时
    /// 丢弃缓存并重连一次（连接复用 + 快速恢复）。
    pub async fn dial_tcp(
        &self,
        destination: &Endpoint,
        resolver: &Resolver,
    ) -> Result<Hysteria2Stream> {
        let mut attempt = 0;
        loop {
            let connection = self.connection(resolver).await?;
            match self.dial_tcp_on(&connection, destination).await {
                Ok(stream) => return Ok(stream),
                Err(err) if attempt == 0 => {
                    log::warn(&format!(
                        "hysteria2: tcp stream to {destination} failed ({err:#}), reconnecting"
                    ));
                    self.invalidate_connection(&connection);
                    attempt += 1;
                    continue;
                }
                Err(err) => return Err(err),
            }
        }
    }

    async fn dial_tcp_on(
        &self,
        connection: &Arc<Hysteria2Connection>,
        destination: &Endpoint,
    ) -> Result<Hysteria2Stream> {
        let (mut send, recv) = connection
            .connection
            .open_bi()
            .await
            .context("hysteria2: open quic stream")?;
        let address = protocol::format_endpoint(destination);
        let padding = protocol::tcp_request_padding();
        let request = protocol::build_tcp_request(&address, &padding);
        send.write_all(&request)
            .await
            .context("hysteria2: write tcp request")?;
        log::debug(&format!("hysteria2: tcp stream to {destination} opened"));
        Ok(Hysteria2Stream {
            send,
            recv,
            owner: connection.clone(),
            response_timeout: Box::pin(tokio::time::sleep(TCP_REPLY_TIMEOUT)),
            response: ResponseState::Pending,
            response_buffer: Vec::new(),
            pending: Vec::new(),
            pending_offset: 0,
        })
    }
}

struct AuthResult {
    udp_enabled: bool,
    receive_bps: u64,
    rx_auto: bool,
    keepalive: h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>,
    driver: tokio::task::JoinHandle<()>,
}

impl Hysteria2Client {
    /// 打开一条 hysteria2 UDP 会话。
    pub async fn open_udp(
        &self,
        destination: &Endpoint,
        writer: Arc<UdpReturn>,
        resolver: &Resolver,
    ) -> Result<Hysteria2UdpSession> {
        let connection = self.connection(resolver).await?;
        let Some(datagram_size) = connection.udp_datagram_size else {
            bail!("hysteria2: UDP is disabled by server");
        };
        let session_id = connection.next_session_id.fetch_add(1, Ordering::Relaxed);
        // 有界队列：服务端→客户端的 UDP 如果客户端消费慢，不能无限堆内存，满则丢包。
        let (sender, mut receiver) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
        connection
            .udp_sessions
            .lock()
            .expect("hysteria2 udp session table poisoned")
            .insert(session_id, sender.clone());
        tokio::spawn(async move {
            while let Some(payload) = receiver.recv().await {
                if let Err(err) = writer.write_back(&payload).await {
                    log::debug(&format!("hysteria2: udp write back failed: {err}"));
                    break;
                }
            }
        });
        log::debug(&format!(
            "hysteria2: udp session {session_id} opened to {destination}"
        ));
        let destination = protocol::format_endpoint(destination);
        let mut address_length_varint = Vec::with_capacity(3);
        protocol::append_varint(&mut address_length_varint, destination.len() as u64);
        Ok(Hysteria2UdpSession {
            connection,
            session_id,
            destination,
            address_length_varint,
            packet_id: AtomicU16::new(0),
            max_datagram_size: datagram_size,
        })
    }
}

/// 接收 QUIC datagram 并按 session 分发（分片先重组）。
async fn datagram_loop(
    connection: quinn::Connection,
    sessions: Arc<Mutex<HashMap<u32, tokio::sync::mpsc::Sender<Vec<u8>>>>>,
    defragger: Arc<Mutex<UdpDefragger>>,
) {
    let mut dropped: u64 = 0;
    loop {
        let data = match connection.read_datagram().await {
            Ok(data) => data,
            Err(err) => {
                log::debug(&format!("hysteria2: datagram loop closed: {err}"));
                return;
            }
        };
        let Some(message) = UdpMessage::parse(&data) else {
            continue;
        };
        let complete = match defragger.lock() {
            Ok(mut defragger) => defragger.feed(message),
            Err(_) => None,
        };
        let Some(message) = complete else {
            continue;
        };
        let sender = sessions
            .lock()
            .expect("hysteria2 udp session table poisoned")
            .get(&message.session_id)
            .cloned();
        if let Some(sender) = sender {
            if let Err(err) = sender.try_send(message.data) {
                dropped = dropped.wrapping_add(1);
                if dropped <= 3 || dropped % 1000 == 0 {
                    log::debug(&format!(
                        "hysteria2: udp session receive queue full ({dropped} dropped): {err}"
                    ));
                }
            }
        }
    }
}

/// UDP 活性看门狗：持续发包但长时间收不到任何 UDP（含 QUIC ACK）时判定连接半死。
///
/// 背景：QUIC datagram 不可靠，发送侧缓冲满时会静默丢包；如果底层路径已经黑洞，
/// 发送仍会"成功"（写进队列），但没有 ACK 回来。TCP 有 `note_stream_timeout` 兜底，
/// UDP 没有，于是会一直黑洞到 QUIC 空闲超时（30s）。这里用"发了包但 15s 内没有任何
/// 收到的 UDP"作为信号，标记不健康让下一次请求重连。
fn spawn_udp_watchdog(
    connection: quinn::Connection,
    unhealthy: Arc<AtomicBool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        const INTERVAL: Duration = Duration::from_secs(5);
        const STALL: Duration = Duration::from_secs(15);
        let stats = connection.stats();
        let mut anchor_tx = stats.udp_tx.datagrams;
        let mut anchor_rx = stats.udp_rx.datagrams;
        let mut stalled_since: Option<std::time::Instant> = None;
        loop {
            tokio::time::sleep(INTERVAL).await;
            if unhealthy.load(Ordering::Relaxed) || connection.close_reason().is_some() {
                return;
            }
            let stats = connection.stats();
            if stats.udp_rx.datagrams > anchor_rx {
                // 收到任何 UDP（ACK/数据）就重置锚点。
                anchor_rx = stats.udp_rx.datagrams;
                anchor_tx = stats.udp_tx.datagrams;
                stalled_since = None;
                continue;
            }
            if stats.udp_tx.datagrams > anchor_tx {
                let since = *stalled_since.get_or_insert_with(std::time::Instant::now);
                if since.elapsed() >= STALL {
                    let sent = stats.udp_tx.datagrams.saturating_sub(anchor_tx);
                    if !unhealthy.swap(true, Ordering::Relaxed) {
                        log::warn(&format!(
                            "hysteria2: sent {sent} UDP datagrams in {}s without any response; marking connection unhealthy so the next request reconnects",
                            STALL.as_secs()
                        ));
                    }
                    return;
                }
            }
        }
    })
}

/// 一条 hysteria2 UDP 会话：每个 tproxy UDP 流一个 sessionID。
pub struct Hysteria2UdpSession {
    connection: Arc<Hysteria2Connection>,
    session_id: u32,
    destination: String,
    /// 目标地址编码后的长度 varint（预计算，避免每包重新编码）。
    address_length_varint: Vec<u8>,
    packet_id: AtomicU16,
    max_datagram_size: usize,
}

impl Hysteria2UdpSession {
    /// 构造一个 UDP 消息帧（header + payload 一次成包，避免中间 UdpMessage clone）。
    fn build_datagram(
        &self,
        packet_id: u16,
        fragment_id: u8,
        fragment_count: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            8 + self.address_length_varint.len() + self.destination.len() + payload.len(),
        );
        out.extend_from_slice(&self.session_id.to_be_bytes());
        out.extend_from_slice(&packet_id.to_be_bytes());
        out.push(fragment_id);
        out.push(fragment_count);
        out.extend_from_slice(&self.address_length_varint);
        out.extend_from_slice(self.destination.as_bytes());
        out.extend_from_slice(payload);
        out
    }

    /// 同步发送：quinn 的 `send_datagram` 本身不等待 IO，收包循环里内联调用即可，
    /// 不必为每包付一次任务唤醒（`send` 保留给需要 async 签名的调用方）。
    pub fn send_now(&self, payload: &[u8]) -> std::io::Result<()> {
        if payload.len() > packet::MAX_DATAGRAM_DATA {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "hysteria2 udp payload exceeds max size",
            ));
        }
        let packet_id = self.packet_id.fetch_add(1, Ordering::Relaxed) % u16::MAX;
        let header_size = 8 + self.address_length_varint.len() + self.destination.len();
        let capacity = self.max_datagram_size.saturating_sub(header_size).max(1);
        if payload.len() <= capacity {
            let datagram = self.build_datagram(packet_id, 0, 1, payload);
            self.send_datagram(datagram)?;
            return Ok(());
        }
        let total = payload.len().div_ceil(capacity);
        for (index, chunk) in payload.chunks(capacity).enumerate() {
            let datagram = self.build_datagram(packet_id, index as u8, total as u8, chunk);
            self.send_datagram(datagram)?;
        }
        Ok(())
    }

    /// 发送一条 QUIC datagram；致命错误时把连接标记为不健康（下一次请求重连）。
    fn send_datagram(&self, datagram: Vec<u8>) -> std::io::Result<()> {
        match self
            .connection
            .connection
            .send_datagram(bytes::Bytes::from(datagram))
        {
            Ok(()) => {
                self.connection
                    .udp_counters
                    .sent
                    .fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Err(error) => {
                self.connection
                    .udp_counters
                    .errors
                    .fetch_add(1, Ordering::Relaxed);
                let fatal = datagram_error_is_fatal(&error);
                if fatal && !self.connection.unhealthy.swap(true, Ordering::Relaxed) {
                    log::warn(&format!(
                        "hysteria2: udp send failed ({error}); marking connection unhealthy so the next request reconnects"
                    ));
                }
                Err(std::io::Error::other(error))
            }
        }
    }

    pub async fn send(&self, payload: &[u8]) -> std::io::Result<()> {
        self.send_now(payload)
    }
}

impl Drop for Hysteria2UdpSession {
    fn drop(&mut self) {
        if let Ok(mut sessions) = self.connection.udp_sessions.lock() {
            sessions.remove(&self.session_id);
        }
        log::debug(&format!(
            "hysteria2: udp session {} closed",
            self.session_id
        ));
    }
}

/// 通过 hysteria2 隧道转发的一条 TCP 连接（QUIC 双向流）。
#[derive(Debug)]
enum ResponseState {
    /// 还没读到服务端 TCP 响应帧。
    Pending,
    /// 响应帧已确认成功。
    Ready,
    /// 服务端返回错误（消息内容）。
    Failed(String),
}

pub struct Hysteria2Stream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    /// 所属连接：响应超时时只标记「不健康」，不打断其他流。
    owner: Arc<Hysteria2Connection>,
    /// TCP 响应帧等待超时（懒解析期间生效）。
    response_timeout: std::pin::Pin<Box<tokio::time::Sleep>>,
    response: ResponseState,
    /// 已读出但还没解析完的响应帧字节。
    response_buffer: Vec<u8>,
    /// 响应帧之后多读出来的应用数据（需要先返回给调用方）。
    pending: Vec<u8>,
    pending_offset: usize,
}

impl Hysteria2Stream {
    /// 尝试从缓冲区解析 TCP 响应帧；返回 Some(总消耗字节数或错误消息)。
    fn parse_response(&self) -> Option<Result<usize, String>> {
        let buffer = &self.response_buffer;
        if buffer.is_empty() {
            return None;
        }
        let status = buffer[0];
        let mut offset = 1;
        let (message_len, used) = protocol::read_varint(&buffer[offset..])?;
        offset += used;
        let message_len = message_len as usize;
        if message_len > protocol::MAX_MESSAGE_LENGTH {
            return Some(Err("invalid tcp response message length".to_string()));
        }
        if buffer.len() < offset + message_len {
            return None;
        }
        let message = String::from_utf8_lossy(&buffer[offset..offset + message_len]).to_string();
        offset += message_len;
        let (padding_len, used) = protocol::read_varint(&buffer[offset..])?;
        offset += used;
        let padding_len = padding_len as usize;
        if padding_len > protocol::MAX_PADDING_LENGTH {
            return Some(Err("invalid tcp response padding length".to_string()));
        }
        if buffer.len() < offset + padding_len {
            return None;
        }
        offset += padding_len;
        if status != 0 {
            return Some(Err(if message.is_empty() {
                "tcp request rejected by server".to_string()
            } else {
                message
            }));
        }
        Some(Ok(offset))
    }
}

impl tokio::io::AsyncRead for Hysteria2Stream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = &mut *self;
        loop {
            match &this.response {
                ResponseState::Failed(message) => {
                    return std::task::Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        format!("hysteria2 remote error: {message}"),
                    )));
                }
                ResponseState::Ready => {
                    if this.pending_offset < this.pending.len() {
                        let remaining = &this.pending[this.pending_offset..];
                        let length = remaining.len().min(buffer.remaining());
                        buffer.put_slice(&remaining[..length]);
                        this.pending_offset += length;
                        return std::task::Poll::Ready(Ok(()));
                    }
                    return tokio::io::AsyncRead::poll_read(
                        std::pin::Pin::new(&mut this.recv),
                        context,
                        buffer,
                    );
                }
                ResponseState::Pending => {
                    if let Some(result) = this.parse_response() {
                        match result {
                            Ok(consumed) => {
                                this.pending = this.response_buffer[consumed..].to_vec();
                                this.pending_offset = 0;
                                this.response = ResponseState::Ready;
                                this.owner.note_stream_success();
                                continue;
                            }
                            Err(message) => {
                                this.response = ResponseState::Failed(message.clone());
                                return std::task::Poll::Ready(Err(std::io::Error::new(
                                    std::io::ErrorKind::ConnectionReset,
                                    format!("hysteria2 remote error: {message}"),
                                )));
                            }
                        }
                    }
                    let mut temporary = [0u8; 512];
                    let mut read_buffer = tokio::io::ReadBuf::new(&mut temporary);
                    match tokio::io::AsyncRead::poll_read(
                        std::pin::Pin::new(&mut this.recv),
                        context,
                        &mut read_buffer,
                    ) {
                        std::task::Poll::Pending => {
                            // 等响应帧超时：只让当前流失败，并把连接标记为不健康（后续请求重连）。
                            if std::future::Future::poll(this.response_timeout.as_mut(), context)
                                .is_ready()
                            {
                                this.owner.note_stream_timeout("tcp response timeout");
                                return std::task::Poll::Ready(Err(std::io::Error::new(
                                    std::io::ErrorKind::TimedOut,
                                    "hysteria2 tcp response timeout",
                                )));
                            }
                            return std::task::Poll::Pending;
                        }
                        std::task::Poll::Ready(Err(err)) => {
                            return std::task::Poll::Ready(Err(err))
                        }
                        std::task::Poll::Ready(Ok(())) => {
                            let filled = read_buffer.filled();
                            if filled.is_empty() {
                                this.response = ResponseState::Failed(
                                    "connection closed before tcp response".to_string(),
                                );
                                continue;
                            }
                            this.response_buffer.extend_from_slice(filled);
                        }
                    }
                }
            }
        }
    }
}

impl tokio::io::AsyncWrite for Hysteria2Stream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        buffer: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if let ResponseState::Failed(message) = &self.response {
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                format!("hysteria2 remote error: {message}"),
            )));
        }
        tokio::io::AsyncWrite::poll_write(std::pin::Pin::new(&mut self.send), context, buffer)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        tokio::io::AsyncWrite::poll_flush(std::pin::Pin::new(&mut self.send), context)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        tokio::io::AsyncWrite::poll_shutdown(std::pin::Pin::new(&mut self.send), context)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outbound_json() -> serde_json::Value {
        serde_json::json!({
            "type": "hysteria2",
            "tag": "node",
            "server": "zrco.cc",
            "server_port": 443,
            "password": "secret",
            "up_mbps": 100,
            "down_mbps": 100,
            "tls": { "enabled": true, "server_name": "zrco.cc", "insecure": true, "alpn": ["h3"] }
        })
    }

    #[test]
    fn options_from_config() {
        let outbound: config::Outbound = serde_json::from_value(outbound_json()).unwrap();
        let options = Hysteria2Options::from_config(&outbound, 7894).unwrap();
        assert_eq!(options.server, "zrco.cc");
        assert_eq!(options.server_port, 443);
        assert_eq!(options.routing_mark, 7894);
        assert!(!options.udp_disabled);
        assert_eq!(options.alpn, vec!["h3".to_string()]);
        assert_eq!(options.up_mbps, 100);
    }

    #[test]
    fn fatal_datagram_errors_are_connection_lost_only() {
        let lost = quinn::SendDatagramError::ConnectionLost(quinn::ConnectionError::TimedOut);
        assert!(datagram_error_is_fatal(&lost));
        assert!(!datagram_error_is_fatal(
            &quinn::SendDatagramError::TooLarge
        ));
        assert!(!datagram_error_is_fatal(
            &quinn::SendDatagramError::Disabled
        ));
        assert!(!datagram_error_is_fatal(
            &quinn::SendDatagramError::UnsupportedByPeer
        ));
    }

    #[test]
    fn tls_is_required() {
        let mut value = outbound_json();
        value["tls"]["enabled"] = serde_json::json!(false);
        let outbound: config::Outbound = serde_json::from_value(value).unwrap();
        assert!(Hysteria2Options::from_config(&outbound, 0).is_err());
    }

    #[test]
    fn unknown_obfs_is_rejected() {
        let mut value = outbound_json();
        value["obfs"] = serde_json::json!({"type": "other", "password": "x"});
        let outbound: config::Outbound = serde_json::from_value(value).unwrap();
        assert!(Hysteria2Options::from_config(&outbound, 0).is_err());
    }

    #[test]
    fn network_tcp_only_disables_udp() {
        let mut value = outbound_json();
        value["network"] = serde_json::json!("tcp");
        let outbound: config::Outbound = serde_json::from_value(value).unwrap();
        let options = Hysteria2Options::from_config(&outbound, 0).unwrap();
        assert!(options.udp_disabled);
    }
}
