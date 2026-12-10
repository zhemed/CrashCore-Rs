//! 运行期：构建路由、启动入站、等待信号。

use std::net::UdpSocket;
use std::sync::Arc;

use anyhow::{bail, Result};

use crate::config;
use crate::dns::DnsService;
use crate::inbound;
use crate::log;
use crate::router::Router;
use crate::ruleset::RuleSetStore;
use crate::validate;
use crate::KERNEL_VERSION;

pub struct App {
    router: Arc<Router>,
    config: config::Config,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl App {
    pub fn build(config: config::Config) -> Result<Self> {
        validate::validate(&config)?;
        let rule_sets = Arc::new(RuleSetStore::load(&config.route)?);
        let dns = Arc::new(DnsService::new(
            &config.dns,
            &config.route,
            rule_sets.clone(),
        )?);
        let router = Arc::new(Router::new(&config, dns, rule_sets)?);
        Ok(Self {
            router,
            config,
            tasks: Vec::new(),
        })
    }

    pub fn start(&mut self) -> Result<()> {
        for options in &self.config.inbounds {
            let tasks = match options.kind.as_str() {
                "tproxy" => inbound::tproxy::start(self.router.clone(), options)?,
                "direct" => inbound::direct::start(self.router.clone(), options)?,
                "mixed" => inbound::mixed::start(self.router.clone(), options)?,
                other => bail!("inbound type \"{other}\" is not supported by this kernel"),
            };
            self.tasks.extend(tasks);
        }
        Ok(())
    }

    pub async fn wait(self) {
        wait_for_shutdown_signal().await;
        for task in &self.tasks {
            task.abort();
        }
        log::info("CrashCore-Rs stopped");
    }
}

async fn wait_for_shutdown_signal() {
    let mut sigterm = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
    {
        Ok(signal) => signal,
        Err(err) => {
            log::error(&format!("install SIGTERM handler failed: {err}"));
            std::future::pending::<()>().await;
            return;
        }
    };
    tokio::select! {
        _ = sigterm.recv() => log::info("received SIGTERM, shutting down"),
        _ = tokio::signal::ctrl_c() => log::info("received SIGINT, shutting down"),
    }
}

/// 周期健康日志：RSS / 线程 / fd 趋势，崩溃后可回溯资源变化。
fn spawn_health_logger() {
    // 60s 一次：除了观察 RSS，也顺带做 OOM 兜底（默认超过 200MB 主动退出让守护重启）。
    let max_rss_mb = std::env::var("CRASHCORE_MAX_RSS_MB")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(200);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
        interval.tick().await;
        loop {
            interval.tick().await;
            let snapshot = crate::crash::health_snapshot();
            log::info(&format!("health: {snapshot}"));
            if max_rss_mb > 0 {
                if let Some(rss_kb) = crate::crash::current_rss_kb() {
                    if rss_kb > max_rss_mb.saturating_mul(1024) {
                        log::error(&format!(
                            "memory watchdog: rss={rss_kb}kB > {max_rss_mb}MB, exiting for supervisor restart"
                        ));
                        std::process::exit(1);
                    }
                }
            }
        }
    });
}

/// 当前默认路由的源 IPv4（UDP connect 不会发包，只用于探测路由源地址）。
fn current_wan_ip() -> Option<std::net::IpAddr> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("223.5.5.5:53").ok()?;
    socket.local_addr().ok().map(|address| address.ip())
}

/// WAN/默认路由变化时清空 DNS 缓存与上游连接池，避免旧连接/负缓存拖住故障。
fn spawn_wan_monitor(router: Arc<Router>) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
        interval.tick().await;
        let mut last = current_wan_ip();
        loop {
            interval.tick().await;
            let now = current_wan_ip();
            if let (Some(previous), Some(current)) = (last, now) {
                if previous != current {
                    log::info(&format!(
                        "wan source changed {previous} -> {current}, clearing dns caches/pools"
                    ));
                    router.dns().clear_caches();
                    crate::dns::upstream::clear_pools().await;
                }
            }
            if now.is_some() {
                last = now;
            }
        }
    });
}

/// `run` 命令入口：初始化日志、校验配置、启动入站、等待退出。
pub async fn run(config: config::Config) -> Result<()> {
    log::init(&config.log.level, config.log.timestamp);
    crate::crash::init();
    spawn_health_logger();
    let mut app = App::build(config)?;
    log::info(&format!(
        "CrashCore-Rs {KERNEL_VERSION} starting, {} inbound(s), {} outbound(s)",
        app.config.inbounds.len(),
        app.config.outbounds.len()
    ));
    app.start()?;
    spawn_wan_monitor(app.router.clone());
    log::info("CrashCore-Rs started");
    app.wait().await;
    Ok(())
}
