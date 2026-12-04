//! 运行期：构建路由、启动入站、等待信号。

use std::sync::Arc;

use anyhow::{bail, Result};

use crate::config;
use crate::dns::DnsService;
use crate::inbound;
use crate::log;
use crate::router::Router;
use crate::ruleset::RuleSetStore;
use crate::validate;
use crate::{KERNEL_VERSION, VERSION};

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
        log::info("sing-box stopped");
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
    tokio::spawn(async {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(600));
        interval.tick().await;
        loop {
            interval.tick().await;
            log::info(&format!("health: {}", crate::crash::health_snapshot()));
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
        "sing-box {VERSION} (rust kernel {KERNEL_VERSION}) starting, {} inbound(s), {} outbound(s)",
        app.config.inbounds.len(),
        app.config.outbounds.len()
    ));
    app.start()?;
    log::info("sing-box started");
    app.wait().await;
    Ok(())
}
