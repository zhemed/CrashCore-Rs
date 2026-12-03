//! 入站公共处理：拿到连接/数据报 + 元数据后，按路由决策转发。

use std::sync::Arc;

use tokio::net::TcpStream;

use crate::log;
use crate::router::{ConnMeta, RouteDecision, Router};

/// 处理一条 TCP 连接（tproxy / direct / mixed 共用）。
pub async fn handle_tcp(router: Arc<Router>, meta: ConnMeta, mut stream: TcpStream) {
    match router.decide(&meta) {
        RouteDecision::HijackDns => {
            log::info(&format!(
                "hijack dns over tcp from {} via inbound[{}]",
                meta.source, meta.inbound
            ));
            let ctx = meta.dns_context();
            let dns = router.dns();
            if let Err(err) = dns.handle_tcp_connection(stream, &ctx).await {
                log::debug(&format!("dns tcp connection closed: {err}"));
            }
        }
        RouteDecision::Reject => {
            log::debug(&format!(
                "reject {} -> {} via inbound[{}]",
                meta.source, meta.destination, meta.inbound
            ));
            // 直接 drop，RST 由内核发出。
        }
        RouteDecision::Route(outbound) => {
            let destination = meta.destination.clone();
            let resolver = router.resolver_for(&outbound);
            match outbound.dial_tcp(&destination, &resolver).await {
                Ok(mut upstream) => {
                    let result = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
                    if let Err(err) = result {
                        log::debug(&format!(
                            "connection {} -> {} via outbound[{}] closed: {err}",
                            meta.source,
                            destination,
                            outbound.tag()
                        ));
                    }
                }
                Err(err) => {
                    log::error(&format!(
                        "outbound[{}] connection to {} failed: {err:#}",
                        outbound.tag(),
                        destination
                    ));
                }
            }
        }
    }
}
