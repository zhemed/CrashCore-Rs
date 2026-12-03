//! 入站公共处理：拿到连接/数据报 + 元数据后，按路由决策转发。

use std::sync::Arc;

use tokio::net::TcpStream;

use crate::log;
use crate::net::PrefixedStream;
use crate::router::{ConnMeta, RouteDecision, Router};

/// 处理一条 TCP 连接（tproxy 用；路由匹配过程中会执行 sniff）。
pub async fn handle_tcp(router: Arc<Router>, mut meta: ConnMeta, mut stream: TcpStream) {
    let (decision, prefetched) = router.decide_tcp(&mut meta, &mut stream).await;
    match decision {
        RouteDecision::HijackDns => {
            log::info(&format!(
                "hijack dns over tcp from {} via inbound[{}]",
                meta.source, meta.inbound
            ));
            let ctx = meta.dns_context();
            let dns = router.dns();
            let client = PrefixedStream::new(prefetched, stream);
            if let Err(err) = dns.handle_tcp_connection(client, &ctx).await {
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
                    let mut client = PrefixedStream::new(prefetched, stream);
                    let result = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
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
