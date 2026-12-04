//! QUIC 0-RTT（TLS 会话恢复）集成测试。
//!
//! 本测试不依赖 hysteria2 服务端，只验证内核所用的 quinn/rustls 组合：
//! 1. 复用同一份 `ClientConfig`（内核里的 `client_config()` 缓存）时，
//!    第二次连接会携带 TLS 会话票据并尝试 0-RTT；
//! 2. 服务端允许 early data（`max_early_data_size = u32::MAX`）时，
//!    `ZeroRttAccepted` 解析为 true，且 0-RTT 流数据可以正常到达服务端。
//!
//! 官方 sing-box 服务端目前未开启 `Allow0RTT`，所以线上会走 «0-RTT 不可用 → 正常握手»
//! 的分支；本测试用于证明客户端侧 0-RTT 管线本身是正确的。

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use quinn::rustls;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

fn manifest_dir() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn load_cert() -> CertificateDer<'static> {
    let der = std::fs::read(manifest_dir().join("tests/fixtures/tls/cert.der")).unwrap();
    CertificateDer::from(der)
}

fn load_key() -> PrivateKeyDer<'static> {
    let der = std::fs::read(manifest_dir().join("tests/fixtures/tls/key.der")).unwrap();
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der))
}

#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn server_endpoint() -> quinn::Endpoint {
    let mut server_config = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![load_cert()], load_key())
        .unwrap();
    server_config.alpn_protocols = vec![b"h3".to_vec()];
    // 允许客户端发送 0-RTT 数据（QUIC 只允许 0 或 u32::MAX）。
    server_config.max_early_data_size = u32::MAX;
    let quic_server = quinn::crypto::rustls::QuicServerConfig::try_from(server_config).unwrap();
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(quic_server));
    server.transport_config(Arc::new(quinn::TransportConfig::default()));
    quinn::Endpoint::server(server, "127.0.0.1:0".parse().unwrap()).unwrap()
}

fn client_config() -> quinn::ClientConfig {
    let mut rustls_config =
        crashcore::tls_client::build_client_config("0rtt.test", true, &["h3".to_string()]).unwrap();
    rustls_config.enable_early_data = true;
    let quic_client = quinn::crypto::rustls::QuicClientConfig::try_from(rustls_config).unwrap();
    quinn::ClientConfig::new(Arc::new(quic_client))
}

#[tokio::test]
async fn session_resumption_enables_zero_rtt() {
    let server = server_endpoint();
    let server_addr = server.local_addr().unwrap();

    // 服务端：接受连接并读取流数据；保持连接直到对端关闭。
    let early_data_bytes = Arc::new(AtomicUsize::new(0));
    let server_counter = early_data_bytes.clone();
    let server_task = tokio::spawn(async move {
        while let Some(incoming) = server.accept().await {
            let Ok(connection) = incoming.await else {
                continue;
            };
            let counter = server_counter.clone();
            tokio::spawn(async move {
                while let Ok((_send, mut recv)) = connection.accept_bi().await {
                    let mut buffer = [0u8; 512];
                    if let Ok(Some(size)) = recv.read(&mut buffer).await {
                        counter.fetch_add(size, Ordering::Relaxed);
                    }
                }
                let _ = connection.closed().await;
            });
        }
    });

    let client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let config = client_config();

    // 第一次连接：完整握手，等待服务端下发 NewSessionTicket。
    let connection = client
        .connect_with(config.clone(), server_addr, "0rtt.test")
        .unwrap()
        .await
        .expect("first handshake");
    let (mut send, _recv) = connection.open_bi().await.unwrap();
    send.write_all(b"first-flight").await.unwrap();
    send.finish().unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    connection.close(0u32.into(), b"done");
    tokio::time::sleep(Duration::from_millis(100)).await;

    // 第二次连接：同一份 ClientConfig（会话票据缓存），应能进入 0-RTT。
    let connecting = client
        .connect_with(config, server_addr, "0rtt.test")
        .expect("start second connection");
    let (connection, accepted) = connecting
        .into_0rtt()
        .expect("0-RTT should be attempted after session resumption");
    // 0-RTT 流：握手完成前发送的数据。
    let (mut send, _recv) = connection.open_bi().await.unwrap();
    send.write_all(b"0-rtt-data").await.unwrap();
    send.finish().unwrap();
    assert!(accepted.await, "server should accept 0-RTT early data");
    connection.close(0u32.into(), b"done");
    client.wait_idle().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let received = early_data_bytes.load(Ordering::Relaxed);
    assert!(
        received >= b"0-rtt-data".len(),
        "0-RTT 数据应到达服务端，实际收到 {received} 字节"
    );
    server_task.abort();
}
