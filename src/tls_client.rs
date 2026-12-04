//! rustls 客户端配置：ALPN、insecure 校验、SNI（hysteria2 与 DNS over TLS/HTTPS 共用）。

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use anyhow::{Context, Result};
use quinn::rustls;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};

/// 已构建的 rustls 客户端配置缓存。
///
/// DNS DoH/DoT 每次查询都会调用构建函数；重建 112 张根证书信任库开销不小，
/// 配置本身只与 (insecure, alpn) 有关，缓存后可消除每次查询的固定 CPU。
static CONFIG_CACHE: OnceLock<Mutex<HashMap<String, Arc<rustls::ClientConfig>>>> = OnceLock::new();

/// 跳过证书校验（对应配置 `tls.insecure: true`，管理器会默认强制开启）。
#[derive(Debug)]
struct NoCertificateVerification {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

/// ring 后端没有后量子算法支持，但 hysteria2 不需要 PQ；这里用 allow(deprecated) 固定算法集。
#[allow(deprecated)]
fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

impl NoCertificateVerification {
    fn new() -> Self {
        Self {
            provider: crypto_provider(),
        }
    }
}

impl rustls::client::danger::ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// 构建 hysteria2 的 rustls 客户端配置（ALPN 默认 h3）。
pub fn build_client_config(
    server_name: &str,
    insecure: bool,
    alpn: &[String],
) -> Result<rustls::ClientConfig> {
    let provider = crypto_provider();
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .context("initialize rustls protocol versions")?;
    let mut config = if insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification::new()))
            .with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        let mut added = 0usize;
        for certificate in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
            if roots.add(certificate.clone()).is_ok() {
                added += 1;
            }
        }
        if added == 0 {
            anyhow::bail!("failed to load webpki root certificates");
        }
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    // 空列表表示不设置 ALPN（DoT 不需要）；hysteria2 解析配置时会显式补默认 h3。
    let protocols: Vec<Vec<u8>> = alpn.iter().map(|item| item.as_bytes().to_vec()).collect();
    config.alpn_protocols = protocols;
    // 避免未使用的参数告警：SNI 由 quinn 的 connect(server_name) 提供。
    let _ = server_name;
    Ok(config)
}

/// 构建（并缓存）rustls 客户端配置；返回 Arc 便于 tokio-rustls 复用。
pub fn build_client_config_cached(
    server_name: &str,
    insecure: bool,
    alpn: &[String],
) -> Result<Arc<rustls::ClientConfig>> {
    let key = format!("{insecure}|{}", alpn.join(","));
    let cache = CONFIG_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(config) = cache.lock().ok().and_then(|cache| cache.get(&key).cloned()) {
        return Ok(config);
    }
    let config = Arc::new(build_client_config(server_name, insecure, alpn)?);
    if let Ok(mut cache) = cache.lock() {
        cache.insert(key, config.clone());
    }
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insecure_config_has_h3_alpn() {
        let config = build_client_config("example.com", true, &["h3".to_string()]).unwrap();
        assert_eq!(config.alpn_protocols, vec![b"h3".to_vec()]);
    }

    #[test]
    fn empty_alpn_means_no_alpn() {
        let config = build_client_config("example.com", true, &[]).unwrap();
        assert!(config.alpn_protocols.is_empty());
    }

    #[test]
    fn custom_alpn_is_respected() {
        let config = build_client_config("example.com", true, &["h3".to_string()]).unwrap();
        assert_eq!(config.alpn_protocols, vec![b"h3".to_vec()]);
    }

    #[test]
    fn cached_config_is_reused() {
        let first = build_client_config_cached("example.com", true, &["h2".to_string()]).unwrap();
        let second = build_client_config_cached("example.com", true, &["h2".to_string()]).unwrap();
        assert!(Arc::ptr_eq(&first, &second));
    }

    #[test]
    fn secure_config_loads_roots() {
        // secure 配置会加载 webpki 根证书；ALPN 由调用方显式指定。
        let config = build_client_config("example.com", false, &["h3".to_string()]).unwrap();
        assert_eq!(config.alpn_protocols, vec![b"h3".to_vec()]);
    }
}
