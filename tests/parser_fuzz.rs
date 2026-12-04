//! 解析器随机输入回归测试（轻量 fuzz）。
//!
//! 不依赖 nightly/cargo-fuzz：用确定性 LCG 生成随机字节，喂给所有面向不可信输入的解析器，
//! 断言它们只返回错误/None 而不 panic（release 下 panic=abort，任何 panic 都会整机退出）。
//! 覆盖：DNS wire、hysteria2 协议帧、TLS/HTTP 嗅探、QUIC Initial 嗅探。

use crashcore::dns::wire::{self, ParsedResponse};
use crashcore::hysteria2::protocol::UdpMessage;
use crashcore::quic_sniff::QuicSniffer;
use crashcore::sniff::{self, Sniffer};

fn next_byte(state: &mut u64) -> u8 {
    // LCG（Numerical Recipes），与平台无关，保证可复现。
    *state = state
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    (*state >> 33) as u8
}

fn random_buffer(state: &mut u64, max_len: usize) -> Vec<u8> {
    let length = (next_byte(state) as usize) % (max_len + 1);
    (0..length).map(|_| next_byte(state)).collect()
}

#[test]
fn parsers_do_not_panic_on_random_input() {
    let sniffers = [Sniffer::Tls, Sniffer::Http, Sniffer::Quic];
    let mut state = 0x1234_5678_9ABC_DEF0u64;
    for _ in 0..3000 {
        let buffer = random_buffer(&mut state, 512);
        let _ = wire::parse_query(&buffer);
        let _ = wire::extract_addresses(&buffer);
        let _ = wire::parse_name(&buffer, (next_byte(&mut state) as usize) % 16);
        let mut response = buffer.clone();
        if let Ok(parsed) = ParsedResponse::new(&mut response) {
            let _ = parsed.addresses();
        }
        let _ = UdpMessage::parse(&buffer);
        let _ = sniff::detect(&buffer, &sniffers);
        let mut sniffer = QuicSniffer::new();
        let _ = sniffer.feed(&buffer);
    }
}

#[tokio::test]
async fn hysteria_tcp_response_parser_does_not_panic() {
    let mut state = 0xBADC_0FFE_1234_5678u64;
    for _ in 0..2000 {
        let buffer = random_buffer(&mut state, 256);
        let mut reader: &[u8] = &buffer;
        let _ = crashcore::hysteria2::protocol::read_tcp_response(&mut reader).await;
    }
}
