//! QUIC Initial 包的 SNI 嗅探（对齐 sing-box 的 `sniff.QUICClientHello`）。
//!
//! 原理：QUIC 客户端首个 Initial 包用「DCID + 固定 salt」派生出的初始密钥加密，
//! 服务端/中间人可以解密并读出其中的 TLS ClientHello，从而拿到 SNI。ClientHello
//! 可能跨多个 Initial 包（CRYPTO 帧带 offset），这里按 offset 重组后再解析。
//!
//! 支持 QUIC v1、v2 与 draft-29；非 Initial/非 QUIC 数据返回 `NotQuic`。

use std::collections::BTreeMap;

use ring::aead;
use ring::hmac;

use crate::sniff::{self, ParseError};

/// QUIC v1（RFC 9001）。
const VERSION_1: u32 = 0x0000_0001;
/// QUIC v2（RFC 9369）。
const VERSION_2: u32 = 0x6b33_43cf;
/// QUIC draft-29（sing-box 兼容）。
const VERSION_DRAFT_29: u32 = 0xff00_001d;

/// v1 initial salt。
const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
/// v2 initial salt。
const SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];
/// draft-29 initial salt。
const SALT_DRAFT_29: [u8; 20] = [
    0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61, 0x11, 0xe0,
    0x43, 0x90, 0xa8, 0x99,
];

/// 单个流最多缓存的 CRYPTO 分片字节数（防御恶意大包）。
const MAX_FRAGMENT_BYTES: usize = 32 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// 已确认是 QUIC Initial，但 ClientHello 还没收全。
    NeedMore,
    /// 解析完成：`domain` 为 SNI（没有 SNI 时为 `None`）。
    Sniffed { domain: Option<String> },
    /// 不是 QUIC Initial（或解密失败），调用方应停止嗅探并照常转发。
    NotQuic,
}

/// 跨多个 Initial 包重组 ClientHello 的嗅探器。
#[derive(Default)]
pub struct QuicSniffer {
    fragments: BTreeMap<u64, Vec<u8>>,
    bytes: usize,
}

impl QuicSniffer {
    pub fn new() -> Self {
        Self::default()
    }

    /// 喂入一个 UDP 数据报；返回当前嗅探结论。
    pub fn feed(&mut self, packet: &[u8]) -> Outcome {
        let Some(fragments) = decrypt_client_initial(packet) else {
            return Outcome::NotQuic;
        };
        if fragments.is_empty() {
            // 能解密但不是 CRYPTO 帧（例如纯 ACK/PING），继续等。
            return Outcome::NeedMore;
        }
        for (offset, payload) in fragments {
            if payload.is_empty() {
                continue;
            }
            if self.bytes + payload.len() > MAX_FRAGMENT_BYTES {
                return Outcome::NotQuic;
            }
            match self.fragments.get(&offset) {
                Some(existing) if existing.len() >= payload.len() => {}
                Some(existing) => {
                    self.bytes -= existing.len();
                    self.bytes += payload.len();
                    self.fragments.insert(offset, payload);
                }
                None => {
                    self.bytes += payload.len();
                    self.fragments.insert(offset, payload);
                }
            }
        }
        let assembled = self.assemble();
        match sniff::parse_quic_client_hello(&assembled) {
            Ok(domain) => Outcome::Sniffed { domain },
            Err(ParseError::NeedMore) => Outcome::NeedMore,
            Err(ParseError::NotMatched) => Outcome::NotQuic,
        }
    }

    /// 从 offset 0 开始拼出连续的 CRYPTO 数据。
    fn assemble(&self) -> Vec<u8> {
        let mut output = Vec::new();
        let mut position = 0u64;
        while let Some(payload) = self.fragments.get(&position) {
            output.extend_from_slice(payload);
            position += payload.len() as u64;
        }
        output
    }
}

/// 解析一个 QUIC 数据报中的第一个长头 Initial 包，返回其中的 CRYPTO 分片。
fn decrypt_client_initial(packet: &[u8]) -> Option<Vec<(u64, Vec<u8>)>> {
    if packet.len() < 7 {
        return None;
    }
    let first_byte = packet[0];
    if first_byte & 0x80 == 0 {
        // 短头包不是 Initial。
        return None;
    }
    let version = u32::from_be_bytes([packet[1], packet[2], packet[3], packet[4]]);
    let (salt, key_label, iv_label, hp_label, initial_type) = match version {
        VERSION_1 | VERSION_DRAFT_29 => (
            if version == VERSION_1 {
                &SALT_V1[..]
            } else {
                &SALT_DRAFT_29[..]
            },
            "quic key",
            "quic iv",
            "quic hp",
            0u8,
        ),
        VERSION_2 => (&SALT_V2[..], "quicv2 key", "quicv2 iv", "quicv2 hp", 1u8),
        _ => return None,
    };
    let packet_type = (first_byte & 0x30) >> 4;
    if packet_type != initial_type {
        return None;
    }

    let mut offset = 5usize;
    let dest_conn_id_len = *packet.get(offset)? as usize;
    offset += 1;
    if dest_conn_id_len == 0 || dest_conn_id_len > 20 {
        return None;
    }
    let dest_conn_id = packet.get(offset..offset + dest_conn_id_len)?;
    offset += dest_conn_id_len;

    let source_conn_id_len = *packet.get(offset)? as usize;
    offset += 1;
    offset = offset.checked_add(source_conn_id_len)?;
    if offset > packet.len() {
        return None;
    }

    let token_len = read_varint(packet, &mut offset)? as usize;
    offset = offset.checked_add(token_len)?;
    if offset > packet.len() {
        return None;
    }
    let payload_len = read_varint(packet, &mut offset)? as usize;
    let header_len = offset;
    let packet_end = header_len.checked_add(payload_len)?;
    if packet_end > packet.len() {
        return None;
    }

    // 头部保护样本：pn_offset + 4 起 16 字节。
    let pn_offset = header_len;
    let sample = packet.get(pn_offset + 4..pn_offset + 20)?;

    let initial_secret = extract(dest_conn_id, salt);
    let client_secret = expand_label(&initial_secret, "client in", 32);
    let key = expand_label(&client_secret, key_label, 16);
    let iv = expand_label(&client_secret, iv_label, 12);
    let hp = expand_label(&client_secret, hp_label, 16);

    let hp_key = aead::quic::HeaderProtectionKey::new(&aead::quic::AES_128, &hp).ok()?;
    let mask = hp_key.new_mask(sample).ok()?;

    let mut header = Vec::with_capacity(pn_offset + 4);
    let unmasked_first = first_byte ^ (mask[0] & 0x0f);
    header.push(unmasked_first);
    header.extend_from_slice(&packet[1..pn_offset]);

    let packet_number_len = ((unmasked_first & 0x03) + 1) as usize;
    if pn_offset + packet_number_len > packet_end {
        return None;
    }
    let mut packet_number: u64 = 0;
    for index in 0..packet_number_len {
        let byte = packet[pn_offset + index] ^ mask[index + 1];
        header.push(byte);
        packet_number = (packet_number << 8) | byte as u64;
    }

    let ciphertext = &packet[pn_offset + packet_number_len..packet_end];
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&iv);
    let pn_bytes = packet_number.to_be_bytes();
    for index in 0..8 {
        nonce[4 + index] ^= pn_bytes[index];
    }

    let key = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_128_GCM, &key).ok()?);
    let mut buffer = ciphertext.to_vec();
    let plaintext = key
        .open_in_place(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(&header),
            &mut buffer,
        )
        .ok()?;
    parse_crypto_frames(plaintext)
}

/// 解析 Initial 包明文里的帧，收集 CRYPTO 分片。
fn parse_crypto_frames(plaintext: &[u8]) -> Option<Vec<(u64, Vec<u8>)>> {
    let mut fragments = Vec::new();
    let mut offset = 0usize;
    while offset < plaintext.len() {
        let frame_type = read_varint(plaintext, &mut offset)?;
        match frame_type {
            0x00 | 0x01 => {}
            0x02 | 0x03 => {
                // ACK / ACK_ECN
                read_varint(plaintext, &mut offset)?; // largest acked
                read_varint(plaintext, &mut offset)?; // ack delay
                let range_count = read_varint(plaintext, &mut offset)?;
                read_varint(plaintext, &mut offset)?; // first range
                for _ in 0..range_count {
                    read_varint(plaintext, &mut offset)?;
                    read_varint(plaintext, &mut offset)?;
                }
                if frame_type == 0x03 {
                    read_varint(plaintext, &mut offset)?;
                    read_varint(plaintext, &mut offset)?;
                    read_varint(plaintext, &mut offset)?;
                }
            }
            0x06 => {
                let crypto_offset = read_varint(plaintext, &mut offset)?;
                let length = read_varint(plaintext, &mut offset)? as usize;
                let end = offset.checked_add(length)?;
                let data = plaintext.get(offset..end)?;
                fragments.push((crypto_offset, data.to_vec()));
                offset = end;
            }
            0x1c => {
                read_varint(plaintext, &mut offset)?; // error code
                read_varint(plaintext, &mut offset)?; // frame type
                let length = read_varint(plaintext, &mut offset)? as usize;
                offset = offset.checked_add(length)?;
            }
            _ => return None,
        }
    }
    Some(fragments)
}

fn read_varint(buffer: &[u8], offset: &mut usize) -> Option<u64> {
    let first = *buffer.get(*offset)?;
    let length = 1usize << (first >> 6);
    let bytes = buffer.get(*offset..*offset + length)?;
    let mut value = (first & 0x3f) as u64;
    for byte in &bytes[1..] {
        value = (value << 8) | *byte as u64;
    }
    *offset += length;
    Some(value)
}

fn extract(ikm: &[u8], salt: &[u8]) -> Vec<u8> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, salt);
    hmac::sign(&key, ikm).as_ref().to_vec()
}

/// TLS 1.3 的 HKDF-Expand-Label（输出长度 ≤ 32）。
fn expand_label(secret: &[u8], label: &str, length: usize) -> Vec<u8> {
    let label = format!("tls13 {label}");
    let mut info = Vec::with_capacity(2 + 1 + label.len() + 1 + 1);
    info.extend_from_slice(&(length as u16).to_be_bytes());
    info.push(label.len() as u8);
    info.extend_from_slice(label.as_bytes());
    info.push(0);
    info.push(1);
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    hmac::sign(&key, &info).as_ref()[..length].to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex(text: &str) -> Vec<u8> {
        let text = text.trim();
        let mut output = Vec::with_capacity(text.len() / 2);
        let bytes = text.as_bytes();
        let mut index = 0;
        while index + 1 < bytes.len() {
            let high = hex_value(bytes[index]);
            let low = hex_value(bytes[index + 1]);
            output.push((high << 4) | low);
            index += 2;
        }
        output
    }

    fn hex_value(byte: u8) -> u8 {
        match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            _ => panic!("invalid hex"),
        }
    }

    fn feed_files(files: &[&str]) -> Vec<Outcome> {
        let mut sniffer = QuicSniffer::new();
        files
            .iter()
            .map(|name| {
                let hex = std::fs::read_to_string(format!(
                    "{}/tests/fixtures/quic/{name}",
                    env!("CARGO_MANIFEST_DIR")
                ))
                .expect("fixture");
                sniffer.feed(&decode_hex(&hex))
            })
            .collect()
    }

    /// 官方 sing-box 测试向量：Chrome（ClientHello 跨 3 个 Initial 包）。
    #[test]
    fn chrome_multi_packet_client_hello() {
        let outcomes = feed_files(&["chrome_new_1.hex", "chrome_new_2.hex", "chrome_new_3.hex"]);
        assert_eq!(outcomes[0], Outcome::NeedMore);
        assert_eq!(outcomes[1], Outcome::NeedMore);
        assert_eq!(
            outcomes[2],
            Outcome::Sniffed {
                domain: Some("www.google.com".to_string())
            }
        );
    }

    /// 官方向量：Chromium（2 个 Initial 包，SNI=google.com）。
    #[test]
    fn chromium_multi_packet_client_hello() {
        let outcomes = feed_files(&["chromium_1.hex", "chromium_2.hex"]);
        assert_eq!(outcomes[0], Outcome::NeedMore);
        assert_eq!(
            outcomes[1],
            Outcome::Sniffed {
                domain: Some("google.com".to_string())
            }
        );
    }

    /// 官方向量：单个 Initial 包就带完整 ClientHello。
    #[test]
    fn single_packet_client_hellos() {
        for (file, domain) in [
            ("uquic_1.hex", "www.google.com"),
            ("firefox_1.hex", "www.google.com"),
            ("safari_1.hex", "www.google.com"),
        ] {
            let outcomes = feed_files(&[file]);
            assert_eq!(
                outcomes[0],
                Outcome::Sniffed {
                    domain: Some(domain.to_string())
                },
                "{file}"
            );
        }
    }

    #[test]
    fn non_quic_datagram_is_rejected() {
        let mut sniffer = QuicSniffer::new();
        assert_eq!(sniffer.feed(b"hello world"), Outcome::NotQuic);
        assert_eq!(sniffer.feed(&[0u8; 1250]), Outcome::NotQuic);
    }

    #[test]
    fn varint_roundtrip() {
        for (bytes, expected) in [
            (vec![0x00u8], 0u64),
            (vec![0x3fu8], 63u64),
            (vec![0x40, 0x40], 64u64),
            (vec![0x80, 0x00, 0x01, 0x00], 256u64),
        ] {
            let mut offset = 0;
            assert_eq!(read_varint(&bytes, &mut offset), Some(expected));
            assert_eq!(offset, bytes.len());
        }
    }
}
