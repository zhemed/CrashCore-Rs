//! hysteria2 线协议：QUIC varint、TCP 请求/响应帧、认证头、UDP 数据报帧。
//!
//! 对照 sing-quic `hysteria2/internal/protocol` 实现。

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::io::{AsyncRead, AsyncReadExt};

use crate::outbound::Endpoint;

pub const FRAME_TYPE_TCP_REQUEST: u64 = 0x401;

pub const MAX_ADDRESS_LENGTH: usize = 2048;
pub const MAX_MESSAGE_LENGTH: usize = 2048;
pub const MAX_PADDING_LENGTH: usize = 4096;
pub const MAX_UDP_SIZE: usize = 4096;

pub const URL_HOST: &str = "hysteria";
pub const URL_PATH: &str = "/auth";

pub const HEADER_AUTH: &str = "hysteria-auth";
pub const HEADER_UDP_ENABLED: &str = "hysteria-udp";
pub const HEADER_CC_RX: &str = "hysteria-cc-rx";
pub const HEADER_PADDING: &str = "hysteria-padding";

pub const STATUS_AUTH_OK: u16 = 233;

// ---------------------------------------------------------------------------
// QUIC varint
// ---------------------------------------------------------------------------

pub fn varint_len(value: u64) -> usize {
    if value < 1 << 6 {
        1
    } else if value < 1 << 14 {
        2
    } else if value < 1 << 30 {
        4
    } else {
        8
    }
}

pub fn append_varint(buffer: &mut Vec<u8>, value: u64) {
    if value < 1 << 6 {
        buffer.push(value as u8);
    } else if value < 1 << 14 {
        buffer.extend_from_slice(&[(value >> 8) as u8 | 0x40, value as u8]);
    } else if value < 1 << 30 {
        buffer.extend_from_slice(&[
            (value >> 24) as u8 | 0x80,
            (value >> 16) as u8,
            (value >> 8) as u8,
            value as u8,
        ]);
    } else {
        buffer.extend_from_slice(&[
            (value >> 56) as u8 | 0xC0,
            (value >> 48) as u8,
            (value >> 40) as u8,
            (value >> 32) as u8,
            (value >> 24) as u8,
            (value >> 16) as u8,
            (value >> 8) as u8,
            value as u8,
        ]);
    }
}

/// 从字节切片读 varint，返回 (值, 消耗字节数)。
pub fn read_varint(buffer: &[u8]) -> Option<(u64, usize)> {
    let first = *buffer.first()?;
    let length = 1usize << (first >> 6);
    if buffer.len() < length {
        return None;
    }
    let value = match length {
        1 => first as u64,
        2 => (((first & 0x3F) as u64) << 8) | buffer[1] as u64,
        4 => {
            (((first & 0x3F) as u64) << 24)
                | ((buffer[1] as u64) << 16)
                | ((buffer[2] as u64) << 8)
                | buffer[3] as u64
        }
        _ => {
            (((first & 0x3F) as u64) << 56)
                | ((buffer[1] as u64) << 48)
                | ((buffer[2] as u64) << 40)
                | ((buffer[3] as u64) << 32)
                | ((buffer[4] as u64) << 24)
                | ((buffer[5] as u64) << 16)
                | ((buffer[6] as u64) << 8)
                | buffer[7] as u64
        }
    };
    Some((value, length))
}

/// 从异步流里读一个 varint。
pub async fn read_varint_async<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<u64> {
    let first = reader.read_u8().await?;
    let length = 1usize << (first >> 6);
    let mut rest = [0u8; 7];
    if length > 1 {
        reader.read_exact(&mut rest[..length - 1]).await?;
    }
    let mut bytes = [0u8; 8];
    bytes[0] = first;
    bytes[1..length].copy_from_slice(&rest[..length - 1]);
    Ok(read_varint(&bytes[..length])
        .expect("buffer contains a full varint")
        .0)
}

// ---------------------------------------------------------------------------
// 地址与 padding
// ---------------------------------------------------------------------------

/// hysteria2 的目标地址格式（与 sing 的 `Socksaddr.String()` 对齐）。
pub fn format_endpoint(endpoint: &Endpoint) -> String {
    match endpoint {
        Endpoint::Ip(address) => format_socket_addr(*address),
        Endpoint::Domain(host, port) => format!("{host}:{port}"),
    }
}

pub fn format_socket_addr(address: SocketAddr) -> String {
    match address {
        SocketAddr::V4(address) => format!("{}:{}", address.ip(), address.port()),
        SocketAddr::V6(address) => format!("[{}]:{}", address.ip(), address.port()),
    }
}

/// 生成随机 padding（sing-box 用随机字母数字，长度 [min, max)）。
pub fn random_padding(min: usize, max: usize) -> Vec<u8> {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let range = max.saturating_sub(min).max(1);
    let mut state = next_random();
    let length = min + (state % range as u64) as usize;
    let mut out = Vec::with_capacity(length);
    for _ in 0..length {
        state = xorshift(state);
        out.push(CHARS[(state % CHARS.len() as u64) as usize]);
    }
    out
}

static RANDOM_COUNTER: AtomicU64 = AtomicU64::new(0);

fn next_random() -> u64 {
    let counter = RANDOM_COUNTER.fetch_add(1, Ordering::Relaxed);
    let time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos() as u64)
        .unwrap_or(0);
    xorshift(time ^ counter.wrapping_mul(0x9E37_79B9_7F4A_7C15))
}

fn xorshift(mut state: u64) -> u64 {
    if state == 0 {
        state = 0x2545_F491_4F6C_DD1D;
    }
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    state
}

/// 认证请求的 padding（sing-box: [256, 2048)）。
pub fn auth_request_padding() -> Vec<u8> {
    random_padding(256, 2048)
}

// ---------------------------------------------------------------------------
// TCP 请求 / 响应
// ---------------------------------------------------------------------------

/// 构造 TCP 请求帧（不含后续 payload）：
/// `0x401 | addrLen | addr | paddingLen | padding`
pub fn build_tcp_request(destination: &str, padding: &[u8]) -> Vec<u8> {
    let mut buffer = Vec::with_capacity(1 + 2 + destination.len() + 2 + padding.len());
    append_varint(&mut buffer, FRAME_TYPE_TCP_REQUEST);
    append_varint(&mut buffer, destination.len() as u64);
    buffer.extend_from_slice(destination.as_bytes());
    append_varint(&mut buffer, padding.len() as u64);
    buffer.extend_from_slice(padding);
    buffer
}

pub fn tcp_request_padding() -> Vec<u8> {
    random_padding(64, 512)
}

pub struct TcpResponse {
    pub ok: bool,
    pub message: String,
}

/// 从异步流读取 TCP 响应帧。
pub async fn read_tcp_response<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<TcpResponse> {
    let status = reader.read_u8().await?;
    let message_len = read_varint_async(reader).await? as usize;
    if message_len > MAX_MESSAGE_LENGTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid tcp response message length",
        ));
    }
    let mut message = vec![0u8; message_len];
    reader.read_exact(&mut message).await?;
    let padding_len = read_varint_async(reader).await? as usize;
    if padding_len > MAX_PADDING_LENGTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid tcp response padding length",
        ));
    }
    if padding_len > 0 {
        let mut padding = vec![0u8; padding_len];
        reader.read_exact(&mut padding).await?;
    }
    Ok(TcpResponse {
        ok: status == 0,
        message: String::from_utf8_lossy(&message).to_string(),
    })
}

// ---------------------------------------------------------------------------
// UDP 数据报
// ---------------------------------------------------------------------------

/// UDP 消息帧：`sessionID(u32 BE) | packetID(u16 BE) | fragID(u8) | fragCount(u8) |
/// addrLen(varint) | addr | data`
#[derive(Debug, Clone)]
pub struct UdpMessage {
    pub session_id: u32,
    pub packet_id: u16,
    pub fragment_id: u8,
    pub fragment_count: u8,
    pub address: String,
    pub data: Vec<u8>,
}

impl UdpMessage {
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + 2 + self.address.len() + self.data.len());
        out.extend_from_slice(&self.session_id.to_be_bytes());
        out.extend_from_slice(&self.packet_id.to_be_bytes());
        out.push(self.fragment_id);
        out.push(self.fragment_count);
        append_varint(&mut out, self.address.len() as u64);
        out.extend_from_slice(self.address.as_bytes());
        out.extend_from_slice(&self.data);
        out
    }

    pub fn parse(buffer: &[u8]) -> Option<Self> {
        if buffer.len() < 8 {
            return None;
        }
        let session_id = u32::from_be_bytes([buffer[0], buffer[1], buffer[2], buffer[3]]);
        let packet_id = u16::from_be_bytes([buffer[4], buffer[5]]);
        let fragment_id = buffer[6];
        let fragment_count = buffer[7];
        let (address_length, length) = read_varint(&buffer[8..])?;
        let address_length = address_length as usize;
        if address_length == 0 || address_length > MAX_ADDRESS_LENGTH {
            return None;
        }
        let address_start = 8 + length;
        let address_end = address_start + address_length;
        if address_end > buffer.len() {
            return None;
        }
        let address = String::from_utf8_lossy(&buffer[address_start..address_end]).to_string();
        Some(Self {
            session_id,
            packet_id,
            fragment_id,
            fragment_count,
            address,
            data: buffer[address_end..].to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrip() {
        for value in [
            0u64,
            1,
            63,
            64,
            16383,
            16384,
            1 << 29,
            (1 << 30) - 1,
            1 << 30,
        ] {
            let mut buffer = Vec::new();
            append_varint(&mut buffer, value);
            assert_eq!(buffer.len(), varint_len(value));
            let (decoded, length) = read_varint(&buffer).unwrap();
            assert_eq!(decoded, value);
            assert_eq!(length, buffer.len());
        }
    }

    #[test]
    fn tcp_request_layout() {
        let request = build_tcp_request("example.com:443", b"pad");
        let (frame_type, length) = read_varint(&request).unwrap();
        assert_eq!(frame_type, FRAME_TYPE_TCP_REQUEST);
        let (address_len, address_len_size) = read_varint(&request[length..]).unwrap();
        assert_eq!(address_len, 15);
        let address_start = length + address_len_size;
        assert_eq!(
            &request[address_start..address_start + 15],
            b"example.com:443"
        );
        let (padding_len, padding_len_size) = read_varint(&request[address_start + 15..]).unwrap();
        assert_eq!(padding_len, 3);
        let padding_start = address_start + 15 + padding_len_size;
        assert_eq!(&request[padding_start..], b"pad");
    }

    #[test]
    fn endpoint_formatting() {
        assert_eq!(
            format_endpoint(&Endpoint::Domain("example.com".to_string(), 443)),
            "example.com:443"
        );
        assert_eq!(
            format_endpoint(&Endpoint::Ip("1.2.3.4:80".parse().unwrap())),
            "1.2.3.4:80"
        );
        assert_eq!(
            format_endpoint(&Endpoint::Ip("[2001:db8::1]:80".parse().unwrap())),
            "[2001:db8::1]:80"
        );
    }

    #[test]
    fn udp_message_roundtrip() {
        let message = UdpMessage {
            session_id: 7,
            packet_id: 3,
            fragment_id: 0,
            fragment_count: 1,
            address: "8.8.8.8:53".to_string(),
            data: b"payload".to_vec(),
        };
        let bytes = message.serialize();
        let parsed = UdpMessage::parse(&bytes).unwrap();
        assert_eq!(parsed.session_id, 7);
        assert_eq!(parsed.packet_id, 3);
        assert_eq!(parsed.address, "8.8.8.8:53");
        assert_eq!(parsed.data, b"payload");
    }

    #[test]
    fn random_padding_range() {
        for _ in 0..100 {
            let padding = tcp_request_padding();
            assert!(padding.len() >= 64 && padding.len() < 512);
        }
    }
}
