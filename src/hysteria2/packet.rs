//! hysteria2 UDP 数据报的分片与重组。
//!
//! 线协议见 `protocol::UdpMessage`：
//! `sessionID(4) | packetID(2) | fragID(1) | fragCount(1) | addrLen(varint) | addr | data`
//!
//! - 发送：单条 datagram 超过 QUIC datagram 上限时按 `fragID/fragCount` 切片；
//! - 接收：按 (sessionID, packetID) 聚合分片，全部到齐后拼成原始数据报；10 秒未到齐丢弃。
//!
//! 注意 packetID 是**每个 session 各自从 0 开始**的，不同 session 会同时出现相同 packetID；
//! 只按 packetID 聚合会把并发会话的分片搅在一起（丢包、串会话），因此 key 必须带 sessionID。

use std::collections::HashMap;
use std::time::{Duration, Instant};

use super::protocol::{UdpMessage, MAX_ADDRESS_LENGTH, MAX_UDP_SIZE};

/// 分片最长等待时间（对齐 sing-quic 的 LRU 10s）。
const DEFRAG_TIMEOUT: Duration = Duration::from_secs(10);
/// 防止异常流量撑爆内存。
const MAX_PENDING_PACKETS: usize = 1024;

/// 单条数据报最大长度（对齐 sing-quic `protocol.MaxUDPSize`）。
pub const MAX_DATAGRAM_DATA: usize = MAX_UDP_SIZE;

/// 把一条数据报按 `udp_mtu`（QUIC datagram 载荷上限）切片。
///
/// 返回至少一条消息；不需要切片时原样返回。
pub fn fragment_message(message: &UdpMessage, udp_mtu: usize) -> Vec<UdpMessage> {
    let header_size = message_header_size(&message.address);
    let capacity = udp_mtu.saturating_sub(header_size).max(1);
    if message.data.len() <= capacity && message.fragment_count <= 1 {
        return vec![message.clone()];
    }
    let mut fragments = Vec::new();
    let total = message.data.len().div_ceil(capacity);
    for (index, chunk) in message.data.chunks(capacity).enumerate() {
        fragments.push(UdpMessage {
            session_id: message.session_id,
            packet_id: message.packet_id,
            fragment_id: index as u8,
            fragment_count: total as u8,
            address: message.address.clone(),
            data: chunk.to_vec(),
        });
    }
    fragments
}

fn message_header_size(address: &str) -> usize {
    8 + varint_len(address.len()) + address.len()
}

fn varint_len(value: usize) -> usize {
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

struct DefragEntry {
    created: Instant,
    fragment_count: u8,
    destination: String,
    parts: Vec<Option<Vec<u8>>>,
}

/// 按 (sessionID, packetID) 聚合分片。
#[derive(Default)]
pub struct UdpDefragger {
    entries: HashMap<(u32, u16), DefragEntry>,
}

impl UdpDefragger {
    pub fn new() -> Self {
        Self::default()
    }

    /// 喂入一条消息；完整数据报返回 `Some`，未完整返回 `None`。
    pub fn feed(&mut self, message: UdpMessage) -> Option<UdpMessage> {
        if message.fragment_count <= 1 {
            return Some(message);
        }
        if message.fragment_id >= message.fragment_count
            || message.address.len() > MAX_ADDRESS_LENGTH
        {
            return None;
        }
        let key = (message.session_id, message.packet_id);
        self.expire();
        if !self.entries.contains_key(&key) && self.entries.len() >= MAX_PENDING_PACKETS {
            return None;
        }
        let entry = self.entries.entry(key).or_insert_with(|| DefragEntry {
            created: Instant::now(),
            fragment_count: message.fragment_count,
            destination: message.address.clone(),
            parts: vec![None; message.fragment_count as usize],
        });
        if entry.fragment_count != message.fragment_count {
            // 分片规格变化：以最新一次为准。
            entry.fragment_count = message.fragment_count;
            entry.destination = message.address.clone();
            entry.parts = vec![None; message.fragment_count as usize];
        }
        if entry.parts[message.fragment_id as usize].is_some() {
            return None;
        }
        entry.parts[message.fragment_id as usize] = Some(message.data);
        if entry.parts.iter().any(Option::is_none) {
            return None;
        }
        let entry = self.entries.remove(&key)?;
        let mut data = Vec::new();
        for part in entry.parts {
            data.extend_from_slice(part.as_deref().unwrap_or_default());
        }
        Some(UdpMessage {
            session_id: key.0,
            packet_id: key.1,
            fragment_id: 0,
            fragment_count: 1,
            address: entry.destination,
            data,
        })
    }

    fn expire(&mut self) {
        let now = Instant::now();
        self.entries
            .retain(|_, entry| now.duration_since(entry.created) < DEFRAG_TIMEOUT);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(packet_id: u16, data: &[u8]) -> UdpMessage {
        UdpMessage {
            session_id: 1,
            packet_id,
            fragment_id: 0,
            fragment_count: 1,
            address: "8.8.8.8:53".to_string(),
            data: data.to_vec(),
        }
    }

    #[test]
    fn small_message_is_returned_as_is() {
        let mut defragger = UdpDefragger::new();
        let result = defragger.feed(message(1, b"hello"));
        assert_eq!(result.unwrap().data, b"hello");
    }

    #[test]
    fn fragmentation_roundtrip() {
        let original = message(7, &vec![0x5Au8; 5000]);
        // header: 8 + varint(1) + len("8.8.8.8:53") == 8+1+10 = 19 → mtu 1200 下每片 1181 字节
        let fragments = fragment_message(&original, 1200);
        assert!(fragments.len() > 1);
        assert!(fragments
            .iter()
            .all(|fragment| fragment.fragment_count as usize == fragments.len()));
        let mut defragger = UdpDefragger::new();
        let mut assembled = None;
        for fragment in fragments {
            if let Some(message) = defragger.feed(fragment) {
                assembled = Some(message);
            }
        }
        let assembled = assembled.expect("全部片到齐后应输出完整消息");
        assert_eq!(assembled.data, original.data);
        assert_eq!(assembled.address, "8.8.8.8:53");
    }

    #[test]
    fn duplicated_fragment_is_ignored() {
        let original = message(9, &vec![1u8; 3000]);
        let fragments = fragment_message(&original, 1200);
        let mut defragger = UdpDefragger::new();
        assert!(defragger.feed(fragments[0].clone()).is_none());
        assert!(
            defragger.feed(fragments[0].clone()).is_none(),
            "重复片应丢弃"
        );
        let mut result = None;
        for fragment in fragments.into_iter().skip(1) {
            if let Some(message) = defragger.feed(fragment) {
                result = Some(message);
            }
        }
        assert_eq!(result.unwrap().data.len(), 3000);
    }

    #[test]
    fn invalid_fragment_id_is_dropped() {
        let mut defragger = UdpDefragger::new();
        let mut message = message(3, b"abc");
        message.fragment_count = 2;
        message.fragment_id = 5;
        assert!(defragger.feed(message).is_none());
    }

    #[test]
    fn concurrent_sessions_with_same_packet_id_do_not_collide() {
        // 两个会话的 packetID 都从 0 开始，分片交错到达时不能互相覆盖。
        let a = fragment_message(
            &UdpMessage {
                session_id: 1,
                packet_id: 0,
                fragment_id: 0,
                fragment_count: 1,
                address: "8.8.8.8:53".to_string(),
                data: vec![0xAAu8; 3000],
            },
            1200,
        );
        let b = fragment_message(
            &UdpMessage {
                session_id: 2,
                packet_id: 0,
                fragment_id: 0,
                fragment_count: 1,
                address: "1.1.1.1:53".to_string(),
                data: vec![0xBBu8; 3000],
            },
            1200,
        );
        assert!(a.len() > 1 && b.len() > 1);
        assert_eq!(a.len(), b.len(), "两个会话的分片数应相同，便于交错喂入");

        let mut defragger = UdpDefragger::new();
        let mut assembled = Vec::new();
        for (index, _) in a.iter().enumerate() {
            for message in [&a[index], &b[index]] {
                if let Some(done) = defragger.feed((*message).clone()) {
                    assembled.push(done);
                }
            }
        }
        assembled.sort_by_key(|message| message.session_id);
        assert_eq!(assembled.len(), 2, "两个会话都应重组出完整数据报");
        assert_eq!(assembled[0].session_id, 1);
        assert_eq!(assembled[0].data, vec![0xAAu8; 3000]);
        assert_eq!(assembled[1].session_id, 2);
        assert_eq!(assembled[1].data, vec![0xBBu8; 3000]);
    }
}
