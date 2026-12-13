//! DNS 报文编解码（只覆盖内核需要的部分）。
//!
//! 策略：上游响应尽量保留原始字节（压缩指针有效），只在原地改写 TTL / 事务 ID；
//! 只有 fakeip / hosts / 错误响应才重新构造报文（名字不使用压缩，合法且简单）。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const TYPE_A: u16 = 1;
pub const TYPE_NS: u16 = 2;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_SOA: u16 = 6;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_OPT: u16 = 41;

pub const CLASS_IN: u16 = 1;

pub const RCODE_SUCCESS: u8 = 0;
pub const RCODE_FORMERR: u8 = 1;
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_NXDOMAIN: u8 = 3;
pub const RCODE_REFUSED: u8 = 5;

/// 默认 TTL（对齐 sing-box `constant.DefaultDNSTTL`）。
pub const DEFAULT_TTL: u32 = 600;

const FLAG_QR: u16 = 0x8000;
const FLAG_OPCODE: u16 = 0x7800;
const FLAG_RD: u16 = 0x0100;
const FLAG_RA: u16 = 0x0080;
const FLAG_AA: u16 = 0x0400;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireError(pub String);

impl std::fmt::Display for WireError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for WireError {}

fn err<T>(message: impl Into<String>) -> Result<T, WireError> {
    Err(WireError(message.into()))
}

/// DNS 名字（已解码成标签，全部小写化用于匹配时另处理）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Name {
    pub labels: Vec<String>,
}

impl Name {
    /// 去掉末尾点、转小写后的域名。
    pub fn domain(&self) -> String {
        self.labels.join(".").to_ascii_lowercase()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(32);
        for label in &self.labels {
            let bytes = label.as_bytes();
            // 长度超过 255 的标签会被 `as u8` 截断成畸形报文；调用方应先用
            // `valid_domain` 校验（这里只是最后一道防线）。
            debug_assert!(bytes.len() <= 63, "dns label too long: {}", bytes.len());
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
        }
        out.push(0);
        out
    }
}

#[derive(Debug, Clone)]
pub struct Question {
    pub name: Name,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Debug, Clone)]
pub struct Query {
    pub id: u16,
    pub flags: u16,
    pub question: Question,
}

impl Query {
    pub fn domain(&self) -> String {
        self.question.name.domain()
    }
}

/// 解析一条 DNS 查询（要求恰好 1 个问题，与 sing-box 一致）。
pub fn parse_query(payload: &[u8]) -> Result<Query, WireError> {
    if payload.len() < 12 {
        return err("dns message too short");
    }
    let id = u16::from_be_bytes([payload[0], payload[1]]);
    let flags = u16::from_be_bytes([payload[2], payload[3]]);
    let question_count = u16::from_be_bytes([payload[4], payload[5]]);
    if question_count != 1 {
        return err("dns query must contain exactly one question");
    }
    let (name, offset) = parse_name(payload, 12)?;
    if offset + 4 > payload.len() {
        return err("truncated dns question");
    }
    let qtype = u16::from_be_bytes([payload[offset], payload[offset + 1]]);
    let qclass = u16::from_be_bytes([payload[offset + 2], payload[offset + 3]]);
    Ok(Query {
        id,
        flags,
        question: Question {
            name,
            qtype,
            qclass,
        },
    })
}

/// 解析名字，返回 (名字, 名字之后的偏移)。
///
/// 支持压缩指针；压缩指针之后的位置按「指针之前的原始位置」计算。
pub fn parse_name(payload: &[u8], start: usize) -> Result<(Name, usize), WireError> {
    let mut labels = Vec::new();
    let mut offset = start;
    let mut end = None;
    let mut jumps = 0usize;
    loop {
        if offset >= payload.len() {
            return err("truncated dns name");
        }
        let length = payload[offset];
        if length & 0xC0 == 0xC0 {
            if offset + 1 >= payload.len() {
                return err("truncated dns name pointer");
            }
            let pointer = (((length & 0x3F) as usize) << 8) | payload[offset + 1] as usize;
            if end.is_none() {
                end = Some(offset + 2);
            }
            jumps += 1;
            if jumps > 64 || pointer >= payload.len() {
                return err("invalid dns name pointer");
            }
            offset = pointer;
            continue;
        }
        if length & 0xC0 != 0 {
            return err("invalid dns name label");
        }
        offset += 1;
        if length == 0 {
            break;
        }
        let end_offset = offset + length as usize;
        if end_offset > payload.len() {
            return err("truncated dns name label");
        }
        let label = String::from_utf8_lossy(&payload[offset..end_offset]).to_string();
        labels.push(label);
        offset = end_offset;
        if labels.len() > 127 {
            return err("dns name has too many labels");
        }
    }
    let end = end.unwrap_or(offset);
    Ok((Name { labels }, end))
}

/// 一条用于构造响应的记录。
pub struct AnswerRecord {
    pub name: Name,
    pub rtype: u16,
    pub ttl: u32,
    pub rdata: Vec<u8>,
}

impl AnswerRecord {
    pub fn a(name: &Name, address: Ipv4Addr, ttl: u32) -> Self {
        Self {
            name: name.clone(),
            rtype: TYPE_A,
            ttl,
            rdata: address.octets().to_vec(),
        }
    }

    pub fn aaaa(name: &Name, address: Ipv6Addr, ttl: u32) -> Self {
        Self {
            name: name.clone(),
            rtype: TYPE_AAAA,
            ttl,
            rdata: address.octets().to_vec(),
        }
    }
}

/// 构造响应报文（名字不压缩）。
pub fn build_response(query: &Query, rcode: u8, answers: &[AnswerRecord]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + answers.len() * 32);
    out.extend_from_slice(&query.id.to_be_bytes());
    let flags = FLAG_QR
        | (query.flags & FLAG_OPCODE)
        | (query.flags & FLAG_RD)
        | FLAG_AA
        | FLAG_RA
        | (rcode as u16 & 0x0F);
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&(answers.len() as u16).to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    out.extend_from_slice(&query.question.name.encode());
    out.extend_from_slice(&query.question.qtype.to_be_bytes());
    out.extend_from_slice(&query.question.qclass.to_be_bytes());
    for answer in answers {
        out.extend_from_slice(&answer.name.encode());
        out.extend_from_slice(&answer.rtype.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out.extend_from_slice(&answer.ttl.to_be_bytes());
        out.extend_from_slice(&(answer.rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(&answer.rdata);
    }
    out
}

/// 空响应（成功、无记录），用于 ipv4_only 策略下的 AAAA 查询等。
pub fn empty_response(query: &Query) -> Vec<u8> {
    build_response(query, RCODE_SUCCESS, &[])
}

/// 错误响应（保留问题段）。
pub fn error_response(query: &Query, rcode: u8) -> Vec<u8> {
    build_response(query, rcode, &[])
}

pub fn set_id(payload: &mut [u8], id: u16) {
    if payload.len() >= 2 {
        payload[0..2].copy_from_slice(&id.to_be_bytes());
    }
}

pub fn response_rcode(payload: &[u8]) -> u8 {
    if payload.len() < 4 {
        return RCODE_FORMERR;
    }
    payload[3] & 0x0F
}

pub fn answer_count(payload: &[u8]) -> u16 {
    if payload.len() < 12 {
        return 0;
    }
    u16::from_be_bytes([payload[6], payload[7]])
}

/// 在原始响应上原地处理 TTL，并提取应答地址。
///
/// 与 sing-box 行为对齐：
/// - 负响应（无 Answer）优先用 SOA 的 `min(ttl, minimum)`；
/// - 否则取所有记录里最小的非零 TTL；
/// - `rewrite_ttl` 指定时强制改写为该值；
/// - 最后把所有非 OPT 记录的 TTL 统一改写。
pub struct ParsedResponse<'a> {
    pub payload: &'a mut [u8],
    pub records: Vec<RecordInfo>,
    /// 无应答时的 SOA 负缓存 TTL。
    pub negative_ttl: Option<u32>,
    /// 响应里的第一个 question（用于校验应答是否属于本次查询）。
    pub question: Option<Question>,
}

#[derive(Debug, Clone)]
pub struct RecordInfo {
    pub name: String,
    pub rtype: u16,
    pub ttl: u32,
    pub rdata: Vec<u8>,
    section: u8,
    ttl_offset: usize,
}

impl<'a> ParsedResponse<'a> {
    pub fn new(payload: &'a mut [u8]) -> Result<Self, WireError> {
        if payload.len() < 12 {
            return err("dns response too short");
        }
        let qdcount = u16::from_be_bytes([payload[4], payload[5]]) as usize;
        let ancount = u16::from_be_bytes([payload[6], payload[7]]) as usize;
        let nscount = u16::from_be_bytes([payload[8], payload[9]]) as usize;
        let arcount = u16::from_be_bytes([payload[10], payload[11]]) as usize;
        let mut offset = 12;
        let mut question = None;
        for index in 0..qdcount {
            let (name, name_end) = parse_name(payload, offset)?;
            offset = name_end;
            if offset + 4 > payload.len() {
                return err("truncated dns question");
            }
            let qtype = u16::from_be_bytes([payload[offset], payload[offset + 1]]);
            let qclass = u16::from_be_bytes([payload[offset + 2], payload[offset + 3]]);
            offset += 4;
            if index == 0 {
                question = Some(Question {
                    name,
                    qtype,
                    qclass,
                });
            }
        }
        // 记录条数先按「剩余字节至少 11 字节/条」收敛，避免 12 字节的报文靠伪造
        // count 骗出上百 MB 的 with_capacity 分配。
        let max_records = (payload.len().saturating_sub(offset)) / 11;
        let mut records = Vec::with_capacity((ancount + nscount + arcount).min(max_records));
        let mut negative_ttl = None;
        for (section, count) in [(0usize, ancount), (1, nscount), (2, arcount)] {
            for _ in 0..count {
                let (name, name_end) = parse_name(payload, offset)?;
                offset = name_end;
                if offset + 10 > payload.len() {
                    return err("truncated dns record");
                }
                let rtype = u16::from_be_bytes([payload[offset], payload[offset + 1]]);
                let ttl_offset = offset + 4;
                let ttl = u32::from_be_bytes([
                    payload[ttl_offset],
                    payload[ttl_offset + 1],
                    payload[ttl_offset + 2],
                    payload[ttl_offset + 3],
                ]);
                let rdlength =
                    u16::from_be_bytes([payload[offset + 8], payload[offset + 9]]) as usize;
                offset += 10;
                if offset + rdlength > payload.len() {
                    return err("truncated dns rdata");
                }
                let rdata = payload[offset..offset + rdlength].to_vec();
                if section == 1 && rtype == TYPE_SOA && rdlength >= 20 {
                    let minimum = u32::from_be_bytes([
                        rdata[rdlength - 4],
                        rdata[rdlength - 3],
                        rdata[rdlength - 2],
                        rdata[rdlength - 1],
                    ]);
                    negative_ttl = Some(ttl.min(minimum));
                }
                records.push(RecordInfo {
                    name: name.domain(),
                    rtype,
                    ttl,
                    rdata,
                    section: section as u8,
                    ttl_offset,
                });
                offset += rdlength;
            }
        }
        Ok(Self {
            payload,
            records,
            question,
            negative_ttl,
        })
    }

    /// 计算并应用 TTL；返回最终 TTL（0 表示不可缓存）。
    pub fn apply_ttl(&mut self, rewrite_ttl: Option<u32>) -> u32 {
        let has_answer = self
            .records
            .iter()
            .any(|record| record.section == 0 && record.rtype != TYPE_OPT);
        let mut ttl = 0u32;
        if !has_answer {
            if let Some(negative) = self.negative_ttl {
                ttl = negative;
            }
        }
        if ttl == 0 {
            for record in &self.records {
                if record.rtype == TYPE_OPT {
                    continue;
                }
                if ttl == 0 || (record.ttl > 0 && record.ttl < ttl) {
                    ttl = record.ttl;
                }
            }
        }
        if let Some(rewrite) = rewrite_ttl {
            ttl = rewrite;
        }
        for record in &self.records {
            if record.rtype == TYPE_OPT {
                continue;
            }
            self.payload[record.ttl_offset..record.ttl_offset + 4]
                .copy_from_slice(&ttl.to_be_bytes());
        }
        ttl
    }

    /// 应答里的 A/AAAA 地址（用于 reverse_mapping / 地址条件检查）。
    /// 报文头里的事务 ID。
    pub fn id(&self) -> u16 {
        if self.payload.len() < 2 {
            return 0;
        }
        u16::from_be_bytes([self.payload[0], self.payload[1]])
    }

    /// 应答是否确实属于这条查询：QR=1、opcode=0、ID 一致、问题段一致。
    ///
    /// 只按 ID 匹配不够：ID 空间只有 16 位，上游（或被投毒的 UDP 应答）可以用别的
    /// 问题段污染缓存，所以必须比对 QNAME/QTYPE/QCLASS。
    pub fn matches_query(&self, query: &Query) -> bool {
        if self.payload.len() < 4 {
            return false;
        }
        let flags = u16::from_be_bytes([self.payload[2], self.payload[3]]);
        if flags & FLAG_QR == 0 || flags & FLAG_OPCODE != 0 {
            return false;
        }
        if self.id() != query.id {
            return false;
        }
        match &self.question {
            Some(question) => {
                question.qtype == query.question.qtype
                    && question.qclass == query.question.qclass
                    && question.name.domain() == query.question.name.domain()
            }
            None => false,
        }
    }

    pub fn addresses(&self) -> Vec<(IpAddr, String)> {
        let mut out = Vec::new();
        for record in &self.records {
            if record.section != 0 {
                continue;
            }
            match record.rtype {
                TYPE_A if record.rdata.len() == 4 => {
                    let address = Ipv4Addr::new(
                        record.rdata[0],
                        record.rdata[1],
                        record.rdata[2],
                        record.rdata[3],
                    );
                    out.push((IpAddr::V4(address), record.name.clone()));
                }
                TYPE_AAAA if record.rdata.len() == 16 => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&record.rdata);
                    out.push((IpAddr::V6(Ipv6Addr::from(octets)), record.name.clone()));
                }
                _ => {}
            }
        }
        out
    }

    /// Answer 段的 A/AAAA 地址（不含 authority/additional）。
    pub fn answer_addresses(&self) -> Vec<IpAddr> {
        let mut out = Vec::new();
        for record in &self.records {
            if record.section != 0 {
                continue;
            }
            match record.rtype {
                TYPE_A if record.rdata.len() == 4 => out.push(IpAddr::V4(Ipv4Addr::new(
                    record.rdata[0],
                    record.rdata[1],
                    record.rdata[2],
                    record.rdata[3],
                ))),
                TYPE_AAAA if record.rdata.len() == 16 => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&record.rdata);
                    out.push(IpAddr::V6(Ipv6Addr::from(octets)));
                }
                _ => {}
            }
        }
        out
    }
}

/// 提取响应中的 A/AAAA 记录（用于 reverse_mapping，不修改报文）。
pub fn extract_addresses(payload: &[u8]) -> Vec<(IpAddr, String)> {
    let mut buffer = payload.to_vec();
    match ParsedResponse::new(&mut buffer) {
        Ok(parsed) => parsed.addresses(),
        Err(_) => Vec::new(),
    }
}

/// 把域名转成查询报文（内核内部解析域名用）。
/// 域名能否编码成合法 DNS 查询：标签 1~63 字节、总长 ≤ 253、无空标签。
///
/// 域名可能来自 HTTP Host / SOCKS5 目标（客户端可控），不校验就会把 >255 字节的
/// 标签截断成畸形查询发给上游。
pub fn valid_domain(domain: &str) -> bool {
    let domain = domain.trim_end_matches('.');
    if domain.is_empty() || domain.len() > 253 {
        return false;
    }
    domain
        .split('.')
        .all(|label| !label.is_empty() && label.len() <= 63 && !label.contains(char::is_whitespace))
}

pub fn build_query(id: u16, domain: &str, qtype: u16) -> Vec<u8> {
    let labels: Vec<String> = domain
        .trim_end_matches('.')
        .split('.')
        .filter(|label| !label.is_empty())
        .map(|label| label.to_string())
        .collect();
    let name = Name { labels };
    let mut out = Vec::with_capacity(32);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&(0x0100u16).to_be_bytes()); // RD
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&name.encode());
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query_a(domain: &str) -> Vec<u8> {
        build_query(0x1234, domain, TYPE_A)
    }

    /// 构造一条「id/flags/question」最小应答，用于校验 matches_query。
    fn response_for(id: u16, flags: u16, domain: &str, qtype: u16, qclass: u16) -> Vec<u8> {
        let name = Name {
            labels: domain.split('.').map(str::to_string).collect(),
        };
        let mut out = Vec::new();
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes()); // qdcount
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&name.encode());
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&qclass.to_be_bytes());
        out
    }

    #[test]
    fn domain_validation_rejects_bad_names() {
        assert!(valid_domain("www.example.com"));
        assert!(valid_domain("a.b.c."));
        assert!(valid_domain("xn--fiqs8s.cn"));
        assert!(!valid_domain(""));
        assert!(!valid_domain("."));
        assert!(!valid_domain("a..b"));
        assert!(!valid_domain("a b.com"));
        // 单个标签超过 63 字节
        assert!(!valid_domain(&format!("{}.com", "a".repeat(64))));
        // 总长超过 253 字节
        let long = vec!["a".repeat(63); 4].join(".");
        assert!(long.len() > 253);
        assert!(!valid_domain(&long));
    }

    #[test]
    fn matches_query_accepts_matching_response() {
        let packet = query_a("www.example.com");
        let query = parse_query(&packet).unwrap();
        let mut response = response_for(0x1234, 0x8180, "WWW.example.com", TYPE_A, CLASS_IN);
        let parsed = ParsedResponse::new(&mut response).unwrap();
        assert!(parsed.matches_query(&query), "域名大小写差异应视为同一问题");
    }

    #[test]
    fn matches_query_rejects_spoofed_responses() {
        let packet = query_a("www.example.com");
        let query = parse_query(&packet).unwrap();
        // 错误域名
        let mut wrong_name = response_for(0x1234, 0x8180, "evil.example", TYPE_A, CLASS_IN);
        assert!(!ParsedResponse::new(&mut wrong_name)
            .unwrap()
            .matches_query(&query));
        // 错误类型
        let mut wrong_type = response_for(0x1234, 0x8180, "www.example.com", TYPE_AAAA, CLASS_IN);
        assert!(!ParsedResponse::new(&mut wrong_type)
            .unwrap()
            .matches_query(&query));
        // 错误事务 ID
        let mut wrong_id = response_for(0x9999, 0x8180, "www.example.com", TYPE_A, CLASS_IN);
        assert!(!ParsedResponse::new(&mut wrong_id)
            .unwrap()
            .matches_query(&query));
        // QR=0（不是应答）
        let mut not_response = response_for(0x1234, 0x0100, "www.example.com", TYPE_A, CLASS_IN);
        assert!(!ParsedResponse::new(&mut not_response)
            .unwrap()
            .matches_query(&query));
    }

    #[test]
    fn response_record_capacity_is_bounded_by_payload() {
        // 12 字节报文 + 伪造的巨大 count：不应该按 count 预分配。
        let mut packet = vec![0x12, 0x34, 0x81, 0x80];
        packet.extend_from_slice(&0u16.to_be_bytes());
        packet.extend_from_slice(&0xFFFFu16.to_be_bytes());
        packet.extend_from_slice(&0xFFFFu16.to_be_bytes());
        packet.extend_from_slice(&0xFFFFu16.to_be_bytes());
        // 不应 panic；records 为空、解析立即因截断失败也可以接受。
        let _ = ParsedResponse::new(&mut packet);
    }

    #[test]
    fn parse_and_rebuild_query() {
        let packet = query_a("www.example.com");
        let query = parse_query(&packet).unwrap();
        assert_eq!(query.id, 0x1234);
        assert_eq!(query.question.qtype, TYPE_A);
        assert_eq!(query.domain(), "www.example.com");
        let response = build_response(&query, RCODE_SUCCESS, &[]);
        assert_eq!(&response[0..2], &[0x12, 0x34]);
        assert_eq!(response[3] & 0x0F, 0);
        assert_eq!(answer_count(&response), 0);
    }

    #[test]
    fn build_fakeip_answer() {
        let packet = query_a("google.com");
        let query = parse_query(&packet).unwrap();
        let answer = AnswerRecord::a(
            &query.question.name,
            Ipv4Addr::new(28, 0, 0, 1),
            DEFAULT_TTL,
        );
        let response = build_response(&query, RCODE_SUCCESS, &[answer]);
        assert_eq!(answer_count(&response), 1);
        let addresses = extract_addresses(&response);
        assert_eq!(addresses.len(), 1);
        assert_eq!(addresses[0].0, IpAddr::V4(Ipv4Addr::new(28, 0, 0, 1)));
        assert_eq!(addresses[0].1, "google.com");
    }

    #[test]
    fn compressed_names_are_supported() {
        // 响应：问题 example.com，应答名用压缩指针 0xC00C 指向问题。
        let query = query_a("example.com");
        let mut response = query.clone();
        response[2] = 0x81; // QR + RD
        response[3] = 0x80;
        response[6] = 0;
        response[7] = 1;
        response.extend_from_slice(&[0xC0, 0x0C]);
        response.extend_from_slice(&TYPE_A.to_be_bytes());
        response.extend_from_slice(&CLASS_IN.to_be_bytes());
        response.extend_from_slice(&60u32.to_be_bytes());
        response.extend_from_slice(&4u16.to_be_bytes());
        response.extend_from_slice(&[1, 2, 3, 4]);
        let addresses = extract_addresses(&response);
        assert_eq!(addresses.len(), 1);
        assert_eq!(addresses[0].1, "example.com");
    }

    #[test]
    fn ttl_rewrite_applies_to_all_records() {
        let mut response = build_response(
            &parse_query(&query_a("a.com")).unwrap(),
            RCODE_SUCCESS,
            &[
                AnswerRecord::a(
                    &Name {
                        labels: vec!["a".into(), "com".into()],
                    },
                    Ipv4Addr::new(1, 2, 3, 4),
                    30,
                ),
                AnswerRecord::a(
                    &Name {
                        labels: vec!["a".into(), "com".into()],
                    },
                    Ipv4Addr::new(1, 2, 3, 5),
                    90,
                ),
            ],
        );
        let mut parsed = ParsedResponse::new(&mut response).unwrap();
        let ttl = parsed.apply_ttl(Some(1));
        assert_eq!(ttl, 1);
        let addresses = parsed.addresses();
        assert_eq!(addresses.len(), 2);
        // 两个记录的 TTL 都被改成 1：通过再次解析校验。
        let mut again = parsed.payload.to_vec();
        let parsed_again = ParsedResponse::new(&mut again).unwrap();
        assert!(parsed_again
            .records
            .iter()
            .filter(|r| r.rtype != TYPE_OPT)
            .all(|r| r.ttl == 1));
    }

    #[test]
    fn negative_ttl_uses_soa_minimum() {
        // 手工构造：问题 + authority SOA（ttl=100, minimum=15）
        let query = query_a("nxdomain.example");
        let mut response = query.clone();
        response[2] = 0x81;
        response[3] = 0x83; // NXDOMAIN
        response[8] = 0;
        response[9] = 1; // NSCOUNT=1
        let owner = Name {
            labels: vec!["example".into()],
        };
        response.extend_from_slice(&owner.encode());
        response.extend_from_slice(&TYPE_SOA.to_be_bytes());
        response.extend_from_slice(&CLASS_IN.to_be_bytes());
        response.extend_from_slice(&100u32.to_be_bytes());
        // SOA rdata: mname(根) rname(根) serial/refresh/retry/expire/minimum
        let rdata_len = 22u16;
        response.extend_from_slice(&rdata_len.to_be_bytes());
        response.extend_from_slice(&[0]); // mname root
        response.extend_from_slice(&[0]); // rname root
        response.extend_from_slice(&[
            0, 0, 0, 1, // serial
            0, 0, 0, 2, // refresh
            0, 0, 0, 3, // retry
            0, 0, 0, 4, // expire
            0, 0, 0, 15, // minimum
        ]);
        let mut parsed = ParsedResponse::new(&mut response).unwrap();
        let ttl = parsed.apply_ttl(None);
        assert_eq!(ttl, 15);
    }

    #[test]
    fn garbage_is_rejected() {
        assert!(parse_query(&[0u8; 3]).is_err());
        assert!(parse_query(&[0u8; 12]).is_err());
    }
}
