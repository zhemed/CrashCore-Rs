//! sing-box 二进制规则集（`.srs`）解析。
//!
//! 格式：`SRS` + 版本字节 + zlib 压缩流；解压后是规则数组。每条 default 规则由
//! 「条件项 + 0xFF + invert」组成，条件项里域名用 succinct-set 匹配器序列化。
//!
//! 本内核只需要域名匹配（geosite）与少量 IP CIDR（geoip）能力；遇到不支持的
//! 复杂条件项（AdGuard 规则、网卡地址等）直接报错并提示文件不兼容。

use std::io::Read;
use std::net::IpAddr;
use std::path::Path;

use anyhow::{bail, Context, Result};
use flate2::read::ZlibDecoder;
use regex::Regex;

const MAGIC: &[u8; 3] = b"SRS";
const MAX_SUPPORTED_VERSION: u8 = 4;

const ITEM_QUERY_TYPE: u8 = 0;
const ITEM_NETWORK: u8 = 1;
const ITEM_DOMAIN: u8 = 2;
const ITEM_DOMAIN_KEYWORD: u8 = 3;
const ITEM_DOMAIN_REGEX: u8 = 4;
const ITEM_SOURCE_IP_CIDR: u8 = 5;
const ITEM_IP_CIDR: u8 = 6;
const ITEM_SOURCE_PORT: u8 = 7;
const ITEM_SOURCE_PORT_RANGE: u8 = 8;
const ITEM_PORT: u8 = 9;
const ITEM_PORT_RANGE: u8 = 10;
const ITEM_PROCESS_NAME: u8 = 11;
const ITEM_PROCESS_PATH: u8 = 12;
const ITEM_PACKAGE_NAME: u8 = 13;
const ITEM_WIFI_SSID: u8 = 14;
const ITEM_WIFI_BSSID: u8 = 15;
const ITEM_ADGUARD_DOMAIN: u8 = 16;
const ITEM_PROCESS_PATH_REGEX: u8 = 17;
const ITEM_NETWORK_TYPE: u8 = 18;
const ITEM_NETWORK_IS_EXPENSIVE: u8 = 19;
const ITEM_NETWORK_IS_CONSTRAINED: u8 = 20;
const ITEM_NETWORK_INTERFACE_ADDRESS: u8 = 21;
const ITEM_DEFAULT_INTERFACE_ADDRESS: u8 = 22;
const ITEM_FINAL: u8 = 0xFF;

const PREFIX_LABEL: u8 = b'\r';
const ROOT_LABEL: u8 = b'\n';

struct Cursor<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.position)
    }

    fn read_u8(&mut self) -> Result<u8> {
        if self.position >= self.data.len() {
            bail!("unexpected end of rule-set data");
        }
        let value = self.data[self.position];
        self.position += 1;
        Ok(value)
    }

    fn read_exact(&mut self, length: usize) -> Result<&'a [u8]> {
        // length 来自不可信数据的 uvarint，必须用 checked 运算防止 release 下回绕后切片 panic。
        let end = self
            .position
            .checked_add(length)
            .context("rule-set length overflow")?;
        if end > self.data.len() {
            bail!("unexpected end of rule-set data");
        }
        let slice = &self.data[self.position..end];
        self.position = end;
        Ok(slice)
    }

    fn read_uvarint(&mut self) -> Result<u64> {
        let mut value = 0u64;
        let mut shift = 0u32;
        loop {
            let byte = self.read_u8()?;
            value |= ((byte & 0x7F) as u64) << shift;
            if byte < 0x80 {
                return Ok(value);
            }
            shift += 7;
            if shift > 63 {
                bail!("invalid uvarint in rule-set");
            }
        }
    }

    fn read_u64_be(&mut self) -> Result<u64> {
        let bytes = self.read_exact(8)?;
        Ok(u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    fn read_string_list(&mut self) -> Result<Vec<String>> {
        let count = self.read_uvarint()? as usize;
        let mut list = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            let length = self.read_uvarint()? as usize;
            let bytes = self.read_exact(length)?;
            list.push(String::from_utf8_lossy(bytes).to_string());
        }
        Ok(list)
    }

    fn skip_list(&mut self, element_size: usize) -> Result<()> {
        let count = self.read_uvarint()? as usize;
        if count > 1 << 24 {
            bail!("rule-set list has too many entries");
        }
        let length = count
            .checked_mul(element_size)
            .context("rule-set list length overflow")?;
        self.read_exact(length)?;
        Ok(())
    }
}

/// sing-box `/common/domain` 的 succinct-set 域名匹配器。
#[derive(Debug)]
pub struct DomainMatcher {
    leaves: Vec<u64>,
    label_bitmap: Vec<u64>,
    labels: Vec<u8>,
    /// 每个 word 之前的 1 的个数（前缀和，末尾多一项）。
    ranks: Vec<u32>,
    total_ones: u32,
}

impl DomainMatcher {
    fn read(cursor: &mut Cursor<'_>) -> Result<Self> {
        let _reserved = cursor.read_u8()?;
        let leaf_count = cursor.read_uvarint()? as usize;
        if leaf_count > 1 << 24 {
            bail!("rule-set domain matcher is too large");
        }
        let mut leaves = Vec::with_capacity(leaf_count);
        for _ in 0..leaf_count {
            leaves.push(cursor.read_u64_be()?);
        }
        let bitmap_count = cursor.read_uvarint()? as usize;
        if bitmap_count > 1 << 24 {
            bail!("rule-set domain matcher bitmap is too large");
        }
        let mut label_bitmap = Vec::with_capacity(bitmap_count);
        for _ in 0..bitmap_count {
            label_bitmap.push(cursor.read_u64_be()?);
        }
        let labels_length = cursor.read_uvarint()? as usize;
        let labels = cursor.read_exact(labels_length)?.to_vec();

        let mut ranks = Vec::with_capacity(label_bitmap.len() + 1);
        let mut ones = 0u32;
        for word in &label_bitmap {
            ranks.push(ones);
            ones = ones.wrapping_add(word.count_ones());
        }
        ranks.push(ones);
        Ok(Self {
            leaves,
            label_bitmap,
            labels,
            ranks,
            total_ones: ones,
        })
    }

    fn get_bit(bitmap: &[u64], index: usize) -> bool {
        let word = index >> 6;
        if word >= bitmap.len() {
            return false;
        }
        (bitmap[word] >> (index & 63)) & 1 == 1
    }

    /// [0, index) 中 1 的个数。
    fn rank(&self, index: usize) -> usize {
        let word = index >> 6;
        if word >= self.label_bitmap.len() {
            return self.total_ones as usize;
        }
        let offset = (index & 63) as u32;
        let mask = if offset == 0 {
            0
        } else {
            u64::MAX >> (64 - offset)
        };
        self.ranks[word] as usize + (self.label_bitmap[word] & mask).count_ones() as usize
    }

    fn count_zeros(&self, index: usize) -> usize {
        index.saturating_sub(self.rank(index))
    }

    /// 第 i 个 1 的位置（i 从 0 开始）。
    fn select_ith_one(&self, i: usize) -> usize {
        // 二分找到目标所在的 word：ranks[word] <= i < ranks[word+1]
        let mut low = 0usize;
        let mut high = self.label_bitmap.len();
        while low < high {
            let middle = (low + high) / 2;
            if self.ranks[middle + 1] as usize <= i {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        if low >= self.label_bitmap.len() {
            return self.label_bitmap.len() * 64;
        }
        let mut remaining = i - self.ranks[low] as usize;
        let mut word = self.label_bitmap[low];
        loop {
            let trailing = word.trailing_zeros() as usize;
            if remaining == 0 {
                return low * 64 + trailing;
            }
            remaining -= 1;
            word &= word - 1;
            if word == 0 {
                return (low + 1) * 64;
            }
        }
    }

    pub fn matches(&self, domain: &str) -> bool {
        let reversed: String = domain.to_ascii_lowercase().chars().rev().collect();
        self.has(reversed.as_bytes())
    }

    fn has(&self, key: &[u8]) -> bool {
        let mut node_id: usize = 0;
        let mut bitmap_index: usize = 0;
        for &current_char in key {
            loop {
                if bitmap_index >= self.label_bitmap.len() * 64 {
                    return false;
                }
                if Self::get_bit(&self.label_bitmap, bitmap_index) {
                    return false;
                }
                if bitmap_index < node_id || bitmap_index - node_id >= self.labels.len() {
                    return false;
                }
                let next_label = self.labels[bitmap_index - node_id];
                if next_label == PREFIX_LABEL {
                    return true;
                }
                if next_label == ROOT_LABEL {
                    let next_node_id = self.count_zeros(bitmap_index + 1);
                    let has_next = Self::get_bit(&self.leaves, next_node_id);
                    if current_char == b'.' && has_next {
                        return true;
                    }
                }
                if next_label == current_char {
                    break;
                }
                bitmap_index += 1;
            }
            node_id = self.count_zeros(bitmap_index + 1);
            if node_id == 0 {
                return false;
            }
            bitmap_index = self.select_ith_one(node_id - 1) + 1;
        }
        if Self::get_bit(&self.leaves, node_id) {
            return true;
        }
        loop {
            if bitmap_index >= self.label_bitmap.len() * 64 {
                return false;
            }
            if Self::get_bit(&self.label_bitmap, bitmap_index) {
                return false;
            }
            if bitmap_index < node_id || bitmap_index - node_id >= self.labels.len() {
                return false;
            }
            let next_label = self.labels[bitmap_index - node_id];
            if next_label == PREFIX_LABEL || next_label == ROOT_LABEL {
                return true;
            }
            bitmap_index += 1;
        }
    }
}

/// IP 区间集合（SRS 的 ip_cidr 项序列化为区间）。
#[derive(Debug, Clone, Default)]
pub struct IpRangeSet {
    ranges: Vec<(IpAddr, IpAddr)>,
}

impl IpRangeSet {
    pub fn contains(&self, address: IpAddr) -> bool {
        self.ranges
            .iter()
            .any(|(from, to)| ip_between(address, *from, *to))
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }
}

fn ip_between(address: IpAddr, from: IpAddr, to: IpAddr) -> bool {
    match (address, from, to) {
        (IpAddr::V4(address), IpAddr::V4(from), IpAddr::V4(to)) => {
            u32::from(from) <= u32::from(address) && u32::from(address) <= u32::from(to)
        }
        (IpAddr::V6(address), IpAddr::V6(from), IpAddr::V6(to)) => {
            u128::from(from) <= u128::from(address) && u128::from(address) <= u128::from(to)
        }
        _ => false,
    }
}

#[derive(Debug)]
pub struct SrsRule {
    domain: Option<DomainMatcher>,
    domain_keyword: Vec<String>,
    domain_regex: Vec<Regex>,
    ip_cidr: IpRangeSet,
    invert: bool,
}

impl SrsRule {
    fn has_domain_conditions(&self) -> bool {
        self.domain.is_some() || !self.domain_keyword.is_empty() || !self.domain_regex.is_empty()
    }

    fn domain_conditions_match(&self, domain: &str) -> bool {
        if let Some(matcher) = &self.domain {
            if !matcher.matches(domain) {
                return false;
            }
        }
        if !self.domain_keyword.is_empty()
            && !self
                .domain_keyword
                .iter()
                .any(|keyword| domain.contains(keyword.as_str()))
        {
            return false;
        }
        if !self.domain_regex.is_empty()
            && !self.domain_regex.iter().any(|regex| regex.is_match(domain))
        {
            return false;
        }
        true
    }

    fn matches(&self, domain: Option<&str>, addresses: &[IpAddr]) -> bool {
        let mut matched = true;
        if self.has_domain_conditions() {
            let Some(domain) = domain else {
                return false;
            };
            matched &= self.domain_conditions_match(domain);
        }
        if !self.ip_cidr.is_empty() {
            matched &= addresses
                .iter()
                .any(|address| self.ip_cidr.contains(*address));
        }
        if self.invert {
            !matched
        } else {
            matched
        }
    }
}

/// 一个 `.srs` 文件（多条 OR 规则）。
#[derive(Debug, Default)]
pub struct SrsRuleSet {
    rules: Vec<SrsRule>,
    has_ip_cidr: bool,
}

impl SrsRuleSet {
    pub fn load(path: &Path) -> Result<Self> {
        let data = std::fs::read(path)
            .with_context(|| format!("read rule-set file \"{}\"", path.display()))?;
        Self::load_bytes(&data)
            .with_context(|| format!("parse rule-set file \"{}\"", path.display()))
    }

    pub fn load_bytes(data: &[u8]) -> Result<Self> {
        if data.len() < 4 || &data[0..3] != MAGIC {
            bail!("not a sing-box rule-set file (bad magic)");
        }
        let version = data[3];
        if version > MAX_SUPPORTED_VERSION {
            bail!("unsupported rule-set version {version}");
        }
        const MAX_DECOMPRESSED_SIZE: u64 = 256 * 1024 * 1024;
        let decoder = ZlibDecoder::new(&data[4..]);
        let mut raw = Vec::new();
        decoder
            .take(MAX_DECOMPRESSED_SIZE + 1)
            .read_to_end(&mut raw)
            .context("decompress rule-set")?;
        if raw.len() as u64 > MAX_DECOMPRESSED_SIZE {
            bail!("decompressed rule-set is too large");
        }
        let mut cursor = Cursor::new(&raw);
        let rule_count = cursor.read_uvarint()? as usize;
        if rule_count > 1 << 20 {
            bail!("rule-set has too many rules");
        }
        let mut rules = Vec::with_capacity(rule_count);
        let mut has_ip_cidr = false;
        for _ in 0..rule_count {
            let rule = read_rule(&mut cursor, version)?;
            has_ip_cidr |= !rule.ip_cidr.is_empty();
            rules.push(rule);
        }
        if cursor.remaining() > 0 {
            // 尾随数据不影响使用，部分生成器会留空填充。
        }
        Ok(Self { rules, has_ip_cidr })
    }

    /// 域名是否命中（不看 IP 条件）。
    pub fn match_domain(&self, domain: &str) -> bool {
        self.rules
            .iter()
            .any(|rule| rule.matches(Some(domain), &[]))
    }

    /// 带应答地址的完整匹配（DNS 规则的 ip_accept_any / ip_cidr 检查用）。
    pub fn match_addresses(&self, domain: Option<&str>, addresses: &[IpAddr]) -> bool {
        self.rules
            .iter()
            .any(|rule| rule.matches(domain, addresses))
    }

    pub fn has_ip_cidr(&self) -> bool {
        self.has_ip_cidr
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }
}

fn read_rule(cursor: &mut Cursor<'_>, version: u8) -> Result<SrsRule> {
    let rule_type = cursor.read_u8()?;
    match rule_type {
        0 => read_default_rule(cursor, version),
        1 => bail!("logical rule-set rules are not supported"),
        other => bail!("unknown rule-set rule type {other}"),
    }
}

fn read_default_rule(cursor: &mut Cursor<'_>, _version: u8) -> Result<SrsRule> {
    let mut rule = SrsRule {
        domain: None,
        domain_keyword: Vec::new(),
        domain_regex: Vec::new(),
        ip_cidr: IpRangeSet::default(),
        invert: false,
    };
    loop {
        let item_type = cursor.read_u8()?;
        match item_type {
            ITEM_QUERY_TYPE => cursor.skip_list(2)?,
            ITEM_NETWORK => {
                cursor.read_string_list()?;
            }
            ITEM_DOMAIN => {
                rule.domain = Some(DomainMatcher::read(cursor)?);
            }
            ITEM_DOMAIN_KEYWORD => {
                rule.domain_keyword = cursor.read_string_list()?;
            }
            ITEM_DOMAIN_REGEX => {
                for pattern in cursor.read_string_list()? {
                    rule.domain_regex.push(
                        Regex::new(&pattern).with_context(|| {
                            format!("invalid rule-set domain_regex \"{pattern}\"")
                        })?,
                    );
                }
            }
            ITEM_SOURCE_IP_CIDR => {
                let _ = read_ip_set(cursor)?;
            }
            ITEM_IP_CIDR => {
                rule.ip_cidr = read_ip_set(cursor)?;
            }
            ITEM_SOURCE_PORT | ITEM_PORT => cursor.skip_list(2)?,
            ITEM_SOURCE_PORT_RANGE
            | ITEM_PORT_RANGE
            | ITEM_PROCESS_NAME
            | ITEM_PROCESS_PATH
            | ITEM_PACKAGE_NAME
            | ITEM_WIFI_SSID
            | ITEM_WIFI_BSSID
            | ITEM_PROCESS_PATH_REGEX => {
                cursor.read_string_list()?;
            }
            ITEM_NETWORK_TYPE => {
                let count = cursor.read_uvarint()? as usize;
                cursor.read_exact(count)?;
            }
            ITEM_NETWORK_IS_EXPENSIVE | ITEM_NETWORK_IS_CONSTRAINED => {}
            ITEM_ADGUARD_DOMAIN => bail!("AdGuard domain rule-set items are not supported"),
            ITEM_NETWORK_INTERFACE_ADDRESS | ITEM_DEFAULT_INTERFACE_ADDRESS => {
                bail!("network interface address rule-set items are not supported")
            }
            ITEM_FINAL => {
                rule.invert = cursor.read_u8()? != 0;
                return Ok(rule);
            }
            other => bail!("unknown rule-set item type {other}"),
        }
    }
}

fn read_ip_set(cursor: &mut Cursor<'_>) -> Result<IpRangeSet> {
    let version = cursor.read_u8()?;
    if version != 1 {
        bail!("unsupported ip set version {version}");
    }
    let count = cursor.read_u64_be()? as usize;
    if count > 1 << 24 {
        bail!("ip set has too many ranges");
    }
    let mut set = IpRangeSet::default();
    for _ in 0..count {
        let from_length = cursor.read_uvarint()? as usize;
        let from_bytes = cursor.read_exact(from_length)?;
        let to_length = cursor.read_uvarint()? as usize;
        let to_bytes = cursor.read_exact(to_length)?;
        let from = bytes_to_ip(from_bytes)?;
        let to = bytes_to_ip(to_bytes)?;
        set.ranges.push((from, to));
    }
    Ok(set)
}

fn bytes_to_ip(bytes: &[u8]) -> Result<IpAddr> {
    match bytes.len() {
        4 => Ok(IpAddr::from([bytes[0], bytes[1], bytes[2], bytes[3]])),
        16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(bytes);
            Ok(IpAddr::from(octets))
        }
        other => bail!("invalid ip set address length {other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_real_geosite_cn() {
        let path = Path::new("../ref/ShellCrash-Rs/bin/geodata/srs_geosite_cn.srs");
        if !path.exists() {
            eprintln!("skip: {} not found", path.display());
            return;
        }
        let rule_set = SrsRuleSet::load(path).unwrap();
        assert!(rule_set.rule_count() >= 1);
        for domain in [
            "baidu.com",
            "www.baidu.com",
            "qq.com",
            "www.qq.com",
            "taobao.com",
            "weibo.com",
            "163.com",
        ] {
            assert!(
                rule_set.match_domain(domain),
                "{domain} should match cn set"
            );
        }
        for domain in ["google.com", "github.com", "example.com", "cloudflare.com"] {
            assert!(
                !rule_set.match_domain(domain),
                "{domain} should not match cn set"
            );
        }
    }

    /// 用 Go 参考实现（sing-box `common/srs` + `common/domain`）生成的样本交叉验证：
    /// 240 个应命中 + 20 个不应命中。
    #[test]
    fn matches_go_reference_samples() {
        let path = Path::new("../ref/ShellCrash-Rs/bin/geodata/srs_geosite_cn.srs");
        if !path.exists() {
            eprintln!("skip: {} not found", path.display());
            return;
        }
        let rule_set = SrsRuleSet::load(path).unwrap();
        let fixture = Path::new("tests/fixtures/srs_geosite_cn_sample.txt");
        let text = std::fs::read_to_string(fixture).unwrap();
        let mut checked = 0usize;
        for line in text.lines() {
            let Some((tag, domain)) = line.split_once(' ') else {
                continue;
            };
            match tag {
                "T" => {
                    assert!(
                        rule_set.match_domain(domain),
                        "go reference says {domain} should match"
                    );
                    checked += 1;
                }
                "F" => {
                    assert!(
                        !rule_set.match_domain(domain),
                        "go reference says {domain} should NOT match"
                    );
                    checked += 1;
                }
                _ => {}
            }
        }
        assert!(checked >= 200, "fixture too small: {checked}");
    }

    /// 仓库内置的小规则集（Go 参考实现生成，version 4），保证 CI-less 环境也能测。
    #[test]
    fn matches_bundled_fixture() {
        let fixture = Path::new("tests/fixtures/test-geosite.srs");
        let rule_set = SrsRuleSet::load(fixture).unwrap();
        for domain in [
            "baidu.com",        // exact domain
            "cn",               // exact suffix root
            "foo.cn",           // suffix
            "a.b.cn",           // 多级子域
            "bilibili.com",     // 精确域名（同时也是后缀）
            "www.bilibili.com", // 后缀
        ] {
            assert!(rule_set.match_domain(domain), "{domain} should match");
        }
        for domain in [
            "www.baidu.com", // domain 只匹配精确域名，不匹配子域（与 sing-box 一致）
            "google.com",
            "example.com",
            "cn.example",
        ] {
            assert!(!rule_set.match_domain(domain), "{domain} should not match");
        }
    }

    #[test]
    fn rejects_bad_files() {
        assert!(SrsRuleSet::load_bytes(b"not-srs").is_err());
        assert!(SrsRuleSet::load_bytes(b"SRS\x09").is_err());
    }
}

#[cfg(test)]
mod overflow_tests {
    use super::Cursor;

    #[test]
    fn read_exact_rejects_overflow() {
        let data = [0u8; 4];
        let mut cursor = Cursor::new(&data);
        assert!(cursor.read_exact(usize::MAX).is_err());
        assert!(cursor.read_exact(8).is_err());
    }

    #[test]
    fn skip_list_rejects_overflow() {
        // count = 2^62 的 uvarint 编码，element_size=2 时相乘会溢出。
        let data = [0x80u8, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x40];
        let mut cursor = Cursor::new(&data);
        assert!(cursor.skip_list(2).is_err());
    }
}
