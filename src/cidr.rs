//! IP CIDR / 地址集合匹配（路由规则、SRS 规则集共用）。

use std::net::IpAddr;

use anyhow::{bail, Context, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    network: IpAddr,
    prefix: u8,
}

impl Cidr {
    pub fn parse(text: &str) -> Result<Self> {
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => {
                let prefix: u8 = prefix
                    .parse()
                    .with_context(|| format!("invalid cidr prefix in \"{text}\""))?;
                (address, Some(prefix))
            }
            None => (text, None),
        };
        let network: IpAddr = address
            .parse()
            .with_context(|| format!("invalid cidr \"{text}\""))?;
        let prefix = prefix.unwrap_or(if network.is_ipv4() { 32 } else { 128 });
        let max = if network.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            bail!("invalid cidr \"{text}\": prefix out of range");
        }
        Ok(Self { network, prefix })
    }

    pub fn contains(&self, address: IpAddr) -> bool {
        match (self.network, address) {
            (IpAddr::V4(network), IpAddr::V4(address)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - self.prefix)
                };
                (u32::from(network) & mask) == (u32::from(address) & mask)
            }
            (IpAddr::V6(network), IpAddr::V6(address)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - self.prefix)
                };
                (u128::from(network) & mask) == (u128::from(address) & mask)
            }
            _ => false,
        }
    }
}

/// 一组 CIDR。
#[derive(Debug, Clone, Default)]
pub struct CidrSet {
    entries: Vec<Cidr>,
}

impl CidrSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn parse_all<I, S>(values: I) -> Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut set = Self::new();
        for value in values {
            set.push(Cidr::parse(value.as_ref())?);
        }
        Ok(set)
    }

    pub fn push(&mut self, cidr: Cidr) {
        self.entries.push(cidr);
    }

    pub fn contains(&self, address: IpAddr) -> bool {
        self.entries.iter().any(|cidr| cidr.contains(address))
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_matching() {
        let cidr = Cidr::parse("192.168.0.0/16").unwrap();
        assert!(cidr.contains("192.168.1.60".parse().unwrap()));
        assert!(!cidr.contains("192.169.1.60".parse().unwrap()));
        assert!(Cidr::parse("10.0.0.1")
            .unwrap()
            .contains("10.0.0.1".parse().unwrap()));
        assert!(Cidr::parse("bad").is_err());
    }

    #[test]
    fn ipv6_matching() {
        let cidr = Cidr::parse("fc00::/16").unwrap();
        assert!(cidr.contains("fc00::1".parse().unwrap()));
        assert!(!cidr.contains("fd00::1".parse().unwrap()));
        assert!(!cidr.contains("10.0.0.1".parse().unwrap()));
    }

    #[test]
    fn cidr_set_any_match() {
        let set = CidrSet::parse_all(["10.0.0.0/8", "192.168.0.0/16"]).unwrap();
        assert!(set.contains("10.2.3.4".parse().unwrap()));
        assert!(set.contains("192.168.2.3".parse().unwrap()));
        assert!(!set.contains("8.8.8.8".parse().unwrap()));
    }
}
