//! hosts 服务器：`path` 文件 + `predefined` 表。

use std::collections::HashMap;
use std::net::IpAddr;

use crate::config::ListOrString;

#[derive(Debug, Clone, Default)]
pub struct HostsTable {
    entries: HashMap<String, Vec<IpAddr>>,
}

impl HostsTable {
    pub fn new(paths: &[String], predefined: &HashMap<String, ListOrString>) -> Self {
        let mut table = Self::default();
        for path in paths {
            table.load_file(path);
        }
        for (domain, addresses) in predefined {
            let key = canonical(domain);
            let list = table.entries.entry(key).or_default();
            for text in &addresses.0 {
                if let Ok(address) = text.parse::<IpAddr>() {
                    if !list.contains(&address) {
                        list.push(address);
                    }
                }
            }
        }
        table
    }

    fn load_file(&mut self, path: &str) {
        let Ok(text) = std::fs::read_to_string(path) else {
            return;
        };
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            // hosts 格式：IP hostname [alias...]；行内 # 之后是注释。
            let line = line.split('#').next().unwrap_or("").trim();
            let mut fields = line.split_whitespace();
            let Some(address_text) = fields.next() else {
                continue;
            };
            let Ok(address) = address_text.parse::<IpAddr>() else {
                continue;
            };
            for name in fields {
                let key = canonical(name);
                if key.is_empty() {
                    continue;
                }
                let list = self.entries.entry(key).or_default();
                if !list.contains(&address) {
                    list.push(address);
                }
            }
        }
    }

    /// 查询域名（大小写不敏感、忽略末尾点）。
    pub fn lookup(&self, domain: &str) -> Option<&[IpAddr]> {
        self.entries.get(&canonical(domain)).map(Vec::as_slice)
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

fn canonical(domain: &str) -> String {
    domain.trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn predefined_lookup() {
        let mut predefined = HashMap::new();
        predefined.insert(
            "Time.Android.COM.".to_string(),
            ListOrString(vec!["203.107.6.88".into()]),
        );
        let table = HostsTable::new(&[], &predefined);
        let addresses = table.lookup("time.android.com").unwrap();
        assert_eq!(addresses, &[IpAddr::from([203, 107, 6, 88])]);
        assert!(table.lookup("other.com").is_none());
    }
}
