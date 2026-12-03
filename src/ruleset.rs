//! 本地规则集（`.srs`）加载与共享。

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use anyhow::{bail, Context, Result};

use crate::config;
use crate::srs::SrsRuleSet;

#[derive(Default)]
pub struct RuleSetStore {
    sets: HashMap<String, Arc<SrsRuleSet>>,
}

impl RuleSetStore {
    /// 加载 `route.rule_set` 里的全部本地规则集。
    ///
    /// 相对路径按当前工作目录（`-D`）解析，与 sing-box 一致。
    pub fn load(options: &config::RouteOptions) -> Result<Self> {
        let mut sets = HashMap::new();
        for rule_set in &options.rule_set {
            if rule_set.tag.is_empty() {
                bail!("rule_set tag is required");
            }
            match rule_set.kind.as_str() {
                "local" => {}
                "remote" => bail!(
                    "rule_set \"{}\" type remote is not supported by this kernel (use local)",
                    rule_set.tag
                ),
                other => bail!(
                    "rule_set \"{}\" type \"{other}\" is not supported",
                    rule_set.tag
                ),
            }
            if rule_set.format != "binary" {
                bail!(
                    "rule_set \"{}\" format \"{}\" is not supported (only local binary .srs)",
                    rule_set.tag,
                    rule_set.format
                );
            }
            if rule_set.path.is_empty() {
                bail!("rule_set \"{}\" type local requires path", rule_set.tag);
            }
            let set = SrsRuleSet::load(Path::new(&rule_set.path))
                .with_context(|| format!("load rule_set \"{}\"", rule_set.tag))?;
            sets.insert(rule_set.tag.clone(), Arc::new(set));
        }
        Ok(Self { sets })
    }

    pub fn get(&self, tag: &str) -> Option<&Arc<SrsRuleSet>> {
        self.sets.get(tag)
    }

    pub fn is_empty(&self) -> bool {
        self.sets.is_empty()
    }
}
