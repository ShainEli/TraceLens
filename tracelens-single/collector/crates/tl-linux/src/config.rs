use serde::{Deserialize, Serialize};
use std::path::{Component, Path};
pub const DEFAULT_RAW: u64 = 8 * 1024 * 1024 * 1024;
pub const FIXED_IDS: &[&str] = &[
    "raw_varlog",
    "raw_conf",
    "raw_history",
    "raw_journal",
    "raw_container_logs",
    "raw_component_logs",
    "raw_extra",
];
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Config {
    pub version: u32,
    pub extra_sources: Vec<ExtraSource>,
    pub disabled_sources: Vec<String>,
    pub limits: Limits,
    /// Explicit opt-in; no automatic identity switching or interactive authentication.
    pub oracle_query: bool,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            version: 1,
            extra_sources: vec![],
            disabled_sources: vec![],
            limits: Limits::default(),
            oracle_query: false,
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Limits {
    pub total_raw_bytes: u64,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            total_raw_bytes: DEFAULT_RAW,
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ExtraSource {
    pub id: String,
    pub kind: String,
    pub paths: Vec<String>,
    #[serde(default)]
    pub recursive: bool,
    #[serde(default = "default_include")]
    pub include: Vec<String>,
    #[serde(default = "depth")]
    pub max_depth: usize,
    #[serde(default = "source_bytes")]
    pub max_bytes: u64,
}
fn default_include() -> Vec<String> {
    vec!["*".into()]
}
fn depth() -> usize {
    8
}
fn source_bytes() -> u64 {
    512 * 1024 * 1024
}
impl Config {
    pub fn load(path: &Path) -> anyhow::Result<(Self, String)> {
        use sha2::Digest;
        let meta = std::fs::metadata(path)?;
        anyhow::ensure!(
            meta.is_file() && meta.len() <= 1024 * 1024,
            "配置必须为 ≤1MiB 普通文件"
        );
        let b = std::fs::read(path)?;
        let cfg: Self = serde_json::from_slice(&b)?;
        cfg.validate()?;
        Ok((cfg, format!("{:x}", sha2::Sha256::digest(&b))))
    }
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(self.version == 1, "未知配置 version");
        anyhow::ensure!(
            self.limits.total_raw_bytes > 0
                && self.limits.total_raw_bytes <= 64 * 1024 * 1024 * 1024,
            "totalRawBytes 必须为 1..64GiB"
        );
        anyhow::ensure!(self.extra_sources.len() <= 100, "额外源超过 100 项");
        let mut ids = std::collections::HashSet::new();
        for s in &self.extra_sources {
            anyhow::ensure!(
                !s.id.is_empty()
                    && s.id.len() <= 64
                    && s.id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                    && ids.insert(&s.id),
                "额外源 id 非法或重复"
            );
            anyhow::ensure!(s.kind == "log", "仅支持 kind=log");
            anyhow::ensure!(
                !s.paths.is_empty() && s.paths.len() <= 32,
                "paths 必须为 1..32 项"
            );
            for p in &s.paths {
                validate_path(p)?;
            }
            anyhow::ensure!(
                (1..=16).contains(&s.max_depth)
                    && s.max_bytes > 0
                    && s.max_bytes <= self.limits.total_raw_bytes,
                "额外源深度或字节上限无效"
            );
            anyhow::ensure!(
                !s.include.is_empty()
                    && s.include.len() <= 32
                    && s.include
                        .iter()
                        .all(|s| !s.is_empty() && s.len() <= 256 && !s.contains(['/', '\\'])),
                "include 仅允许文件名通配"
            );
        }
        for s in &self.disabled_sources {
            anyhow::ensure!(FIXED_IDS.contains(&s.as_str()), "未知 disabledSources: {s}");
        }
        Ok(())
    }
    pub fn enabled(&self, id: &str) -> bool {
        !self.disabled_sources.iter().any(|s| s == id)
    }
}
pub fn validate_path(p: &str) -> anyhow::Result<()> {
    let path = Path::new(p);
    anyhow::ensure!(
        path.is_absolute()
            && !p.contains(['\0', '\\'])
            && !path.components().any(|c| matches!(c, Component::ParentDir)),
        "非法绝对来源路径"
    );
    let s = path
        .components()
        .filter_map(|c| {
            if let Component::Normal(v) = c {
                v.to_str()
            } else {
                None
            }
        })
        .collect::<Vec<_>>();
    anyhow::ensure!(
        !s.is_empty() && !matches!(s[0], "proc" | "sys" | "dev"),
        "禁止来源根 /、/proc、/sys、/dev"
    );
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_config() {
        assert!(serde_json::from_str::<Config>(r#"{"unknown":true}"#).is_err());
        for p in ["/", "/proc/x", "/sys", "/dev/fd/1", "/tmp/../etc"] {
            assert!(validate_path(p).is_err());
        }
        // 来源路径按 Unix 语义判绝对路径；Windows 宿主上 "/data/logs" 不是绝对路径，这一条只在 unix 上断言
        #[cfg(unix)]
        assert!(validate_path("/data/logs").is_ok());
        let mut c = Config::default();
        c.limits.total_raw_bytes = 0;
        assert!(c.validate().is_err());
    }
}
