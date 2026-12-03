//! manifest.json：采集包元数据与取证完整性（spec/工具/主机/运行上下文/逐采集器状态/文件哈希）。

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Serialize, Deserialize, Clone)]
pub struct Manifest {
    pub spec: String,
    pub tool: ToolInfo,
    pub host: HostInfo,
    pub run: RunInfo,
    pub collectors: Vec<CollectorStat>,
    pub files: Vec<FileStat>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct ToolInfo {
    pub name: String,
    pub version: String,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct HostInfo {
    pub hostname: String,
    #[serde(default)]
    pub ip: Vec<String>,
    #[serde(default)]
    pub os: String,
    pub arch: String,
    #[serde(default)]
    pub tz: String,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct RunInfo {
    pub started: String,
    pub finished: String,
    /// root | administrator | user（能力声明，平台据此提示权限缺口）
    pub elevation: String,
    pub duration_ms: u64,
    /// 采集参数摘要（since/until/full_disk/with_raw/hash）
    pub args: Value,
}

/// 采集器终态：ok / empty / degraded / failed
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Ok,
    Empty,
    Degraded,
    Failed,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct CollectorStat {
    pub id: String,
    pub status: Status,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub items: u64,
    pub ms: u64,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct FileStat {
    /// 相对包根路径，如 events/ln_login.jsonl
    pub path: String,
    pub sha256: String,
    pub bytes: u64,
    pub lines: u64,
}
