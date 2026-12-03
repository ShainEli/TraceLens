pub mod linux;
pub mod llm;
pub mod middleware;
pub mod batch_list;
pub mod batch_meta;
pub mod note;
pub mod windows;
pub mod proc_tree;
pub mod ioc;
pub mod memshell;
pub mod scanner;
pub mod threat;
pub mod edr;
pub mod report;
pub mod export_excel;
pub mod tlsc;
pub mod ps_decode;
pub mod customer;
pub mod correlate;
pub mod deep_analysis;
pub mod deep_session;
pub mod derived_logs;
pub mod detect_rules;
pub mod trace;
pub mod database;
pub mod fts;
pub mod global_search;
pub mod diff;
pub mod host;
pub mod risk;
pub mod entity;
pub mod event_source;
pub mod movement;
pub mod fileline;
pub mod health;
pub mod safety;
pub mod source_diag;
pub mod memory;
pub mod forensics;
pub mod timeline;
pub mod snapshot;

/// 事件出口抽象：core 不感知 Tauri 运行时——桌面 app 注入 emit_safe 适配器，
/// 未来 server 注入 SSE 推送；事件名与 payload 语义与桌面版完全一致。
pub type EventSink = std::sync::Arc<dyn Fn(&str, serde_json::Value) + Send + Sync>;

/// 静默 sink（未注入/测试场景 no-op，对齐 llm 客户端未注入时事件 no-op 的既有语义）
pub fn noop_sink() -> EventSink {
    std::sync::Arc::new(|_, _| {})
}

/// GA-D4：批次目录守卫——建目录后创建，失败路径（? 提前返回/panic）统一在 drop 时整体清理，
/// 成功路径显式 commit()（对齐 database 模块的失败清理语义；批次表不再显示半成品幽灵批次）
pub struct BatchDirGuard {
    path: std::path::PathBuf,
    armed: bool,
}

impl BatchDirGuard {
    pub fn new(path: std::path::PathBuf) -> Self {
        Self { path, armed: true }
    }
    /// 成功收尾：解除清理（守卫随后 drop 为 no-op）
    pub fn commit(mut self) {
        self.armed = false;
    }
}

impl Drop for BatchDirGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_dir_all(&self.path);
            log::warn!("上传失败，已清理批次目录：{}", self.path.display());
        }
    }
}

/// 未知时间的统一文案：时间不大于 0（采集器未给出时间）不是真实时刻，任何格式化路径都不得渲染成 1970 年
pub(crate) const UNKNOWN_TIME_TEXT: &str = "未知时间（无有效时间戳）";

/// 表格/Excel/紧凑列表使用的未知时间短文案
pub(crate) const EXCEL_UNKNOWN_TIME_TEXT: &str = "未知时间";

/// 分析机本地时间；未知时间不能渲染为 1970 年的真实事件。
pub(crate) fn event_time(ts: i64) -> String {
    if ts <= 0 { return UNKNOWN_TIME_TEXT.into(); }
    chrono::DateTime::from_timestamp(ts, 0)
        .map(|d| d.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_else(|| UNKNOWN_TIME_TEXT.into())
}

/// Excel 导出时间列：有效 Unix 秒格式化为分析机本地时间，不大于 0 输出「未知时间」（TLSC-05）
pub(crate) fn excel_time(ts: i64) -> String {
    if ts <= 0 { return EXCEL_UNKNOWN_TIME_TEXT.into(); }
    chrono::DateTime::from_timestamp(ts, 0)
        .map(|d| d.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_else(|| EXCEL_UNKNOWN_TIME_TEXT.into())
}

/// 批次时间范围可读文本（如多主机会话覆盖范围，TLSC-05）：不大于 0 的端点输出未知时间，两端均无效只写一次
pub(crate) fn format_time_range(range: &serde_json::Value) -> String {
    let Some(arr) = range.as_array() else {
        return UNKNOWN_TIME_TEXT.into();
    };
    let start = arr.first().and_then(serde_json::Value::as_i64).unwrap_or(0);
    let end = arr.get(1).and_then(serde_json::Value::as_i64).unwrap_or(0);
    if start <= 0 && end <= 0 {
        return UNKNOWN_TIME_TEXT.into();
    }
    format!("{} ~ {}", event_time(start), event_time(end))
}
