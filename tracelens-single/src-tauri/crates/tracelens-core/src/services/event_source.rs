//! 事件来源归类（TLSC-06）：旧格式采集器 JSON 与 TLSC 采集包的来源名统一归类。
//!
//! 旧格式 `source_file` 是文件名（`download.json` / `lastactivity.json` / `taskschedule.json` /
//! `installlog.json`，大小写不定），TLSC `source_file` 是 `tlsc:<分片名>`
//! （`tlsc:sys_browser` / `tlsc:win_last_activity` / `tlsc:win_task`）。
//! 两者 provider/channel 口径不同（旧格式 provider 恒 `Get-Logs-Tool`、语义名在 channel；
//! TLSC 语义名在 provider、channel 为空），故按 `source_file` 归类，取数与判据共用这一份定义，
//! 避免各处散落 LIKE 模式只认旧格式而漏掉采集器包。

/// 事件型采集器来源类别（快照型不在此列）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Category {
    /// 计划任务
    Task,
    /// 浏览器下载
    Download,
    /// 最近活动（执行痕迹 / UserAssist / 最近打开）
    Run,
    /// 服务安装日志（旧格式独有，TLSC 服务为快照）
    Install,
}

impl Category {
    /// 该类的 SQL 来源条件（旧格式文件名模式 + TLSC 来源名），可直接拼进 WHERE。
    pub fn source_condition(self) -> &'static str {
        match self {
            Category::Task => "(source_file LIKE '%taskschedule%' OR source_file LIKE 'tlsc:win_task%')",
            Category::Download => "(source_file LIKE '%download%' OR source_file LIKE 'tlsc:sys_browser%')",
            Category::Run => "(source_file LIKE '%lastactivity%' OR source_file LIKE 'tlsc:win_last_activity%')",
            Category::Install => "(source_file LIKE '%installlog%')",
        }
    }
}

/// 从 `source_file` 判定类别（大小写不敏感）；非事件型采集器来源返回 None。
pub fn category_of(source_file: &str) -> Option<Category> {
    let s = source_file.to_ascii_lowercase();
    if s.contains("taskschedule") || s.starts_with("tlsc:win_task") {
        Some(Category::Task)
    } else if s.contains("download") || s.starts_with("tlsc:sys_browser") {
        Some(Category::Download)
    } else if s.contains("lastactivity") || s.starts_with("tlsc:win_last_activity") {
        Some(Category::Run)
    } else if s.contains("installlog") {
        Some(Category::Install)
    } else {
        None
    }
}

/// 多类来源条件以 OR 组合并整体加括号，供「多类任一」的取数点使用。
pub fn combined_condition(cats: &[Category]) -> String {
    format!("({})", cats.iter().map(|c| c.source_condition()).collect::<Vec<_>>().join(" OR "))
}

/// 最近活动类「用户主动运行/打开」摘要标记（小写）：旧格式 Action 短语 + TLSC 摘要短语。
/// 供同日动作等按摘要筛选的位置共用，避免只认旧格式短语。
pub const RUN_MARKERS: &[&str] = &[
    "run executable",
    "user assist",
    "打开应用程序",
    "执行痕迹",
    "userassist",
    "最近打开",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn category_of_covers_both_formats() {
        for s in ["TaskSchedule.json", "taskschedule.json", "tlsc:win_task"] {
            assert_eq!(category_of(s), Some(Category::Task), "{s}");
        }
        for s in ["download.json", "Download.JSON", "tlsc:sys_browser"] {
            assert_eq!(category_of(s), Some(Category::Download), "{s}");
        }
        for s in ["LastActivity.json", "lastactivity.json", "tlsc:win_last_activity"] {
            assert_eq!(category_of(s), Some(Category::Run), "{s}");
        }
        assert_eq!(category_of("InstallLog.json"), Some(Category::Install));
        assert_eq!(category_of("Security.evtx"), None);
        assert_eq!(category_of("tlsc:win_console_history"), None);
    }

    #[test]
    fn source_condition_matches_both_formats() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE windows_event(source_file TEXT);
             INSERT INTO windows_event VALUES ('download.json'),('tlsc:sys_browser'),
             ('LastActivity.json'),('tlsc:win_last_activity'),('taskschedule.json'),
             ('tlsc:win_task'),('InstallLog.json'),('Security.evtx');",
        )
        .unwrap();
        let count = |cat: Category| -> i64 {
            conn.query_row(
                &format!("SELECT COUNT(*) FROM windows_event WHERE {}", cat.source_condition()),
                [],
                |r| r.get(0),
            )
            .unwrap()
        };
        assert_eq!(count(Category::Download), 2);
        assert_eq!(count(Category::Run), 2);
        assert_eq!(count(Category::Task), 2);
        assert_eq!(count(Category::Install), 1);
        let combined = combined_condition(&[Category::Run, Category::Download, Category::Install, Category::Task]);
        let n: i64 = conn
            .query_row(&format!("SELECT COUNT(*) FROM windows_event WHERE {combined}"), [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 7, "四类共 7 行，Security.evtx 不在内");
    }
}
