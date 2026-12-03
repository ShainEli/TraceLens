//! TraceLens core：全部业务服务（解析/入库/查询/统计/工件/进程链/研判证据/报告）。
//! 纯 Rust、零 Tauri 依赖、保持「本地目录 + SQLite」假设——桌面 app 与未来 Web server 共用。
//!
//! 路径约定：core 内模块保持 `crate::services::…` 层级（与拆分前 src-tauri 布局一致，
//! 搬迁零改写）；app 与集成测试经 `tracelens_lib::services::…` 门面原路径访问。
//! 事件出口统一走 [`services::EventSink`] 抽象，由宿主（桌面 app / server）注入。

pub mod services;

#[cfg(any(test, feature = "test-util"))]
pub mod testutil;

use std::path::PathBuf;
use std::sync::OnceLock;

/// Root directory for all runtime data. The desktop app keeps its executable-directory default;
/// server hosts can install a dedicated working directory before initializing services.
#[derive(Clone, Debug)]
pub struct RootDir(PathBuf);

impl RootDir {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self(path.into())
    }

    pub fn path(&self) -> &std::path::Path {
        &self.0
    }
}

static ROOT_DIR: OnceLock<RootDir> = OnceLock::new();

/// Install the process-wide root before starting services. Returns false if already initialized.
pub fn set_root_dir(root: RootDir) -> bool {
    ROOT_DIR.set(root).is_ok()
}

pub fn default_root_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|p| p.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

/// 程序所在目录（数据与日志均落在此处，保证离线绿色运行）
pub fn app_dir() -> PathBuf {
    ROOT_DIR.get().map(|root| root.path().to_path_buf()).unwrap_or_else(default_root_dir)
}

pub fn db_dir() -> PathBuf {
    app_dir().join("db")
}

pub fn data_dir() -> PathBuf {
    app_dir().join("data")
}

pub fn web_dir() -> PathBuf {
    data_dir().join("web")
}
