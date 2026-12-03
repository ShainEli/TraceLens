//! 采集器注册表（事件型 events/ + 快照型 snapshots/；raw evtx 拷贝由 main 编排）

pub mod autorun;
pub mod browser;
pub mod console;
pub mod last_activity;
pub mod mssql;
pub mod netstat;
pub mod process;
pub mod ransom;
pub mod service;
pub mod sysinfo_col;
pub mod task;
pub mod user_check;

use tl_core::Collector;

pub fn all() -> Vec<Box<dyn Collector>> {
    vec![
        Box::new(user_check::UserCheckCollector),
        Box::new(task::TaskCollector),
        Box::new(console::ConsoleCollector),
        Box::new(mssql::MssqlCollector),
        Box::new(autorun::AutorunCollector),
        Box::new(last_activity::LastActivityCollector),
        Box::new(process::ProcessCollector),
        Box::new(ransom::RansomCollector),
        Box::new(netstat::NetstatCollector),
        Box::new(service::ServiceCollector),
        Box::new(browser::BrowserCollector),
        Box::new(sysinfo_col::SysInfoCollector),
    ]
}
