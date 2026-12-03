//! 采集器注册表（执行顺序即此顺序；并行运行，顺序只影响 manifest 汇总）。
//! 工厂扩展：新采集器（组件/数据库取证等）实现 `tl_core::Collector` trait 后在 `all()` 注册一行即可，
//! 自动获得并行执行、--only/--skip 过滤、manifest 四态统计与 TLSC 打包（M17 起 ln_oracle 即此模式）。

pub mod account;
pub mod authkeys;
pub mod cron;
pub mod docker;
pub mod files;
pub mod history;
pub mod host;
pub mod login;
pub mod netstat;
pub mod oracle;
pub mod persist;
pub mod process;
pub mod ransom;
pub mod service;
pub mod startup;

use tl_core::Collector;

pub fn all() -> Vec<Box<dyn Collector>> {
    vec![
        Box::new(login::LoginCollector),
        Box::new(account::AccountCollector),
        Box::new(cron::CronCollector),
        Box::new(host::HostCollector),
        Box::new(startup::StartupCollector),
        Box::new(authkeys::AuthKeysCollector),
        Box::new(history::HistoryCollector),
        Box::new(netstat::NetstatCollector),
        Box::new(process::ProcessCollector),
        Box::new(ransom::RansomCollector),
        Box::new(files::FilesCollector),
        Box::new(service::ServiceCollector),
        Box::new(docker::DockerCollector),
        // 组件/数据库取证（M17 工厂扩展示例：原件保全 + sqlplus 结构化）
        Box::new(oracle::OracleCollector),
        Box::new(persist::PersistCollector),
    ]
}
