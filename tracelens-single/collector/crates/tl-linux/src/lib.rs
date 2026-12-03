//! Linux collector modules; CLI orchestration lives in main.rs.
pub mod collectors;
pub mod command;
pub mod component_logs;
pub mod config;
pub mod container_logs;
pub mod diagnostics;
pub mod journal;
pub mod raw_logs;
pub mod sysinfo;
pub mod systemd;
