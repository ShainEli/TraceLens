//! TLSC v1 类型码表（单一事实源）。
//! 规则：`<模块 id>.<子类型>`，全小写英文稳定码；平台端渲染中文展示文本。
//! 新增类型必须先登记于此，再同步 TraceLens `services/tlsc.rs` 的映射（有测试互锁）。

pub const SPEC: &str = "tlsc/1";

/// Linux 端全部事件类型码（M1 全量）
pub const LINUX_TYPES: &[&str] = &[
    // 登录与提权
    "ln_login.ssh_ok",
    "ln_login.ssh_failed",
    "ln_login.invalid_user",
    "ln_login.sudo",
    "ln_login.su",
    "ln_login.wtmp_session",
    "ln_login.btmp_failed",
    // 账户审计
    "ln_account.passwd",
    "ln_account.shadow",
    "ln_account.login_users",
    "ln_account.root_accounts",
    "ln_account.file_change",
    "ln_account.sudoers",
    // 计划任务
    "ln_cron.entry",
    // 主机信息
    "ln_host.hostname",
    "ln_host.os",
    "ln_host.uptime",
    "ln_host.listen",
    "ln_host.ip",
    "ln_ransom.note",
    // 启动项
    "ln_startup.entry",
    // 授权公钥
    "ln_authkeys.entry",
    // 命令历史
    "ln_history.line",
    // 网络连接
    "ln_netstat.conn",
    // 进程
    "ln_process.proc",
    // 文件扫描
    "ln_files.webshell_scan",
    "ln_files.recent_tmp",
    "ln_files.suid",
    // 服务文件
    "ln_service.unit",
    // 容器
    "ln_docker.container",
    // Oracle 库内取证（M17：快照型，平台侧派生 database 批次；原件经 raw/oracle/ 保全）
    "ln_oracle.objects",
    "ln_oracle.source",
    "ln_oracle.jobs",
    "ln_oracle.users",
    // 持久化与对抗痕迹（L1：手册检查项补漏）
    "ln_persist.entry",
];

/// Windows 端全部类型码（win_* 为事件型，sys_* 为快照型；sys_* 命名与 Linux ln_* 语义对齐；M3 增 autorun/last_activity/账户增强）
pub const WINDOWS_TYPES: &[&str] = &[
    // 账户检查（account 常规清单 / hidden_account ProfileList 差集 / clone_detected SAM F50）
    "win_user_check.account",
    "win_user_check.hidden_account",
    "win_user_check.clone_detected",
    // 启动项（Run 键 / 启动文件夹 lnk / Winlogon 劫持位 / WMI 事件订阅）
    "sys_autorun.run_key",
    "sys_autorun.startup_folder",
    "sys_autorun.winlogon",
    "sys_autorun.wmi_subscription",
    // 最近活动（Prefetch 执行痕迹 / Recent 快捷方式 / UserAssist 计数）
    "win_last_activity.exec",
    "win_last_activity.file_open",
    "win_last_activity.userassist",
    // 计划任务定义（Tasks XML）
    "win_task.definition",
    // PowerShell 控制台历史
    "win_console_history.line",
    // MSSQL 错误日志登录审计
    "win_mssql.login_failed",
    "win_mssql.login_ok",
    // 快照：进程 / 网络 / 服务 / 浏览器 / 主机信息
    "sys_process.proc",
    "sys_netstat.conn",
    "sys_service.svc",
    "sys_browser.visit",
    "sys_browser.download",
    "sys_info.report",
    "win_ransom.note",
];

/// 校验类型码已登记（采集端发射前 / 平台端映射测试使用）
pub fn is_registered(t: &str) -> bool {
    LINUX_TYPES.contains(&t) || WINDOWS_TYPES.contains(&t)
}
