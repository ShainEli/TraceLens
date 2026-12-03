//! TraceLens 溯镜 —— 应急响应离线日志分析平台
//! 启动流程：logger → note.db → config.db（含 trace_rule）→ model.db → tauri::Builder
//! W0：业务核心在 `tracelens-core` crate（crates/tracelens-core，零 Tauri 依赖）；
//! 本包为 Tauri 壳（命令注册/日志/桌面事件适配器）。

pub mod commands;
pub mod logger;
pub mod services;

// core 根助手再导出（deep_live bin 与既有调用方零改动）
pub use tracelens_core::{app_dir, data_dir, db_dir, default_root_dir, set_root_dir, web_dir, RootDir};

use std::fs;

#[tauri::command]
async fn get_file_stats() -> Result<serde_json::Value, String> {
    // R3：walkdir 扫四个数据目录在多批次现场秒级，进 blocking 线程（首页加载不再冻结 UI）
    tauri::async_runtime::spawn_blocking(|| {
        let count = |sub: &str| {
            walkdir::WalkDir::new(data_dir().join(sub))
                .into_iter()
                .filter_map(|e| e.ok())
                .filter(|e| e.file_type().is_file())
                .count()
        };
        serde_json::json!({
            "windows_files": count("windows"),
            "linux_files": count("linux"),
            "memshell_files": count("memshell"),
            "web_files": count("web"),
        })
    })
    .await
    .map_err(|e| format!("统计任务异常：{e}"))
}
/// 检查是否已存在历史数据（前端据此询问用户：初始化会清空）
#[tauri::command]
fn check_existing_data() -> bool {
    data_dir().exists() || db_dir().exists()
}

/// perform_initialization：删除旧 data/db 目录并重建。
/// GA-F2：清空前自动备份到 backups/（在两目录之外）——单次误触/注入调用不再直接导致
/// 不可恢复的数据丢失，备份失败则中止初始化不删任何数据
#[tauri::command]
fn perform_initialization() -> Result<(), String> {
    let has_existing = data_dir().exists() || db_dir().exists();
    if has_existing {
        crate::services::batch_meta::backup()
            .map_err(|e| format!("初始化前自动备份失败（已中止，未删除任何数据）：{e}"))?;
    }
    for dir in [data_dir(), db_dir()] {
        let _ = fs::remove_dir_all(&dir);
    }
    init_storage()?;
    Ok(())
}

/// preserve_existing_data：保留现有数据，仅补齐缺失目录/表
#[tauri::command]
fn preserve_existing_data() -> Result<(), String> {
    init_storage()?;
    Ok(())
}

fn init_storage() -> Result<(), String> {
    for sub in ["windows", "linux", "memshell", "web", "edr", "db"] {
        fs::create_dir_all(data_dir().join(sub)).map_err(|e| e.to_string())?;
    }
    fs::create_dir_all(db_dir()).map_err(|e| e.to_string())?;
    services::note::ensure_db().map_err(|e| e.to_string())?;
    services::middleware::config_rules::ensure_db().map_err(|e| e.to_string())?;
    services::trace::rules::ensure_db().map_err(|e| e.to_string())?;
    services::llm::service::ensure_db().map_err(|e| e.to_string())?;
    services::scanner::ensure_db().map_err(|e| e.to_string())?;
    services::customer::ensure_db().map_err(|e| e.to_string())?;
    services::host::ensure_db().map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // Preserve the established portable desktop layout explicitly.
    let _ = set_root_dir(RootDir::new(default_root_dir()));
    logger::init().expect("日志系统初始化失败");

    if let Err(e) = services::note::ensure_db() {
        log::error!("note.db 初始化失败: {e}");
    }
    if let Err(e) = services::middleware::config_rules::ensure_db() {
        log::error!("config.db 初始化失败: {e}");
    }
    if let Err(e) = services::trace::rules::ensure_db() {
        log::error!("trace_rule 规则库初始化失败: {e}");
    }
    if let Err(e) = services::llm::service::ensure_db() {
        log::error!("model.db 初始化失败: {e}");
    }
    if let Err(e) = services::scanner::ensure_db() {
        log::error!("scanfilter.db 初始化失败: {e}");
    }
    if let Err(e) = services::host::ensure_db() {
        log::error!("主机注册表初始化失败: {e}");
    }
    // H0：既有批次回填登记（升级前上传的批次）
    services::host::backfill();
    let _ = fs::create_dir_all(web_dir());

    log::info!("TraceLens 启动，数据目录：{:?}", data_dir());

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        // GA-A2：open_url 的 scheme 白名单在 capabilities ACL 层强制（仅 http/https；
        // 敌意结论里的 file://、smb:// 等协议在 IPC 层即被拒），报告/Excel 打开走后端命令不经此插件
        .plugin(tauri_plugin_opener::init())
        .setup(|app| {
            // U4：LLM 流式事件出口（app 注入 emit_safe 适配器；未注入时事件 no-op，单测可用）
            services::llm::client::set_event_sink(services::emit::sink(app.handle()));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_file_stats,
            check_existing_data,
            perform_initialization,
            preserve_existing_data,
            // note 笔记
            commands::note::add_note,
            commands::note::update_note,
            commands::note::delete_note,
            commands::note::get_notes,
            commands::note::get_note_count,
            commands::note::get_notes_by_time,
            // 中间件规则库
            commands::middleware_rule::list_middleware_rules,
            commands::middleware_rule::create_middleware_rule,
            commands::middleware_rule::edit_middleware_rule,
            commands::middleware_rule::delete_middleware_rule,
            commands::middleware_rule::toggle_middleware_rule,
            commands::middleware_rule::validate_middleware_rule,
            commands::middleware_rule::middleware_compile_template,
            // LLM 平台
            commands::llm::get_all_platforms,
            commands::llm::save_model_config,
            commands::llm::load_model_config,
            commands::llm::delete_platform,
            commands::llm::llm_cancel_all,
            commands::ioc::analyze_ioc_batch,
            commands::tools::batch_set_remark,
            commands::tools::backup_data,
            commands::tools::restore_data,
            commands::scanner::scanner_extract_iocs,
            // 中间件日志链路
            commands::middleware::middleware_upload_by_path,
            commands::middleware::middleware_get_file_list,
            commands::middleware::middleware_get_log,
            commands::middleware::middleware_get_errors,
            commands::middleware::middleware_fuzzy_search,
            commands::middleware::middleware_time_range_analysis,
            commands::middleware::middleware_dashboard_stats,
            commands::middleware::middleware_auto_analysis,
            // Windows 日志链路
            commands::windows::windows_upload_zip,
            commands::windows::windows_get_file_list,
            commands::windows::windows_get_log,
            commands::windows::windows_fuzzy_search,
            commands::windows::windows_stats,
            commands::windows::windows_auto_analysis,
            commands::deep::windows_deep_analysis,
            commands::deep::customer_deep_session,
            commands::deep::customer_deep_session_get,
            commands::windows::windows_get_artifact,
            commands::windows::windows_get_process_tree,
            // Linux 日志链路
            commands::linux::linux_upload_zip,
            commands::linux::linux_get_file_list,
            commands::linux::linux_get_log,
            commands::linux::linux_fuzzy_search,
            commands::linux::linux_stats,
            commands::linux::linux_auto_analysis,
            commands::linux::linux_get_process_tree,
            // IOC 威胁情报
            commands::ioc::analyze_ioc,
            commands::ioc::get_ioc_history,
            commands::ioc::get_ioc_history_detail,
            commands::ioc::delete_ioc_history,
            commands::ioc::clear_ioc_history,
            commands::ioc::get_ti_config,
            commands::ioc::save_ti_config,
            // AI 研判历史
            commands::note::get_analysis_history,
            commands::note::get_analysis_history_detail,
            commands::note::delete_analysis_history,
            commands::note::clear_analysis_history,
            // fscan 报告过滤
            commands::scanner::scanner_submit,
            commands::scanner::scanner_list_tasks,
            commands::scanner::scanner_get_task_detail,
            commands::scanner::scanner_list_rules,
            commands::scanner::scanner_create_rule,
            commands::scanner::scanner_edit_rule,
            commands::scanner::scanner_delete_rule,
            commands::scanner::scanner_toggle_rule,
            // 内存马检测
            commands::memshell::upload_memshell_file,
            commands::memshell::get_memshell_file_list,
            commands::memshell::analyze_memshell,
            // EDR 数据导入
            commands::edr::edr_upload_zip,
            commands::edr::edr_get_file_list,
            commands::edr::edr_get_tables,
            commands::edr::edr_get_log,
            commands::edr::edr_dns_records,
            commands::edr::edr_net_connections,
            commands::edr::edr_get_process_tree,
            commands::edr::edr_auto_analysis,
            // 应急报告
            commands::report::export_incident_report,
            // 批次删除
            commands::middleware::middleware_delete_batch,
            commands::windows::windows_delete_batch,
            commands::linux::linux_delete_batch,
            commands::edr::edr_delete_batch,
            commands::memshell::memshell_delete_batch,
            // Excel 导出
            commands::export_excel::middleware_export_excel,
            commands::export_excel::windows_export_excel,
            commands::export_excel::linux_export_excel,
            commands::export_excel::scanner_export_excel,
            // 通用工具
            commands::tools::decode_powershell,
            commands::tools::export_text_file,
            commands::tools::global_search,
            commands::windows::windows_get_event_detail,
            commands::windows::windows_diff_batches,
            commands::windows::windows_host_summary,
            commands::linux::linux_host_summary,
            commands::linux::linux_get_ransom_notes,
            commands::linux::linux_diff_batches,
            // 目标管理（客户）
            commands::customer::customer_list,
            commands::customer::customer_create,
            commands::customer::customer_update,
            commands::customer::customer_delete,
            commands::customer::batch_assign_customer,
            commands::customer::batch_assign_customer_bulk,
            commands::customer::customer_batches,
            commands::customer::customer_map,
            commands::customer::customer_assignable,
            commands::customer::customer_correlate_analysis,

            // 主机注册表（H0）+ 风险评估开关（F1）
            commands::host::hosts_overview,
            commands::host::host_rename,
            commands::host::host_merge,
            commands::host::get_risk_scan_setting,
            commands::host::set_risk_scan_setting,
            commands::host::risk_rescan,
            commands::host::batch_health,

            // 内存取证（Q4：vol3 JSONL）
            commands::memory::memory_upload_zip,
            commands::memory::memory_get_file_list,
            commands::memory::memory_get_log,
            commands::memory::memory_fuzzy_search,
            commands::memory::memory_stats,
            commands::memory::memory_auto_analysis,
            commands::memory::memory_delete_batch,
            commands::memory::memory_export_excel,

            // 主机取证时间线（Q6：plaso CSV/JSONL）
            commands::forensics::forensics_upload_zip,
            commands::forensics::forensics_get_file_list,
            commands::forensics::forensics_get_log,
            commands::forensics::forensics_fuzzy_search,
            commands::forensics::forensics_stats,
            commands::forensics::forensics_auto_analysis,
            commands::forensics::forensics_delete_batch,
            commands::forensics::forensics_export_excel,

            // 全局超级时间线（Q7）
            commands::tools::unified_timeline,

            // 实体档案（E3）+ 横向移动图（E2）
            commands::entity::entity_profile,
            commands::entity::movement_graph,
            commands::tools::file_first_seen,
            commands::middleware::middleware_sessions,

            // 溯源（M1）+ 统一规则 CRUD（A4）
            commands::trace::trace_analyze,
            commands::trace::trace_smart_locate,
            commands::trace::trace_list_rules,
            commands::trace::trace_create_rule,
            commands::trace::trace_edit_rule,
            commands::trace::trace_delete_rule,
            commands::trace::trace_toggle_rule,
            commands::trace::trace_validate_rule,

            // 数据库日志（M16，工厂模式解析器）
            commands::database::database_upload_zip,
            commands::database::database_get_file_list,
            commands::database::database_get_log,
            commands::database::database_fuzzy_search,
            commands::database::database_stats,
            commands::database::database_auto_analysis,
            commands::database::database_delete_batch,
            commands::database::database_export_excel,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
