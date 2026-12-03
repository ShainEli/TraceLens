// 单机端传输层：Tauri invoke 适配（对齐桌面版 156 命令面）。
// Web 版 api.js 的 fetch 通道在此整体替换为 invoke；业务层只面向本模块，
// 后续从 react-web 移植组件时把 request() 调用改指到这里即可。
import { invoke } from '@tauri-apps/api/core';

export class CommandError extends Error {
  constructor(message) {
    super(message || '命令执行失败');
    this.name = 'CommandError';
  }
}

/** 统一的 invoke 错误归一 */
function toCommandError(error) {
  throw new CommandError(typeof error === 'string' ? error : error?.message);
}

/** 直发后端命令（与 Vue 版 src/api.js invoke 薄封装同形） */
export function command(cmd, args) {
  return invoke(cmd, args ?? {}).catch(toCommandError);
}

const STATS_COMMAND = {
  windows: 'windows_stats',
  linux: 'linux_stats',
  middleware: 'middleware_dashboard_stats',
  database: 'database_stats',
  edr: 'edr_get_tables',
};

/** 五模块工作台 API（批次 1 面：批次清单/事件分页/模糊/统计/上传/备注） */
export function createModuleApi(module) {
  return {
    module,
    async batches() {
      return command(`${module}_get_file_list`);
    },
    events(params) {
      return command(`${module}_get_log`, params);
    },
    fuzzy(q, page = 1, perPage = 50) {
      return command(`${module}_fuzzy_search`, { q, page, perPage });
    },
    stats(file) {
      return command(STATS_COMMAND[module], { file });
    },
    upload(path) {
      const entry = {
        windows: 'windows_upload_zip',
        linux: 'linux_upload_zip',
        middleware: 'middleware_upload_by_path',
        database: 'database_upload_zip',
        edr: 'edr_upload_zip',
      };
      return command(entry[module] ?? `${module}_upload`, { path });
    },
    setRemark(file, remark) {
      return command('batch_set_remark', { file, module, remark });
    },
    deleteBatch(file) {
      return command(`${module}_delete_batch`, { file });
    },
  };
}

/**
 * Web 风格路径分派："/api/cmd/<命令>" 到 Tauri 命令的**全字面量**绑定表。
 * 每个处理器静态绑定一个字面量命令名（无任何运行期拼装/派生命令名），未登记路径
 * 一律拒绝——这是安全评审要求的形态，同时也是客户端最小命令面白名单；后端 Tauri
 * 注册命令面仍是最终裁决。
 */
const DISPATCH = {
  '/api/cmd/windows_get_file_list': (args) => invoke('windows_get_file_list', args ?? {}),
  '/api/cmd/windows_get_log': (args) => invoke('windows_get_log', args ?? {}),
  '/api/cmd/windows_fuzzy_search': (args) => invoke('windows_fuzzy_search', args ?? {}),
  '/api/cmd/windows_get_event_detail': (args) => invoke('windows_get_event_detail', args ?? {}),
  '/api/cmd/windows_stats': (args) => invoke('windows_stats', args ?? {}),
  '/api/cmd/windows_host_summary': (args) => invoke('windows_host_summary', args ?? {}),
  '/api/cmd/windows_get_artifact': (args) => invoke('windows_get_artifact', args ?? {}),
  '/api/cmd/windows_get_process_tree': (args) => invoke('windows_get_process_tree', args ?? {}),
  '/api/cmd/windows_get_ransom_notes': (args) => invoke('windows_get_ransom_notes', args ?? {}),
  '/api/cmd/windows_diff_batches': (args) => invoke('windows_diff_batches', args ?? {}),
  '/api/cmd/windows_delete_batch': (args) => invoke('windows_delete_batch', args ?? {}),
  '/api/cmd/windows_upload_zip': (args) => invoke('windows_upload_zip', args ?? {}),
  '/api/cmd/linux_get_file_list': (args) => invoke('linux_get_file_list', args ?? {}),
  '/api/cmd/linux_get_log': (args) => invoke('linux_get_log', args ?? {}),
  '/api/cmd/linux_fuzzy_search': (args) => invoke('linux_fuzzy_search', args ?? {}),
  '/api/cmd/linux_stats': (args) => invoke('linux_stats', args ?? {}),
  '/api/cmd/linux_host_summary': (args) => invoke('linux_host_summary', args ?? {}),
  '/api/cmd/linux_get_process_tree': (args) => invoke('linux_get_process_tree', args ?? {}),
  '/api/cmd/linux_get_ransom_notes': (args) => invoke('linux_get_ransom_notes', args ?? {}),
  '/api/cmd/linux_diff_batches': (args) => invoke('linux_diff_batches', args ?? {}),
  '/api/cmd/linux_delete_batch': (args) => invoke('linux_delete_batch', args ?? {}),
  '/api/cmd/linux_upload_zip': (args) => invoke('linux_upload_zip', args ?? {}),
  '/api/cmd/middleware_get_file_list': (args) => invoke('middleware_get_file_list', args ?? {}),
  '/api/cmd/middleware_get_log': (args) => invoke('middleware_get_log', args ?? {}),
  '/api/cmd/middleware_fuzzy_search': (args) => invoke('middleware_fuzzy_search', args ?? {}),
  '/api/cmd/middleware_get_errors': (args) => invoke('middleware_get_errors', args ?? {}),
  '/api/cmd/middleware_dashboard_stats': (args) => invoke('middleware_dashboard_stats', args ?? {}),
  '/api/cmd/middleware_time_range_analysis': (args) => invoke('middleware_time_range_analysis', args ?? {}),
  '/api/cmd/middleware_sessions': (args) => invoke('middleware_sessions', args ?? {}),
  '/api/cmd/middleware_list_rules': (args) => invoke('middleware_list_rules', args ?? {}),
  '/api/cmd/middleware_compile_template': (args) => invoke('middleware_compile_template', args ?? {}),
  '/api/cmd/middleware_save_rule': (args) => invoke('middleware_save_rule', args ?? {}),
  '/api/cmd/middleware_toggle_rule': (args) => invoke('middleware_toggle_rule', args ?? {}),
  '/api/cmd/middleware_delete_batch': (args) => invoke('middleware_delete_batch', args ?? {}),
  '/api/cmd/middleware_upload_by_path': (args) => invoke('middleware_upload_by_path', args ?? {}),
  '/api/cmd/database_get_file_list': (args) => invoke('database_get_file_list', args ?? {}),
  '/api/cmd/database_get_log': (args) => invoke('database_get_log', args ?? {}),
  '/api/cmd/database_fuzzy_search': (args) => invoke('database_fuzzy_search', args ?? {}),
  '/api/cmd/database_stats': (args) => invoke('database_stats', args ?? {}),
  '/api/cmd/database_delete_batch': (args) => invoke('database_delete_batch', args ?? {}),
  '/api/cmd/database_upload_zip': (args) => invoke('database_upload_zip', args ?? {}),
  '/api/cmd/edr_get_file_list': (args) => invoke('edr_get_file_list', args ?? {}),
  '/api/cmd/edr_get_tables': (args) => invoke('edr_get_tables', args ?? {}),
  '/api/cmd/edr_get_log': (args) => invoke('edr_get_log', args ?? {}),
  '/api/cmd/edr_dns_records': (args) => invoke('edr_dns_records', args ?? {}),
  '/api/cmd/edr_net_connections': (args) => invoke('edr_net_connections', args ?? {}),
  '/api/cmd/edr_get_process_tree': (args) => invoke('edr_get_process_tree', args ?? {}),
  '/api/cmd/edr_delete_batch': (args) => invoke('edr_delete_batch', args ?? {}),
  '/api/cmd/get_file_stats': (args) => invoke('get_file_stats', args ?? {}),
  '/api/cmd/get_note_count': (args) => invoke('get_note_count', args ?? {}),
  '/api/cmd/get_notes': (args) => invoke('get_notes', args ?? {}),
  '/api/cmd/get_notes_by_time': (args) => invoke('get_notes_by_time', args ?? {}),
  '/api/cmd/add_note': (args) => invoke('add_note', args ?? {}),
  '/api/cmd/update_note': (args) => invoke('update_note', args ?? {}),
  '/api/cmd/delete_note': (args) => invoke('delete_note', args ?? {}),
  '/api/cmd/batch_health': (args) => invoke('batch_health', args ?? {}),
  '/api/cmd/batch_set_remark': (args) => invoke('batch_set_remark', args ?? {}),
  '/api/cmd/risk_rescan': (args) => invoke('risk_rescan', args ?? {}),
  '/api/cmd/file_first_seen': (args) => invoke('file_first_seen', args ?? {}),
  '/api/cmd/evidence_get_reference': (args) => invoke('evidence_get_reference', args ?? {}),
  '/api/cmd/global_search': (args) => invoke('global_search', args ?? {}),
  '/api/cmd/scanner_submit': (args) => invoke('scanner_submit', args ?? {}),
  '/api/cmd/scanner_list_tasks': (args) => invoke('scanner_list_tasks', args ?? {}),
  '/api/cmd/scanner_get_task_detail': (args) => invoke('scanner_get_task_detail', args ?? {}),
  '/api/cmd/scanner_list_rules': (args) => invoke('scanner_list_rules', args ?? {}),
  '/api/cmd/scanner_create_rule': (args) => invoke('scanner_create_rule', args ?? {}),
  '/api/cmd/scanner_edit_rule': (args) => invoke('scanner_edit_rule', args ?? {}),
  '/api/cmd/scanner_delete_rule': (args) => invoke('scanner_delete_rule', args ?? {}),
  '/api/cmd/scanner_toggle_rule': (args) => invoke('scanner_toggle_rule', args ?? {}),
  '/api/cmd/scanner_extract_iocs': (args) => invoke('scanner_extract_iocs', args ?? {}),
  '/api/cmd/memory_upload_zip': (args) => invoke('memory_upload_zip', args ?? {}),
  '/api/cmd/memory_get_file_list': (args) => invoke('memory_get_file_list', args ?? {}),
  '/api/cmd/memory_get_log': (args) => invoke('memory_get_log', args ?? {}),
  '/api/cmd/memory_fuzzy_search': (args) => invoke('memory_fuzzy_search', args ?? {}),
  '/api/cmd/memory_stats': (args) => invoke('memory_stats', args ?? {}),
  '/api/cmd/memory_delete_batch': (args) => invoke('memory_delete_batch', args ?? {}),
  '/api/cmd/forensics_upload_zip': (args) => invoke('forensics_upload_zip', args ?? {}),
  '/api/cmd/forensics_get_file_list': (args) => invoke('forensics_get_file_list', args ?? {}),
  '/api/cmd/forensics_get_log': (args) => invoke('forensics_get_log', args ?? {}),
  '/api/cmd/forensics_fuzzy_search': (args) => invoke('forensics_fuzzy_search', args ?? {}),
  '/api/cmd/forensics_stats': (args) => invoke('forensics_stats', args ?? {}),
  '/api/cmd/forensics_auto_analysis': (args) => invoke('forensics_auto_analysis', args ?? {}),
  '/api/cmd/forensics_delete_batch': (args) => invoke('forensics_delete_batch', args ?? {}),
  '/api/cmd/upload_memshell_file': (args) => invoke('upload_memshell_file', args ?? {}),
  '/api/cmd/get_memshell_file_list': (args) => invoke('get_memshell_file_list', args ?? {}),
  '/api/cmd/analyze_memshell': (args) => invoke('analyze_memshell', args ?? {}),
  '/api/cmd/memshell_delete_batch': (args) => invoke('memshell_delete_batch', args ?? {}),
  '/api/cmd/analyze_ioc': (args) => invoke('analyze_ioc', args ?? {}),
  '/api/cmd/analyze_ioc_batch': (args) => invoke('analyze_ioc_batch', args ?? {}),
  '/api/cmd/get_ioc_history': (args) => invoke('get_ioc_history', args ?? {}),
  '/api/cmd/get_ioc_history_detail': (args) => invoke('get_ioc_history_detail', args ?? {}),
  '/api/cmd/delete_ioc_history': (args) => invoke('delete_ioc_history', args ?? {}),
  '/api/cmd/clear_ioc_history': (args) => invoke('clear_ioc_history', args ?? {}),
  '/api/cmd/get_ti_config': (args) => invoke('get_ti_config', args ?? {}),
  '/api/cmd/save_ti_config': (args) => invoke('save_ti_config', args ?? {}),
  '/api/cmd/get_analysis_history': (args) => invoke('get_analysis_history', args ?? {}),
  '/api/cmd/get_analysis_history_detail': (args) => invoke('get_analysis_history_detail', args ?? {}),
  '/api/cmd/delete_analysis_history': (args) => invoke('delete_analysis_history', args ?? {}),
  '/api/cmd/unified_timeline': (args) => invoke('unified_timeline', args ?? {}),
  '/api/cmd/trace_analyze': (args) => invoke('trace_analyze', args ?? {}),
  '/api/cmd/entity_profile': (args) => invoke('entity_profile', args ?? {}),
  '/api/cmd/movement_graph': (args) => invoke('movement_graph', args ?? {}),
  '/api/cmd/hosts_overview': (args) => invoke('hosts_overview', args ?? {}),
  '/api/cmd/host_rename': (args) => invoke('host_rename', args ?? {}),
  '/api/cmd/host_merge': (args) => invoke('host_merge', args ?? {}),
  '/api/cmd/customer_list': (args) => invoke('customer_list', args ?? {}),
  '/api/cmd/customer_create': (args) => invoke('customer_create', args ?? {}),
  '/api/cmd/customer_update': (args) => invoke('customer_update', args ?? {}),
  '/api/cmd/customer_delete': (args) => invoke('customer_delete', args ?? {}),
  '/api/cmd/customer_batches': (args) => invoke('customer_batches', args ?? {}),
  '/api/cmd/customer_assignable': (args) => invoke('customer_assignable', args ?? {}),
  '/api/cmd/customer_map': (args) => invoke('customer_map', args ?? {}),
  '/api/cmd/batch_assign_customer': (args) => invoke('batch_assign_customer', args ?? {}),
  '/api/cmd/batch_assign_customer_bulk': (args) => invoke('batch_assign_customer_bulk', args ?? {}),
  '/api/cmd/customer_correlate_analysis': (args) => invoke('customer_correlate_analysis', args ?? {}),
  '/api/cmd/customer_deep_session': (args) => invoke('customer_deep_session', args ?? {}),
  '/api/cmd/customer_deep_session_get': (args) => invoke('customer_deep_session_get', args ?? {}),
  '/api/cmd/list_middleware_rules': (args) => invoke('list_middleware_rules', args ?? {}),
  '/api/cmd/create_middleware_rule': (args) => invoke('create_middleware_rule', args ?? {}),
  '/api/cmd/edit_middleware_rule': (args) => invoke('edit_middleware_rule', args ?? {}),
  '/api/cmd/delete_middleware_rule': (args) => invoke('delete_middleware_rule', args ?? {}),
  '/api/cmd/toggle_middleware_rule': (args) => invoke('toggle_middleware_rule', args ?? {}),
  '/api/cmd/validate_middleware_rule': (args) => invoke('validate_middleware_rule', args ?? {}),
  '/api/cmd/middleware_compile_template': (args) => invoke('middleware_compile_template', args ?? {}),
  '/api/cmd/save_model_config': (args) => invoke('save_model_config', args ?? {}),
  '/api/cmd/load_model_config': (args) => invoke('load_model_config', args ?? {}),
  '/api/cmd/delete_platform': (args) => invoke('delete_platform', args ?? {}),
  '/api/cmd/get_risk_scan_setting': (args) => invoke('get_risk_scan_setting', args ?? {}),
  '/api/cmd/set_risk_scan_setting': (args) => invoke('set_risk_scan_setting', args ?? {}),
  '/api/cmd/export_incident_report': (args) => invoke('export_incident_report', args ?? {}),
  '/api/cmd/list_export_files': (args) => invoke('list_export_files', args ?? {}),
};

export function dispatchCommand(path, args, signal) {
  const handler = DISPATCH[path];
  if (!handler) return Promise.reject(new CommandError('命令未登记于单机分派表: ' + path));
  signal?.throwIfAborted();
  return handler(args).catch(toCommandError);
}

