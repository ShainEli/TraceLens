const commands = [
  "entity_profile", "trace_analyze", "customer_list", "customer_create", "customer_update", "customer_delete",
  "customer_batches", "customer_assignable", "batch_assign_customer", "batch_assign_customer_bulk", "movement_graph",
  "get_notes", "add_note", "update_note", "delete_note", "analyze_ioc", "analyze_ioc_batch", "ioc_progress",
  "get_ioc_history", "get_ioc_history_detail", "delete_ioc_history", "clear_ioc_history",
  "export_incident_report", "list_export_files",
];
export function collabCommand(command) {
  return commands.includes(command) || /^(windows|linux|middleware|database|edr)_get_file_list$/.test(command);
}

// 调查视图命令在所有调查页可用（页头下拉）；归属与角色由服务端逐次校验。
export function viewCommand(command) {
  return /^view_(list|get|save|update|delete)$/.test(command);
}

export function collabFeatures(mode) {
  if (!["analysis", "collaboration", "reports"].includes(mode?.collabStage)
      || !["candidate", "compatibility"].includes(mode?.collabProfile)) return null;
  return {
    collaboration: mode.collabStage !== "analysis",
    reports: mode.collabStage === "reports",
    writable: mode.collabProfile === "candidate",
  };
}

export function responseRows(response) {
  if (Array.isArray(response)) return response;
  if (Array.isArray(response?.data)) return response.data;
  throw new Error("服务返回的列表格式无效");
}
