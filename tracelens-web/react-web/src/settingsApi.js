export const SETTINGS_COMMANDS = new Set([
  "admin_list_users", "admin_audit_log", "admin_create_user", "admin_disable_user", "admin_set_role",
  "admin_assign_customer", "admin_unassign_customer", "customer_list",
  "middleware_list_rules", "middleware_compile_template", "middleware_save_rule", "middleware_toggle_rule",
  "middleware_update_rule", "middleware_delete_rule", "middleware_validate_rule",
  "settings_models_list", "settings_model_save", "settings_model_delete", "settings_model_default",
  "settings_ti_get", "settings_ti_save", "settings_risk_get", "settings_risk_save",
  "settings_trace_list", "settings_trace_save", "settings_trace_toggle", "settings_trace_delete",
  "settings_trace_validate", "settings_rules_export", "settings_rules_import",
]);

export function settingsCommandEnabled(command) {
  return SETTINGS_COMMANDS.has(command);
}

export function middlewareRevision(version) {
  if (typeof version !== "string" || !/^middleware-\d+$/.test(version)) return 0;
  return Number(version.slice("middleware-".length));
}

export function settingsTab(value) {
  return ["users", "middleware", "trace", "models", "integrations"].includes(value) ? value : "users";
}
