import assert from "node:assert/strict";
import test from "node:test";
import { middlewareRevision, settingsCommandEnabled, settingsTab } from "../src/settingsApi.js";
import { newSecretValues, validateMatcher, validateModelUrl, validateRulePackage } from "../src/settingsValidation.js";
import { searchResultHref, workbenchModule } from "../src/session.js";

test("settings commands and tabs are explicitly scoped", () => {
  for (const command of ["admin_list_users", "settings_models_list", "settings_trace_save", "middleware_update_rule"]) {
    assert.equal(settingsCommandEnabled(command), true);
  }
  assert.equal(settingsCommandEnabled("analyze_ioc"), false);
  assert.equal(settingsCommandEnabled("settings_unknown"), false);
  assert.equal(settingsTab("models"), "models");
  assert.equal(settingsTab("other"), "users");
  assert.equal(settingsTab(null), "users");
  assert.equal(middlewareRevision("middleware-0"), 0);
  assert.equal(middlewareRevision("middleware-42"), 42);
  assert.equal(middlewareRevision("other"), 0);
});

test("model URLs accept API roots and reject ambiguous or non-model endpoints", () => {
  for (const value of ["", "https://models.internal", "https://models.internal/v1",
    "https://models.internal/v1/chat/completions", "http://127.0.0.1:8080/v1/"]) {
    assert.equal(validateModelUrl(value), true, value);
  }
  for (const value of ["javascript:alert(1)", "https://user:pass@models.internal/v1",
    "https://models.internal/v1?key=secret", "https://models.internal/other", "https://models.internal/v1#fragment"]) {
    assert.equal(validateModelUrl(value), false, value);
  }
});

test("matcher and rule package validation rejects malformed content before submission", () => {
  assert.equal(validateMatcher('{"event_id":4625}').valid, true);
  assert.equal(validateMatcher('{"threshold":{"ref":"base","count":2}}').valid, true);
  assert.equal(validateMatcher('{"threshold":{"ref":"base","count":0}}').valid, false);
  assert.equal(validateMatcher('{"sequence":[{"ref":"a"}]}').valid, false);
  assert.equal(validateMatcher("not-json").valid, false);
  const pkg = { format: "tracelens-rules", version: 1, trace: { data: [] }, middleware: { rules: [] } };
  assert.equal(validateRulePackage(pkg), true);
  assert.equal(validateRulePackage({ ...pkg, version: 2 }), false);
  assert.deepEqual(newSecretValues({ clearKey: true }), { apiKey: "", clearKey: true });
});

test("settings session paths resolve and never create evidence links", () => {
  assert.equal(workbenchModule("/settings/"), "settings");
  assert.equal(workbenchModule("/settings/user/login/"), "settings");
  assert.equal(workbenchModule("/settings-other/"), "windows");
  assert.equal(searchResultHref("settings", "batch"), null);
});
