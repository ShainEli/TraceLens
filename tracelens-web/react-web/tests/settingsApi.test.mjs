import assert from "node:assert/strict";
import test from "node:test";
import { createPilotApi } from "../src/api.js";

const build = (read, write, unauthorized) => createPilotApi(read, write, unauthorized,
  { module: "settings", settings: true });

test("settings API allows only registered settings commands", async t => {
  const paths = [];
  t.mock.method(globalThis, "fetch", async (path, options) => {
    paths.push(path);
    return Response.json({ data: [], revision: 0 });
  });
  const api = build(() => ({ token: "fixture" }), () => {}, () => {});
  await api.command("admin_list_users", {});
  await api.command("settings_models_list", {});
  await api.command("settings_ti_get", {});
  await api.command("middleware_validate_rule", { pattern: "fixture" });
  await assert.rejects(api.command("analyze_ioc", { ioc: "192.0.2.1" }), /此查询不在试点范围内/);
  assert.deepEqual(paths, [
    "/api/cmd/admin_list_users", "/api/cmd/settings_models_list", "/api/cmd/settings_ti_get",
    "/api/cmd/middleware_validate_rule",
  ]);
  const classic = createPilotApi(() => ({ token: "fixture" }), () => {}, () => {}, { module: "windows", settings: true });
  await assert.rejects(classic.command("settings_models_list", {}), /此查询不在试点范围内/);
});

test("settings commands refresh once on 401 but preserve permission denials", async t => {
  let session = { token: "old", refreshToken: "fixed" };
  let refresh = 0;
  const authorization = [];
  t.mock.method(globalThis, "fetch", async (path, options) => {
    if (path === "/api/auth/refresh") {
      refresh++;
      return Response.json({ accessToken: "fresh" });
    }
    authorization.push(options.headers.Authorization);
    if (options.headers.Authorization === "Bearer old") return new Response("{}", { status: 401 });
    if (path.endsWith("settings_ti_get")) return new Response(JSON.stringify({ message: "仅管理员" }), { status: 403 });
    return Response.json({ revision: 0 });
  });
  const api = build(() => session, next => { session = next; }, () => assert.fail("unexpected logout"));
  await api.command("settings_models_list", {});
  await assert.rejects(api.command("settings_ti_get", {}), error => error.status === 403);
  assert.equal(refresh, 1);
  assert.deepEqual(authorization, ["Bearer old", "Bearer fresh", "Bearer fresh"]);
});
