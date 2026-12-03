import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";
import { captureTarget, viewTargetHref, viewShortLink, viewIdFromParams, ownershipLabel } from "../src/views.js";
import { eventParams, timelineParams, searchParams, collabParams, edrParams } from "../src/investigation.js";

const fixture = JSON.parse(readFileSync(new URL("../../tests/fixtures/investigation-view.json", import.meta.url), "utf8"));

test("captureTarget strips navigation meta params and normalizes the path", () => {
  const target = captureTarget({ pathname: "/windows", search: "?batch=b1&tab=events&view=5&next=%2Fwindows%2F&expired=1" });
  assert.equal(target.path, "/windows/");
  assert.equal(target.query, "batch=b1&tab=events");
  assert.equal(captureTarget({ pathname: "/search/", search: "" }).query, "");
});

test("viewTargetHref and viewShortLink build navigable links", () => {
  const view = { id: 7, path: "/windows/", query: "batch=b1&tab=events" };
  assert.equal(viewTargetHref(view), "/windows/?batch=b1&tab=events");
  assert.equal(viewShortLink(view), "/windows/?view=7");
  assert.equal(viewTargetHref({ id: 1, path: "/search/", query: "" }), "/search/");
  assert.equal(viewTargetHref(null), null);
  assert.equal(viewShortLink({ path: "/windows/" }), null);
});

test("viewIdFromParams accepts only positive integers", () => {
  assert.equal(viewIdFromParams(new URLSearchParams("view=7")), "7");
  assert.equal(viewIdFromParams(new URLSearchParams("view=0")), null);
  assert.equal(viewIdFromParams(new URLSearchParams("view=abc")), null);
  assert.equal(viewIdFromParams(new URLSearchParams("view=7x")), null);
  assert.equal(viewIdFromParams(new URLSearchParams("")), null);
});

test("ownershipLabel distinguishes private and customer views", () => {
  assert.equal(ownershipLabel({ customerId: null }), "仅本人");
  assert.equal(ownershipLabel({ customerId: 3 }), "客户 3");
});

test("frontend link builders only emit keys within the shared contract whitelist", () => {
  const allowed = new Set(fixture.allowedKeys);
  const emitted = new Set();
  for (const module of ["windows", "linux", "middleware", "database"]) {
    const query = { mode: "events", page: 2, perPage: 50, q: "x", filters: { ip: "10.0.0.8", user: "bob", timeStart: 1, timeEnd: 2 }, errorFilters: { kind: "app_error", ip: "10.0.0.8", q: "y" } };
    Object.keys(eventParams(module, query)).forEach((key) => emitted.add(key));
  }
  Object.keys(timelineParams({ page: 2, perPage: 10, q: "x", ip: "10.0.0.8", user: "bob", modules: ["windows"], timeStart: 1, timeEnd: 2 })).forEach((key) => emitted.add(key));
  Object.keys(searchParams({ q: "x", modules: ["windows"] })).forEach((key) => emitted.add(key));
  Object.keys(collabParams({ tab: "trace", entity: { kind: "ip", value: "10.0.0.8" }, trace: { module: "windows", batchId: "b1", attackTime: 1, windowHours: 12, ipHint: "10.0.0.8" }, ioc: { text: "x" } })).forEach((key) => emitted.add(key));
  Object.keys(edrParams({ tab: "dns", table: "t", queries: { table: { page: 1, perPage: 50, q: "" }, dns: { page: 2, perPage: 50, q: "x" }, net: { page: 1, perPage: 50, q: "" } } })).forEach((key) => emitted.add(key));
  for (const key of emitted) {
    assert.ok(allowed.has(key), "emitted key not in contract whitelist: " + key);
    assert.ok(!["view", "next", "expired"].includes(key), "meta param emitted: " + key);
  }
});

test("shared contract valid targets round-trip through captureTarget", () => {
  for (const c of fixture.cases) {
    if (!c.valid) continue;
    const target = captureTarget({ pathname: c.path, search: c.query ? "?" + c.query : "" });
    // URLSearchParams 会规范化编码（如逗号 -> %2C）；按解码后的参数语义比较。
    const expected = [...new URLSearchParams(c.query).entries()].sort();
    const actual = [...new URLSearchParams(target.query).entries()].sort();
    assert.deepEqual(actual, expected, "round-trip " + c.path + "?" + c.query);
  }
});
