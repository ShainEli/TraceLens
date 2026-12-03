import assert from "node:assert/strict";
import test from "node:test";
import {
  COLLAB_KEYS, EDR_KEYS, SEARCH_KEYS, TAB_KEYS, TIMELINE_KEYS, WORKBENCH_MODULES,
  applyEventFilter, applyEventSlice, clearInvestigation, collabHref, collabPreset, collabParams, currentParams,
  edrParams, edrPreset, eventKeys, eventParams, eventPreset, formFilterValues, hasParam, kindOf, locateHref,
  normalizeCollabState, normalizeEdrState, normalizeEventQuery, normalizeSearchState, normalizeTab, normalizeTimelineQuery,
  readState, safeNextPath, searchHref, searchParams, searchPreset, syncParams, timelineHref, timelineParams, timelinePreset,
  workbenchHref, workbenchStateKeys, writeState,
} from "../src/investigation.js";

const ALL = { search: true, timeline: true, collaboration: true };

function storage(initial = {}) {
  const items = new Map(Object.entries(initial));
  return {
    get length() { return items.size; },
    key: (index) => [...items.keys()][index] ?? null,
    getItem: (key) => items.get(key) ?? null,
    setItem: (key, value) => { items.set(key, String(value)); },
    removeItem: (key) => { items.delete(key); },
  };
}

function browser(href) {
  const location = { href, search: href.slice(href.indexOf("?")) };
  const calls = [];
  const history = { state: { key: "kept" }, replaceState(state, unused, url) { calls.push({ state, url }); location.href = String(url); } };
  return { location, history, calls };
}

/** 与 syncParams 同口径：空值不进链接。 */
function link(params) {
  return new URLSearchParams(Object.entries(params).filter(([, value]) => value != null && value !== ""));
}

test("values are classified by literal shape", () => {
  assert.equal(kindOf("10.0.0.8"), "ip");
  assert.equal(kindOf("fe80::1"), "ip");
  assert.equal(kindOf("2001:db8::10"), "ip");
  assert.equal(kindOf("300.1.1.1"), "text");
  assert.equal(kindOf("fe80::1::2"), "text");
  assert.equal(kindOf("5d41402abc4b2a76b9719d911017c592"), "hash");
  assert.equal(kindOf("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"), "hash");
  assert.equal(kindOf("evil.example.com"), "domain");
  assert.equal(kindOf("DC01"), "text");
  assert.equal(kindOf(""), "text");
  assert.equal(kindOf(null), "text");
});

test("event queries normalize to a canonical shape per module", () => {
  const windows = normalizeEventQuery({}, "windows");
  assert.deepEqual(windows, { mode: "events", page: 1, perPage: 25, filters: {
    sourceFile: null, eventId: null, ip: null, user: null, keyword: null, timeStart: null, timeEnd: null, timeMode: null,
  }, errorFilters: { kind: null, ip: null, q: null }, q: "" });

  assert.equal(normalizeEventQuery({}, "linux").perPage, 50);
  assert.equal(normalizeEventQuery({ perPage: 33 }, "windows").perPage, 25);
  assert.equal(normalizeEventQuery({ perPage: "100" }, "windows").perPage, 100);
  assert.equal(normalizeEventQuery({ mode: "errors" }, "database").mode, "events");
  assert.equal(normalizeEventQuery({ mode: "errors" }, "middleware").mode, "errors");
  assert.equal(normalizeEventQuery({ page: -3 }, "linux").page, 1);
  assert.equal(normalizeEventQuery({ page: "2" }, "linux").page, 2);

  const dirty = normalizeEventQuery({ filters: {
    ip: " 10.0.0.8 ", eventId: 4624, user: "a\u0000b", keyword: "x".repeat(2049), timeStart: -1, timeEnd: "1700000000",
  }, errorFilters: { kind: "not-a-kind" } }, "windows").filters;
  assert.deepEqual(dirty, {
    sourceFile: null, eventId: 4624, ip: "10.0.0.8", user: null, keyword: null, timeStart: null, timeEnd: 1700000000, timeMode: null,
  });
  assert.equal(normalizeEventQuery({ errorFilters: { kind: "dumpio" } }, "middleware").errorFilters.kind, "dumpio");
  assert.equal(normalizeEventQuery({ errorFilters: { kind: "nope" } }, "middleware").errorFilters.kind, null);
  // 不属于该模块的筛选键不会被带入
  assert.equal("sourceIp" in normalizeEventQuery({ filters: { sourceIp: "1.1.1.1" } }, "windows").filters, false);
});

test("event links round-trip for every module and mode", () => {
  for (const module of ["windows", "linux", "middleware", "database"]) {
    const empty = normalizeEventQuery({}, module);
    assert.deepEqual(eventParams(module, empty), {}, `${module} 默认状态不产生参数`);
    assert.equal(hasParam(new URLSearchParams(eventParams(module, empty)), eventKeys(module)), false);

    const query = normalizeEventQuery({ page: 3, perPage: 100, filters: {
      ...(module === "middleware" ? { sourceIp: "10.0.0.8", status: 500, method: "POST" }
        : { ip: "10.0.0.8", user: "bob", ...(module === "linux" || module === "database" ? { kind: "auth_failed" } : {}) }),
      keyword: "shell", timeStart: 1700000000, timeEnd: 1700003600,
    } }, module);
    const params = eventParams(module, query);
    assert.deepEqual(eventPreset(new URLSearchParams(params), module), query, `${module} 往返一致`);
  }

  // 模糊检索保留已提交的结构化筛选，切回事件明细时不丢
  const fuzzy = normalizeEventQuery({ mode: "fuzzy", q: "webshell", filters: { ip: "10.0.0.8" } }, "windows");
  assert.deepEqual(eventPreset(new URLSearchParams(eventParams("windows", fuzzy)), "windows"), fuzzy);

  const errors = normalizeEventQuery({ mode: "errors", q: "fuzzy-term", errorFilters: { kind: "app_error", ip: "10.0.0.8", q: "exception" } }, "middleware");
  const back = eventPreset(new URLSearchParams(eventParams("middleware", errors)), "middleware");
  assert.deepEqual(back.errorFilters, errors.errorFilters);
  assert.equal(back.q, "", "错误关键词不会回填成模糊关键词");
});

test("a link that carries event parameters fully determines the query", () => {
  assert.deepEqual(eventPreset(new URLSearchParams("ip=10.0.0.8"), "windows"), {
    ...normalizeEventQuery({}, "windows"), filters: { ...normalizeEventQuery({}, "windows").filters, ip: "10.0.0.8" },
  });
  assert.equal(eventPreset(new URLSearchParams("batch=abc"), "linux").page, 1);
  // 同名参数在错误模式下归属错误筛选
  const errors = eventPreset(new URLSearchParams("mode=errors&ip=10.0.0.8&q=boom"), "middleware");
  assert.deepEqual(errors.errorFilters, { kind: null, ip: "10.0.0.8", q: "boom" });
  assert.equal(errors.filters.sourceIp, null);
});

test("filter and slice actions return new event queries", () => {
  const base = normalizeEventQuery({ mode: "fuzzy", q: "x", page: 4 }, "windows");
  const filtered = applyEventFilter(base, "windows", "ip", "10.0.0.8");
  assert.equal(filtered.mode, "events");
  assert.equal(filtered.page, 1);
  assert.equal(filtered.filters.ip, "10.0.0.8");
  assert.equal(filtered.q, "x", "模糊关键词留在现场里");
  assert.equal(base.filters.ip, null, "不改动原状态");

  assert.equal(applyEventFilter(base, "middleware", "ip", "10.0.0.8").filters.sourceIp, "10.0.0.8");
  assert.equal(applyEventFilter(base, "linux", "user", "bob").filters.user, "bob");
  assert.equal(applyEventFilter(base, "linux", "domain", "evil.com").filters.keyword, "evil.com");

  const sliced = applyEventSlice(base, 1700000000);
  assert.deepEqual([sliced.filters.timeStart, sliced.filters.timeEnd], [1699998200, 1700001800]);
  assert.equal(applyEventSlice(base, 0), base);
  assert.equal(applyEventSlice(base, "not-a-time"), base);

  // 中间件错误页签内过滤留在错误页签；时间片则切回访问日志
  const errors = normalizeEventQuery({ mode: "errors", page: 2 }, "middleware");
  const byIp = applyEventFilter(errors, "middleware", "ip", "10.0.0.8");
  assert.equal(byIp.mode, "errors");
  assert.deepEqual(byIp.errorFilters, { kind: null, ip: "10.0.0.8", q: null });
  assert.equal(applyEventFilter(errors, "middleware", "domain", "evil.com").errorFilters.q, "evil.com");
  assert.equal(applyEventSlice(errors, 1700000000).mode, "events");
  assert.equal(byIp.page, 1);
});

test("workbench state keys follow the module", () => {
  assert.deepEqual([...workbenchStateKeys("middleware")].sort(), ["ip", "keyword", "kind", "method", "mode", "page", "perPage", "q", "sourceIp", "status", "timeEnd", "timeStart"]);
  // q 同时是模糊关键词与错误内容关键词，键集合里只出现一次
  assert.equal(workbenchStateKeys("middleware").filter((key) => key === "q").length, 1);
  assert.equal(workbenchStateKeys("edr"), EDR_KEYS);
  assert.equal(workbenchStateKeys("edr").includes("edr"), true);
  assert.equal(workbenchStateKeys("windows").includes("tab"), false, "页签不随批次作废");
});

test("form values map null filters back to undefined", () => {
  assert.deepEqual(formFilterValues({ ip: null, user: "bob" }), { ip: undefined, user: "bob" });
  assert.deepEqual(formFilterValues(null), {});
});

test("workbench tabs fall back to events", () => {
  assert.equal(normalizeTab("processes", "windows"), "processes");
  assert.equal(normalizeTab("sessions", "middleware"), "sessions");
  assert.equal(normalizeTab("sessions", "windows"), "events");
  assert.equal(normalizeTab("processes", "database"), "events");
  assert.equal(normalizeTab(undefined, "linux"), "events");
});

test("EDR state restores the active view and its query", () => {
  const state = normalizeEdrState({ tab: "dns", table: "processes", queries: { dns: { page: 2, q: "evil.com" } } });
  assert.equal(state.tab, "dns");
  assert.equal(state.table, "processes");
  assert.deepEqual(state.queries.dns, { page: 2, perPage: 50, q: "evil.com" });
  assert.deepEqual(state.queries.net, { page: 1, perPage: 50, q: "" });

  const params = edrParams(state);
  assert.deepEqual(params, { edr: "dns", table: undefined, q: "evil.com", page: 2, perPage: undefined });
  const restored = edrPreset(new URLSearchParams({ edr: "dns", q: "evil.com", page: "2" }));
  assert.equal(restored.table, "", "未带表名即回到默认表");
  assert.deepEqual(restored.queries.dns, state.queries.dns);

  const table = normalizeEdrState({ tab: "table", table: "net_connect_operator", queries: { table: { perPage: 100 } } });
  const back = edrPreset(new URLSearchParams(edrParams(table)));
  assert.equal(back.table, "net_connect_operator");
  assert.equal(back.queries.table.perPage, 100);
  assert.equal(edrPreset(new URLSearchParams("edr=bogus")).tab, "table");
  assert.equal(normalizeEdrState({ tab: "tree" }).tab, "tree");
});

test("search and timeline state round-trip through links", () => {
  assert.deepEqual(searchPreset(link({})), normalizeSearchState({}));
  const search = normalizeSearchState({ q: "10.0.0.8", modules: ["windows", "edr", "windows", "bogus"] });
  assert.deepEqual(search, { q: "10.0.0.8", modules: ["windows", "edr"] });
  assert.deepEqual(searchPreset(link(searchParams(search))), search);
  assert.deepEqual(searchParams(normalizeSearchState({ q: "" })), { q: undefined, modules: undefined });

  const timeline = normalizeTimelineQuery({
    ip: "10.0.0.8", user: "bob", modules: ["linux", "database"], timeStart: 1700000000, timeEnd: 1700003600, page: 2, perPage: 25,
  });
  assert.deepEqual(timelineParams(timeline), {
    q: undefined, ip: "10.0.0.8", user: "bob", modules: "linux,database",
    timeStart: 1700000000, timeEnd: 1700003600, page: 2, perPage: 25,
  });
  assert.deepEqual(timelinePreset(link(timelineParams(timeline))), timeline);
  assert.deepEqual(normalizeTimelineQuery({ timeStart: 1700003600, timeEnd: 1700000000 }), { page: 1, perPage: 10, modules: undefined });
  assert.equal(normalizeTimelineQuery({ timeStart: 1700000000 }).timeStart, 1700000000);
  assert.equal(normalizeTimelineQuery({ perPage: 7 }).perPage, 10);
});

test("collaboration state carries entity, trace and IOC context", () => {
  const state = normalizeCollabState({
    tab: "trace",
    trace: { module: "linux", batchId: "batch-1", attackTime: 1700000000, windowHours: 24, ipHint: "10.0.0.8" },
    ioc: { text: "evil.com" },
  });
  const params = collabParams(state);
  assert.deepEqual(params, {
    tab: "trace", kind: undefined, value: undefined, module: "linux", batch: "batch-1",
    anchor: 1700000000, window: 24, ip: "10.0.0.8", ioc: "evil.com",
  });
  assert.deepEqual(collabPreset(link(collabParams(state))), state);

  const defaults = normalizeCollabState({ tab: "nope", trace: { module: "bogus", batchId: "bad id", windowHours: 99 }, ioc: { text: "x".repeat(5000) } });
  assert.deepEqual(defaults, {
    tab: "entity", entity: { kind: "ip", value: "" },
    trace: { module: "windows", batchId: "", attackTime: null, windowHours: 12, ipHint: "" }, ioc: { text: "" },
  });
  assert.deepEqual(collabPreset(new URLSearchParams("tab=ioc&ioc=1.2.3.4")).ioc, { text: "1.2.3.4" });
  assert.deepEqual(collabPreset(new URLSearchParams("tab=entity&kind=user&value=bob")).entity, { kind: "user", value: "bob" });
});

test("hrefs encode only navigation intent", () => {
  assert.equal(workbenchHref("windows", { batch: "b/1", tab: "events", ip: "10.0.0.8" }), "/windows/?batch=b%2F1&tab=events&ip=10.0.0.8");
  assert.equal(workbenchHref("windows", { batch: "b", empty: undefined, none: null, blank: "" }), "/windows/?batch=b");
  assert.equal(workbenchHref("scanner", { batch: "b" }), null);
  assert.equal(searchHref({ q: "10.0.0.8 & x", modules: ["windows", "edr"] }), "/search/?q=10.0.0.8+%26+x&modules=windows%2Cedr");
  assert.equal(timelineHref({ user: "bob" }), "/timeline/?user=bob");
  assert.equal(collabHref({ tab: "trace", module: "windows", batch: "b", anchor: 1700000000, window: 12, ip: "10.0.0.8" }),
    "/collaboration/?tab=trace&module=windows&batch=b&anchor=1700000000&window=12&ip=10.0.0.8");
});

test("locate links land on the batch with a half-hour window and the actor", () => {
  assert.equal(locateHref({ module: "windows", batchId: "b1", time: 1700000000, ip: "10.0.0.8", user: "bob", id: "42" }),
    "/windows/?batch=b1&tab=events&mode=events&timeStart=1699998200&timeEnd=1700001800&ip=10.0.0.8&focus=42");
  assert.equal(locateHref({ module: "middleware", batchId: "b1", time: 1700000000, ip: "10.0.0.8" }),
    "/middleware/?batch=b1&tab=events&mode=events&timeStart=1699998200&timeEnd=1700001800&sourceIp=10.0.0.8");
  // 无 IP 时退到账户；账户值无效则只按时间窗定位
  assert.match(locateHref({ module: "linux", batchId: "b1", time: 1700000000, user: "bob" }), /user=bob$/);
  assert.match(locateHref({ module: "linux", batchId: "b1", time: 1700000000, user: "x".repeat(5000) }), /timeEnd=1700001800$/);
  // 无有效时间则不带时间窗
  assert.equal(locateHref({ module: "database", batchId: "b1", time: 0, ip: "10.0.0.8" }), "/database/?batch=b1&tab=events&mode=events&ip=10.0.0.8");
  // 中间件错误事件没有时间，落到错误事件页签
  assert.equal(locateHref({ module: "middleware", batchId: "b1", kind: "error", ip: "10.0.0.8", id: 7 }),
    "/middleware/?batch=b1&mode=errors&ip=10.0.0.8&focus=7");
  // EDR 按源表落到派生视图或表浏览
  assert.equal(locateHref({ module: "edr", batchId: "b1", table: "dns_operator", id: "9" }), "/edr/?batch=b1&edr=dns&focus=9");
  assert.equal(locateHref({ module: "edr", batchId: "b1", table: "processes", id: "9" }), "/edr/?batch=b1&edr=tree&focus=9");
  assert.equal(locateHref({ module: "edr", batchId: "b1", table: "constructor", id: "9" }), "/edr/?batch=b1&table=constructor&focus=9");
  assert.equal(locateHref({ module: "edr", batchId: "bad id" }), null);
  assert.equal(locateHref({ module: "search", batchId: "b1" }), null);
});

test("session state is stored per scope and cleared wholesale", () => {
  const store = storage({ "tl_token": "secret", "other:key": "keep" });
  assert.deepEqual(readState("events:windows:b1", { page: 1 }, store), { page: 1 });
  assert.equal(writeState("events:windows:b1", { page: 2 }, store), true);
  assert.deepEqual(readState("events:windows:b1", { page: 1 }, store), { page: 2 });
  assert.equal(writeState("bad", [1, 2], store), false, "数组与空值不入库");
  assert.equal(readState("missing", "fallback", null), "fallback");
  assert.equal(writeState("x", { a: 1 }, null), false, "存储不可用时不抛错");

  store.setItem("tracelens.web.investigation.v1:timeline", "{broken");
  assert.equal(readState("timeline", "fallback", store), "fallback");
  store.setItem("tracelens.web.investigation.v1:search", "[1,2]");
  assert.equal(readState("search", "fallback", store), "fallback");

  assert.equal(clearInvestigation(store), 3);
  assert.equal(store.length, 2, "登录凭据与其他键不受影响");
  assert.equal(clearInvestigation(null), 0);
});

test("address bar sync touches only the keys owned by the scope", () => {
  const { location, history, calls } = browser("http://host/windows/?batch=b1&tab=events&ip=10.0.0.8&focus=42");
  assert.equal(currentParams(location).get("focus"), "42");

  assert.equal(syncParams(eventKeys("windows"), { ip: "10.0.0.9", page: 3, mode: null }, history, location), true);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].state, history.state, "保留 history.state");
  assert.equal(location.href, "http://host/windows/?batch=b1&tab=events&ip=10.0.0.9&focus=42&page=3");

  assert.equal(syncParams(eventKeys("windows"), { ip: "10.0.0.9", page: 3, mode: null }, history, location), false, "无变化不写地址栏");
  assert.equal(syncParams(TAB_KEYS, { tab: undefined }, history, location), true, "默认页签从地址栏移除");
  assert.equal(location.href, "http://host/windows/?batch=b1&ip=10.0.0.9&focus=42&page=3");

  assert.equal(hasParam(new URLSearchParams("batch=b1"), eventKeys("windows")), false, "仅批次不算事件状态");
  assert.equal(hasParam(new URLSearchParams("q=x"), [...TIMELINE_KEYS, ...SEARCH_KEYS, ...EDR_KEYS, ...COLLAB_KEYS]), true);
});

test("login return targets are restricted to module roots of this site", () => {
  for (const module of [...WORKBENCH_MODULES, "search", "timeline", "collaboration", "customer", "settings"]) {
    assert.equal(safeNextPath(`/${module}/?batch=b1&ip=10.0.0.8`), `/${module}/?batch=b1&ip=10.0.0.8`);
    assert.equal(safeNextPath(`/${module}`), `/${module}`);
  }
  for (const bad of ["https://evil.example/", "//evil.example/", "/\\evil.example", "/windows/user/login/",
    "/scanner/", "/windows/anything", "windows/", "", null, undefined, "/windows/ x", "/windows/\n"]) {
    assert.equal(safeNextPath(bad), null, String(bad));
  }
});
