// Web 调查现场：链接参数编解码、状态归一化、sessionStorage 读写与地址栏同步。
// 纯函数，不依赖 React。链接与本地状态只承载 ID 与筛选条件，只作导航意图，不作授权依据。

export const PREFIX = "tracelens.web.investigation.v1:";
const MAX_TIME = 4_102_444_800; // 2100-01-01 之前的秒级时间戳才有效
const MAX_TEXT = 2048;
const CONTROL = /[\u0000-\u001f\u007f]/;
const BATCH_ID = /^[A-Za-z0-9-]{1,64}$/;
const HASH = /^(?:[a-f\d]{32}|[a-f\d]{40}|[a-f\d]{64}|[a-f\d]{128})$/i;
const DOMAIN = /^(?=.{1,253}$)(?:[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?\.)+[a-z]{2,63}$/i;
const ERROR_KINDS = ["client_error", "dumpio", "app_error"];

export const WORKBENCH_MODULES = ["windows", "linux", "middleware", "database", "edr"];
const ROUTE_MODULES = [...WORKBENCH_MODULES, "search", "timeline", "collaboration", "customer", "settings"];

const TABS = {
  windows: ["events", "statistics", "artifacts", "processes", "ransom", "fileline", "compare", "analysis"],
  linux: ["events", "statistics", "artifacts", "processes", "ransom", "fileline", "compare", "analysis"],
  middleware: ["events", "statistics", "sessions", "analysis"],
  database: ["events", "statistics", "analysis"],
};
const EVENT_MODES = {
  windows: ["events", "group", "fuzzy"],
  linux: ["events", "group", "fuzzy"],
  middleware: ["events", "group", "fuzzy", "errors"],
  database: ["events", "fuzzy"],
};
const TIME_MODES = ["include_undated", "undated"];
const FILTERS = {
  windows: { sourceFile: "text", eventId: "number", ip: "text", user: "text", keyword: "text", timeStart: "time", timeEnd: "time", timeMode: "timeMode" },
  linux: { source: "text", kind: "text", ip: "text", user: "text", keyword: "text", timeStart: "time", timeEnd: "time", timeMode: "timeMode" },
  middleware: { sourceIp: "text", method: "text", status: "number", keyword: "text", timeStart: "time", timeEnd: "time" },
  database: { source: "text", kind: "text", ip: "text", user: "text", keyword: "text", timeStart: "time", timeEnd: "time", timeMode: "timeMode" },
};
const ERROR_FILTERS = { kind: "text", ip: "text", q: "text" };
const PER_PAGE = [25, 50, 100];
export const COLLAB_TABS = ["entity", "trace", "customers", "notes", "ioc", "reports", "views"];
const EDR_TABS = ["table", "dns", "net", "tree", "analysis"];
const EDR_VIEWS = ["table", "dns", "net"];
const EDR_PER_PAGE = [10, 25, 50, 100];
// EDR 证据引用携带的是源表名，据此落到对应的派生视图。
const EDR_SOURCES = { dns_operator: "dns", net_connect_operator: "net", processes: "tree" };

export const TAB_KEYS = Object.freeze(["tab"]);
export const TIMELINE_KEYS = Object.freeze(["q", "ip", "user", "modules", "timeStart", "timeEnd", "page", "perPage"]);
export const SEARCH_KEYS = Object.freeze(["q", "modules"]);
export const COLLAB_KEYS = Object.freeze(["tab", "kind", "value", "module", "batch", "anchor", "window", "ip", "ioc"]);
export const EDR_KEYS = Object.freeze(["edr", "table", "q", "page", "perPage"]);
const EVENT_KEYS = Object.freeze(Object.fromEntries(WORKBENCH_MODULES.map((module) => [module, Object.freeze([...new Set([
  "mode", "page", "perPage", "q", ...Object.keys(FILTERS[module] || FILTERS.windows),
  ...(module === "middleware" ? Object.keys(ERROR_FILTERS) : []),
])])])));
export function eventKeys(module) { return EVENT_KEYS[module] || EVENT_KEYS.windows; }

/** 工作台里随批次作废的参数：四个日志模块是事件查询，EDR 是表与派生视图。 */
export function workbenchStateKeys(module) {
  return module === "edr" ? EDR_KEYS : eventKeys(module);
}

function record(value) {
  return Boolean(value && typeof value === "object" && !Array.isArray(value));
}

function numeric(value) {
  if (typeof value === "number") return value;
  if (typeof value === "string" && /^\d{1,13}$/.test(value)) return Number(value);
  return NaN;
}

function integer(value, fallback, allowed) {
  const number = numeric(value);
  if (!Number.isSafeInteger(number) || number < 1 || number > 1_000_000 || (allowed && !allowed.includes(number))) return fallback;
  return number;
}

function timestamp(value) {
  const number = numeric(value);
  return Number.isSafeInteger(number) && number >= 0 && number <= MAX_TIME ? number : null;
}

function text(value) {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  return trimmed && trimmed.length <= MAX_TEXT && !CONTROL.test(trimmed) ? trimmed : undefined;
}

function validBatchId(value) {
  return typeof value === "string" && BATCH_ID.test(value) ? value : "";
}

function field(value, type) {
  if (type === "time") return timestamp(value);
  if (type === "number") return integer(value, null);
  if (type === "timeMode") {
    const mode = text(value);
    return mode && TIME_MODES.includes(mode) ? mode : null;
  }
  return text(value) ?? null;
}

function list(value) {
  return typeof value === "string" ? value.split(",").map((item) => item.trim()).filter(Boolean) : [];
}

function isIpv6(value) {
  const [head, tail, extra] = value.split("::");
  if (extra !== undefined) return false;
  const groups = (part) => (part === undefined || part === "" ? [] : part.split(":"));
  const left = groups(head), right = groups(tail);
  return [...left, ...right].every((group) => /^[a-f\d]{1,4}$/i.test(group))
    && (tail === undefined ? left.length === 7 : left.length + right.length <= 7);
}

function isIp(value) {
  if (value.includes(":")) return isIpv6(value);
  const parts = value.split(".");
  return parts.length === 4 && parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) <= 255);
}

/** ip|domain|hash 由字面推断；user|host 依赖列语义，由调用方指定。 */
export function kindOf(value) {
  const candidate = typeof value === "string" ? value.trim() : "";
  if (!candidate) return "text";
  if (isIp(candidate)) return "ip";
  if (HASH.test(candidate)) return "hash";
  if (DOMAIN.test(candidate)) return "domain";
  return "text";
}

// ---- sessionStorage ----

function browserStorage() {
  try {
    return globalThis.sessionStorage;
  } catch {
    return null;
  }
}

export function readState(scope, fallback, storage = browserStorage()) {
  try {
    const raw = storage?.getItem(PREFIX + scope);
    if (!raw) return fallback;
    const value = JSON.parse(raw);
    return record(value) ? value : fallback;
  } catch {
    return fallback;
  }
}

export function writeState(scope, value, storage = browserStorage()) {
  try {
    if (!storage || !record(value)) return false;
    storage.setItem(PREFIX + scope, JSON.stringify(value));
    return true;
  } catch {
    return false;
  }
}

/** 退出登录或登录失效时调用：清掉本标签页的全部调查现场，返回清除的条数。 */
export function clearInvestigation(storage = browserStorage()) {
  try {
    if (!storage) return 0;
    const doomed = [];
    for (let index = 0; index < storage.length; index++) {
      const key = storage.key(index);
      if (typeof key === "string" && key.startsWith(PREFIX)) doomed.push(key);
    }
    doomed.forEach((key) => storage.removeItem(key));
    return doomed.length;
  } catch {
    return 0;
  }
}

// ---- 地址栏 ----

export function currentParams(loc = globalThis.location) {
  return new URLSearchParams(loc.search);
}

export function hasParam(params, keys) {
  return keys.some((key) => params.has(key));
}

/** 只改写本作用域拥有的参数；值 为空即移除。保留 history.state，不影响既有的抽屉与批次逻辑。 */
export function syncParams(keys, values, hist = globalThis.history, loc = globalThis.location) {
  const url = new URL(loc.href);
  let changed = false;
  for (const key of keys) {
    const value = values[key];
    const next = value == null || value === "" ? null : String(value);
    if (next === null ? url.searchParams.has(key) : url.searchParams.get(key) !== next) {
      if (next === null) url.searchParams.delete(key);
      else url.searchParams.set(key, next);
      changed = true;
    }
  }
  if (changed) hist.replaceState(hist.state, "", url);
  return changed;
}

/** 登录回跳目标：只接受本站模块根路径，杜绝开放重定向。 */
export function safeNextPath(value) {
  if (typeof value !== "string" || value.length > 4096 || !value.startsWith("/") || value.startsWith("//")) return null;
  if (/[\\\u0000-\u0020\u007f]/.test(value)) return null;
  const segments = value.split("?")[0].split("/");
  if (!ROUTE_MODULES.includes(segments[1]) || (segments.length > 2 && segments[2] !== "")) return null;
  return value;
}

// ---- 链接 ----

function queryOf(params) {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null && value !== "") search.set(key, String(value));
  }
  const text = search.toString();
  return text ? `?${text}` : "";
}

export function workbenchHref(module, params = {}) {
  if (!WORKBENCH_MODULES.includes(module)) return null;
  return `/${module}/${queryOf(params)}`;
}

export function searchHref({ q, modules } = {}) {
  return `/search/${queryOf({ q, modules: modules?.length ? modules.join(",") : undefined })}`;
}

export function timelineHref({ q, ip, user } = {}) {
  return `/timeline/${queryOf({ q, ip, user })}`;
}

export function collabHref({ tab = "entity", kind, value, module, batch, anchor, window: hours, ip, ioc } = {}) {
  return `/collaboration/${queryOf({ tab, kind, value, module, batch, anchor, window: hours, ip, ioc })}`;
}

/** “在批次中定位”：落到对应工作台，时间窗取该事件前后各 30 分钟，主体作为筛选，命中行高亮。 */
export function locateHref({ module, batchId, kind, table, id, time, ip, user } = {}) {
  if (!WORKBENCH_MODULES.includes(module) || !validBatchId(batchId)) return null;
  const focus = /^\d{1,19}$/.test(String(id ?? "")) ? String(id) : undefined;
  if (module === "edr") {
    const source = text(table);
    const view = source && Object.hasOwn(EDR_SOURCES, source) ? EDR_SOURCES[source] : "";
    return workbenchHref("edr", { batch: batchId, ...(view ? { edr: view } : { table: source }), focus });
  }
  if (kind === "error") return workbenchHref("middleware", { batch: batchId, mode: "errors", ip, focus });
  const moment = timestamp(time) > 0 ? timestamp(time) : null;
  const address = kindOf(ip) === "ip" ? text(ip) : undefined;
  const account = address ? undefined : text(user);
  return workbenchHref(module, {
    batch: batchId, tab: "events", mode: "events",
    ...(moment == null ? {} : { timeStart: moment - 1800, timeEnd: moment + 1800 }),
    ...(address ? { [module === "middleware" ? "sourceIp" : "ip"]: address } : account ? { user: account } : {}),
    focus,
  });
}

// ---- 工作台页签 ----

export function normalizeTab(value, module) {
  const tabs = TABS[module] || TABS.windows;
  return tabs.includes(value) ? value : "events";
}

// ---- 事件查询 ----

function eventPerPage(module) {
  return module === "windows" ? 25 : 50;
}

function filtersOf(value, types) {
  const source = record(value) ? value : {};
  const filters = {};
  for (const [key, type] of Object.entries(types)) filters[key] = field(source[key], type);
  return filters;
}

/** 与 events.jsx 的查询结构一一对应；筛选键全部保留，空值为 null。 */
export function normalizeEventQuery(value, module) {
  const query = record(value) ? value : {};
  const modes = EVENT_MODES[module] || EVENT_MODES.windows;
  const errorFilters = filtersOf(query.errorFilters, ERROR_FILTERS);
  if (errorFilters.kind && !ERROR_KINDS.includes(errorFilters.kind)) errorFilters.kind = null;
  return {
    mode: modes.includes(query.mode) ? query.mode : "events",
    page: integer(query.page, 1),
    perPage: integer(query.perPage, eventPerPage(module), PER_PAGE),
    filters: filtersOf(query.filters, FILTERS[module] || FILTERS.windows),
    errorFilters,
    q: text(query.q) ?? "",
  };
}

export function eventPreset(params, module) {
  const types = FILTERS[module] || FILTERS.windows;
  const errors = params.get("mode") === "errors";
  const take = (keys) => Object.fromEntries(keys.filter((key) => params.has(key)).map((key) => [key, params.get(key)]));
  // 错误事件与模糊检索共用 q：错误模式下链接里的 q 归错误筛选，不回填模糊关键词。
  return normalizeEventQuery({
    mode: params.get("mode"), page: params.get("page"), perPage: params.get("perPage"), q: errors ? undefined : params.get("q"),
    filters: take(Object.keys(types)),
    errorFilters: module === "middleware" ? take(Object.keys(ERROR_FILTERS)) : {},
  }, module);
}

export function eventParams(module, query) {
  const params = {};
  if (query.mode !== "events") params.mode = query.mode;
  if (query.page > 1) params.page = query.page;
  if (query.perPage !== eventPerPage(module)) params.perPage = query.perPage;
  // 模糊检索时筛选条件仍保留在现场里，一并写入链接，切换回来不丢。
  for (const [key, value] of Object.entries(query.filters)) if (value != null) params[key] = value;
  if (query.mode === "errors") {
    for (const [key, value] of Object.entries(query.errorFilters)) if (value != null) params[key] = value;
  } else if (query.mode === "fuzzy" && query.q) {
    params.q = query.q;
  }
  return params;
}

export function eventFilterKey(kind, module) {
  if (kind === "ip") return module === "middleware" ? "sourceIp" : "ip";
  if (kind === "user") return "user";
  return "keyword";
}

export function applyEventFilter(query, module, kind, value) {
  // 中间件错误事件没有时间与账户：留在错误页签，按 IP 或内容过滤。
  if (query.mode === "errors") {
    return { ...query, page: 1, errorFilters: { ...query.errorFilters, [kind === "ip" ? "ip" : "q"]: value } };
  }
  return { ...query, mode: "events", page: 1, filters: { ...query.filters, [eventFilterKey(kind, module)]: value } };
}

export function applyEventSlice(query, anchor) {
  const moment = timestamp(anchor);
  if (moment == null || moment === 0) return query;
  return { ...query, mode: "events", page: 1,
    filters: { ...query.filters, timeStart: Math.max(0, moment - 1800), timeEnd: moment + 1800 } };
}

/** 表单字段值：null 还原为 undefined，供 antd 表单回填。 */
export function formFilterValues(filters) {
  return Object.fromEntries(Object.entries(record(filters) ? filters : {}).map(([key, value]) => [key, value ?? undefined]));
}

// ---- EDR ----

function edrQuery(value) {
  const query = record(value) ? value : {};
  return { page: integer(query.page, 1), perPage: integer(query.perPage, 50, EDR_PER_PAGE), q: text(query.q) ?? "" };
}

export function normalizeEdrState(value) {
  const state = record(value) ? value : {};
  const queries = {};
  for (const view of EDR_VIEWS) queries[view] = edrQuery(state.queries?.[view]);
  const table = text(state.table);
  return {
    tab: EDR_TABS.includes(state.tab) ? state.tab : "table",
    table: table && table.length <= 512 ? table : "",
    queries,
  };
}

export function edrPreset(params) {
  const state = normalizeEdrState({ tab: params.get("edr"), table: params.get("table") });
  if (EDR_VIEWS.includes(state.tab)) {
    state.queries[state.tab] = edrQuery({ page: params.get("page"), perPage: params.get("perPage"), q: params.get("q") });
  }
  return state;
}

export function edrParams(state) {
  const active = EDR_VIEWS.includes(state.tab) ? state.queries[state.tab] : null;
  return {
    edr: state.tab !== "table" ? state.tab : undefined,
    table: state.tab === "table" ? state.table : undefined,
    q: active?.q || undefined,
    page: active && active.page > 1 ? active.page : undefined,
    perPage: active && active.perPage !== 50 ? active.perPage : undefined,
  };
}

// ---- 全局检索 / 超级时间线 ----

function modulesOf(value) {
  const source = Array.isArray(value) ? value : list(value);
  const modules = [...new Set(source.filter((module) => WORKBENCH_MODULES.includes(module)))];
  return modules.length ? modules : undefined;
}

export function normalizeSearchState(value) {
  const state = record(value) ? value : {};
  return { q: text(state.q) ?? "", modules: modulesOf(state.modules) };
}

export function searchPreset(params) {
  return normalizeSearchState({ q: params.get("q"), modules: params.get("modules") });
}

export function searchParams(state) {
  return { q: state.q || undefined, modules: state.modules?.join(",") };
}

export function normalizeTimelineQuery(value) {
  const query = record(value) ? value : {};
  const normalized = {
    page: integer(query.page, 1),
    perPage: integer(query.perPage, 10, [5, 10, 25, 50]),
    modules: modulesOf(query.modules),
  };
  for (const key of ["q", "ip", "user"]) {
    const trimmed = text(query[key]);
    if (trimmed) normalized[key] = trimmed;
  }
  const start = timestamp(query.timeStart), end = timestamp(query.timeEnd);
  // 单边时间窗合法；起止倒置则两端一并丢弃。
  if (!(start != null && end != null && start > end)) {
    if (start != null) normalized.timeStart = start;
    if (end != null) normalized.timeEnd = end;
  }
  return normalized;
}

export function timelinePreset(params) {
  return normalizeTimelineQuery({
    q: params.get("q"), ip: params.get("ip"), user: params.get("user"), modules: params.get("modules"),
    timeStart: params.get("timeStart"), timeEnd: params.get("timeEnd"),
    page: params.get("page"), perPage: params.get("perPage"),
  });
}

export function timelineParams(query) {
  return {
    q: query.q, ip: query.ip, user: query.user, modules: query.modules?.join(","),
    timeStart: query.timeStart, timeEnd: query.timeEnd,
    page: query.page > 1 ? query.page : undefined, perPage: query.perPage !== 10 ? query.perPage : undefined,
  };
}

// ---- 调查与协作 ----

export function normalizeCollabState(value) {
  const state = record(value) ? value : {};
  const entity = record(state.entity) ? state.entity : {};
  const trace = record(state.trace) ? state.trace : {};
  const ioc = record(state.ioc) ? state.ioc : {};
  const hours = numeric(trace.windowHours);
  return {
    tab: COLLAB_TABS.includes(state.tab) ? state.tab : "entity",
    entity: { kind: ["ip", "user", "host"].includes(entity.kind) ? entity.kind : "ip", value: text(entity.value) ?? "" },
    trace: {
      module: WORKBENCH_MODULES.includes(trace.module) ? trace.module : "windows",
      batchId: validBatchId(trace.batchId),
      attackTime: timestamp(trace.attackTime),
      windowHours: Number.isSafeInteger(hours) && hours >= 1 && hours <= 72 ? hours : 12,
      ipHint: text(trace.ipHint) ?? "",
    },
    ioc: { text: text(ioc.text) ?? "" },
  };
}

export function collabPreset(params) {
  return normalizeCollabState({
    tab: params.get("tab"),
    entity: { kind: params.get("kind"), value: params.get("value") },
    trace: {
      module: params.get("module"), batchId: params.get("batch"), attackTime: params.get("anchor"),
      windowHours: params.get("window"), ipHint: params.get("ip"),
    },
    ioc: { text: params.get("ioc") },
  });
}

export function collabParams(state) {
  const { entity, trace, ioc } = state;
  return {
    tab: state.tab !== "entity" ? state.tab : undefined,
    kind: entity.value || entity.kind !== "ip" ? entity.kind : undefined,
    value: entity.value || undefined,
    module: trace.module !== "windows" ? trace.module : undefined,
    batch: trace.batchId || undefined,
    anchor: trace.attackTime ?? undefined,
    window: trace.windowHours !== 12 ? trace.windowHours : undefined,
    ip: trace.ipHint || undefined,
    ioc: ioc.text || undefined,
  };
}
