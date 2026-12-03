const PREFIX = 'tracelens.single.investigation.v1:';
const WORKBENCH_MODULES = new Set(['windows', 'linux', 'middleware', 'database', 'edr']);
const TIMELINE_MODULES = new Set(WORKBENCH_MODULES);
const EVENT_MODES = {
  windows: new Set(['events', 'group', 'fuzzy']),
  linux: new Set(['events', 'group', 'fuzzy']),
  middleware: new Set(['events', 'group', 'fuzzy', 'errors']),
  database: new Set(['events', 'fuzzy']),
};
const FILTER_KEYS = {
  windows: new Set(['sourceFile', 'eventId', 'ip', 'user', 'keyword', 'timeStart', 'timeEnd', 'timeMode']),
  linux: new Set(['source', 'kind', 'ip', 'user', 'keyword', 'timeStart', 'timeEnd', 'timeMode']),
  middleware: new Set(['sourceIp', 'method', 'status', 'keyword', 'timeStart', 'timeEnd']),
  database: new Set(['source', 'kind', 'ip', 'user', 'keyword', 'timeStart', 'timeEnd', 'timeMode']),
};
const TIME_MODES = new Set(['include_undated', 'undated']);
const NUMERIC_FILTERS = new Set(['eventId', 'status']);
const TIME_FILTERS = new Set(['timeStart', 'timeEnd']);

function record(value) {
  return Boolean(value && typeof value === 'object' && !Array.isArray(value));
}

function integer(value, fallback, allowed) {
  const number = typeof value === 'number' ? value : Number(value);
  if (!Number.isSafeInteger(number) || number < 1 || allowed && !allowed.includes(number)) return fallback;
  return number;
}

function timestamp(value) {
  if (value == null) return null;
  const number = typeof value === 'number' ? value : Number(value);
  return Number.isSafeInteger(number) && number >= 0 ? number : undefined;
}

function text(value) {
  return typeof value === 'string' ? value.trim() : undefined;
}

function optional(target, key, value) {
  if (value !== undefined) target[key] = value;
}

function browserStorage() {
  try {
    return globalThis.sessionStorage;
  } catch {
    return null;
  }
}

export function investigationStorageKey(scope) {
  return `${PREFIX}${scope}`;
}

export function routeQuery(locationLike = globalThis.location ?? {}) {
  const hash = typeof locationLike.hash === 'string' ? locationLike.hash : '';
  const index = hash.indexOf('?');
  return new URLSearchParams(index >= 0 ? hash.slice(index + 1) : locationLike.search || '');
}

export function workbenchHref(module, params) {
  if (!WORKBENCH_MODULES.has(module) || typeof params?.batch !== 'string' || !params.batch) return null;
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null && value !== '') query.set(key, String(value));
  }
  return `#/${module}/?${query.toString()}`;
}

export function mergeInvestigationState(saved, preset) {
  const merged = record(saved) ? { ...saved } : {};
  if (!record(preset)) return merged;
  for (const [key, value] of Object.entries(preset)) {
    if (value === undefined || ['__proto__', 'constructor', 'prototype'].includes(key)) continue;
    merged[key] = record(value) && Object.keys(value).length && record(merged[key])
      ? mergeInvestigationState(merged[key], value)
      : value;
  }
  return merged;
}

export function readInvestigationState(scope, fallback, storage = browserStorage()) {
  try {
    const raw = storage?.getItem(investigationStorageKey(scope));
    if (!raw) return fallback;
    const value = JSON.parse(raw);
    return record(value) ? value : fallback;
  } catch {
    return fallback;
  }
}

export function writeInvestigationState(scope, value, storage = browserStorage()) {
  try {
    if (!storage || !record(value)) return false;
    storage.setItem(investigationStorageKey(scope), JSON.stringify(value));
    return true;
  } catch {
    return false;
  }
}

function eventFilters(value, module) {
  if (!record(value)) return {};
  const filters = {};
  const allowed = FILTER_KEYS[module] || FILTER_KEYS.windows;
  for (const [key, input] of Object.entries(value)) {
    if (!allowed.has(key)) continue;
    if (TIME_FILTERS.has(key)) {
      optional(filters, key, timestamp(input));
    } else if (key === 'timeMode') {
      const mode = text(input);
      if (mode && TIME_MODES.has(mode)) filters.timeMode = mode;
    } else if (NUMERIC_FILTERS.has(key)) {
      if (input == null) {
        filters[key] = null;
        continue;
      }
      const number = typeof input === 'number' ? input : Number(input);
      if (Number.isSafeInteger(number) && number >= 0) filters[key] = number;
    } else {
      optional(filters, key, text(input));
    }
  }
  return filters;
}

function errorFilters(value) {
  if (!record(value)) return {};
  const filters = {};
  for (const key of ['kind', 'ip', 'q']) optional(filters, key, text(value[key]));
  if (filters.kind && !['client_error', 'dumpio', 'app_error'].includes(filters.kind)) delete filters.kind;
  return filters;
}

export function normalizeEventQuery(value, module) {
  const query = record(value) ? value : {};
  const modes = EVENT_MODES[module] || EVENT_MODES.windows;
  return {
    mode: modes.has(query.mode) ? query.mode : 'events',
    page: integer(query.page, 1),
    perPage: integer(query.perPage, module === 'windows' ? 25 : 50, [25, 50, 100]),
    filters: eventFilters(query.filters, module),
    errorFilters: errorFilters(query.errorFilters),
    q: text(query.q) ?? '',
  };
}

export function normalizeTimelineQuery(value) {
  const query = record(value) ? value : {};
  const normalized = {
    page: integer(query.page, 1),
    perPage: integer(query.perPage, 10, [5, 10, 25, 50]),
  };
  if (Array.isArray(query.modules)) {
    normalized.modules = [...new Set(query.modules.filter((module) => TIMELINE_MODULES.has(module)))];
  }
  for (const key of ['q', 'ip', 'user']) optional(normalized, key, text(query[key]));
  optional(normalized, 'timeStart', timestamp(query.timeStart));
  optional(normalized, 'timeEnd', timestamp(query.timeEnd));
  if (normalized.timeStart != null && normalized.timeEnd != null && normalized.timeStart > normalized.timeEnd) {
    delete normalized.timeStart;
    delete normalized.timeEnd;
  }
  return normalized;
}

export function eventPresetFromQuery(params, module) {
  const preset = {};
  const filters = {};
  const ip = text(params.get('ip'));
  if (ip) filters[module === 'middleware' ? 'sourceIp' : 'ip'] = ip;
  if (params.has('t0')) optional(filters, 'timeStart', timestamp(params.get('t0')));
  if (params.has('t1')) optional(filters, 'timeEnd', timestamp(params.get('t1')));
  const q = text(params.get('q'));
  if (q) {
    preset.mode = 'fuzzy';
    preset.q = q;
    preset.filters = {};
  } else if (Object.keys(filters).length) {
    preset.mode = 'events';
    preset.filters = filters;
  }
  if (Object.keys(preset).length) preset.page = 1;
  return preset;
}

const WORKBENCH_VIEWS = {
  windows: new Set(['events', 'statistics', 'artifacts', 'processes', 'ransom', 'fileline', 'compare', 'analysis']),
  linux: new Set(['events', 'statistics', 'artifacts', 'processes', 'ransom', 'fileline', 'compare', 'analysis']),
  middleware: new Set(['events', 'statistics', 'sessions', 'analysis']),
  database: new Set(['events', 'statistics', 'analysis']),
};

export function normalizeWorkbenchState(value, module) {
  const state = record(value) ? value : {};
  const views = WORKBENCH_VIEWS[module] || WORKBENCH_VIEWS.windows;
  return {
    selectedId: typeof state.selectedId === 'string' && /^[a-z\d-]{1,64}$/i.test(state.selectedId) ? state.selectedId : '',
    view: views.has(state.view) ? state.view : 'events',
  };
}

export function normalizeEdrQuery(value) {
  const query = record(value) ? value : {};
  return {
    page: integer(query.page, 1),
    perPage: integer(query.perPage, 50, [10, 25, 50, 100]),
    q: text(query.q) ?? '',
  };
}

const TRACE_MODULES = new Set(['', 'windows', 'linux', 'middleware', 'database', 'edr', 'forensics']);

function validBatchId(value) {
  return typeof value === 'string' && /^[a-z\d-]{1,64}$/i.test(value) ? value : '';
}

export function tracePresetFromQuery(params) {
  const preset = {};
  if (params.has('anchor')) optional(preset, 'attackTime', timestamp(params.get('anchor')));
  const module = params.get('module');
  if (TRACE_MODULES.has(module)) preset.module = module;
  const batchId = validBatchId(params.get('batch'));
  if (batchId) preset.batchId = batchId;
  const ipHint = text(params.get('ip'));
  if (ipHint) preset.ipHint = ipHint;
  return preset;
}

export function normalizeTraceState(value) {
  const state = record(value) ? value : {};
  const attackTime = timestamp(state.attackTime);
  const windowHours = integer(state.windowHours, 12);
  return {
    attackTime: attackTime ?? null,
    windowHours: windowHours <= 72 ? windowHours : 12,
    module: TRACE_MODULES.has(state.module) ? state.module : '',
    batchId: validBatchId(state.batchId),
    ipHint: text(state.ipHint) ?? '',
  };
}

export function traceEvidenceHref(evidence, window, context) {
  const module = evidence?.module || context?.module;
  if (!['windows', 'linux', 'middleware', 'database'].includes(module)
      || !Array.isArray(window) || window.length < 2) return null;
  return workbenchHref(module, {
    batch: evidence?.batch || context?.batchId,
    t0: timestamp(window[0]),
    t1: timestamp(window[1]),
    ip: text(evidence.actor),
  });
}

export function normalizeSearchState(value) {
  return { q: text(record(value) ? value.q : undefined) ?? '' };
}

export function formFilterValues(filters) {
  return Object.fromEntries(Object.entries(record(filters) ? filters : {})
    .map(([key, value]) => [key, value ?? undefined]));
}
