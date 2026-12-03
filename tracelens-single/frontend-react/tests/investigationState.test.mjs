import test from 'node:test';
import assert from 'node:assert/strict';
import {
  eventPresetFromQuery,
  formFilterValues,
  investigationStorageKey,
  mergeInvestigationState,
  normalizeEdrQuery,
  normalizeEventQuery,
  normalizeSearchState,
  normalizeTimelineQuery,
  normalizeTraceState,
  normalizeWorkbenchState,
  readInvestigationState,
  routeQuery,
  traceEvidenceHref,
  tracePresetFromQuery,
  workbenchHref,
  writeInvestigationState,
} from '../src/investigationState.js';

function memoryStorage() {
  const values = new Map();
  return {
    getItem: (key) => values.get(key) ?? null,
    setItem: (key, value) => values.set(key, String(value)),
    removeItem: (key) => values.delete(key),
  };
}

test('routeQuery prefers hash router parameters and falls back to outer search', () => {
  const params = routeQuery({ hash: '#/trace?anchor=123&batch=batch-a', search: '?outer=ignored' });
  assert.equal(params.get('anchor'), '123');
  assert.equal(params.get('batch'), 'batch-a');
  assert.equal(params.get('outer'), null);
  assert.equal(routeQuery({ hash: '#/trace', search: '?outer=fallback' }).get('outer'), 'fallback');
});

test('workbenchHref preserves investigation context in the hash route', () => {
  assert.equal(
    workbenchHref('windows', { batch: 'batch-a', t0: 100, t1: 200, ip: '192.0.2.10' }),
    '#/windows/?batch=batch-a&t0=100&t1=200&ip=192.0.2.10',
  );
  assert.equal(workbenchHref('unknown', { batch: 'batch-a' }), null);
});

test('mergeInvestigationState gives URL preset priority without erasing other saved filters', () => {
  assert.deepEqual(
    mergeInvestigationState(
      { page: 3, q: 'saved', filters: { ip: 'old', user: 'alice' } },
      { page: 1, q: undefined, filters: { ip: 'new', timeStart: 100 } },
    ),
    { page: 1, q: 'saved', filters: { ip: 'new', user: 'alice', timeStart: 100 } },
  );
});

test('mergeInvestigationState lets an explicit empty filter object clear saved filters', () => {
  assert.deepEqual(
    mergeInvestigationState({ filters: { ip: 'old' }, mode: 'events' }, { filters: {}, mode: 'fuzzy' }),
    { filters: {}, mode: 'fuzzy' },
  );
});

test('investigation storage roundtrips lightweight state', () => {
  const storage = memoryStorage();
  assert.equal(writeInvestigationState('windows', { selectedId: 'batch-a', view: 'events' }, storage), true);
  assert.deepEqual(readInvestigationState('windows', {}, storage), { selectedId: 'batch-a', view: 'events' });
});

test('investigation storage falls back for corrupt or unavailable storage', () => {
  const storage = memoryStorage();
  storage.setItem(investigationStorageKey('windows'), '{broken');
  assert.deepEqual(readInvestigationState('windows', { fallback: true }, storage), { fallback: true });
  const unavailable = { getItem() { throw new Error('denied'); }, setItem() { throw new Error('quota'); } };
  assert.deepEqual(readInvestigationState('windows', { fallback: true }, unavailable), { fallback: true });
  assert.equal(writeInvestigationState('windows', { view: 'events' }, unavailable), false);
});

test('normalizeEventQuery restores valid values and discards invalid persisted input', () => {
  assert.deepEqual(normalizeEventQuery({
    mode: 'invalid', page: -4, perPage: 500, q: 42,
    filters: { eventId: '4624', timeStart: '100', timeEnd: null, ip: 42, user: 'bob', unknown: 'drop' },
  }, 'windows'), {
    mode: 'events', page: 1, perPage: 25, q: '',
    filters: { eventId: 4624, timeStart: 100, timeEnd: null, user: 'bob' },
    errorFilters: {},
  });
});

test('normalizeEventQuery preserves cleared numeric filters as empty values', () => {
  const query = normalizeEventQuery({ filters: { eventId: null, status: null } }, 'windows');
  assert.equal(query.filters.eventId, null);
  assert.equal(query.filters.status, undefined);
});

test('normalizeEventQuery supports middleware errors and pagination', () => {
  assert.deepEqual(normalizeEventQuery({
    mode: 'errors', page: 2, perPage: 50,
    errorFilters: { kind: 'dumpio', ip: '192.0.2.20', q: 'POST' },
  }, 'middleware'), {
    mode: 'errors', page: 2, perPage: 50, q: '', filters: {},
    errorFilters: { kind: 'dumpio', ip: '192.0.2.20', q: 'POST' },
  });
});

test('normalizeTimelineQuery restores filters and removes unknown modules', () => {
  assert.deepEqual(normalizeTimelineQuery({
    page: 3, perPage: 25, modules: ['windows', 'unknown'], q: '  keyword  ',
    ip: '192.0.2.30', user: 'alice', timeStart: '100', timeEnd: '200',
  }), {
    page: 3, perPage: 25, modules: ['windows'], q: 'keyword', ip: '192.0.2.30', user: 'alice',
    timeStart: 100, timeEnd: 200,
  });
});


test('eventPresetFromQuery maps trace evidence context into event filters', () => {
  const params = new URLSearchParams({ t0: '100', t1: '200', ip: '192.0.2.40' });
  assert.deepEqual(eventPresetFromQuery(params, 'middleware'), {
    mode: 'events', page: 1,
    filters: { sourceIp: '192.0.2.40', timeStart: 100, timeEnd: 200 },
  });
  assert.deepEqual(eventPresetFromQuery(new URLSearchParams({ q: 'payload' }), 'windows'), {
    mode: 'fuzzy', page: 1, q: 'payload', filters: {},
  });
  assert.deepEqual(eventPresetFromQuery(new URLSearchParams(), 'windows'), {});
});

test('normalizeWorkbenchState restores only valid batch and tab selections', () => {
  assert.deepEqual(normalizeWorkbenchState({ selectedId: 'batch-a', view: 'statistics' }, 'windows'), {
    selectedId: 'batch-a', view: 'statistics',
  });
  assert.deepEqual(normalizeWorkbenchState({ selectedId: '../bad', view: 'unknown' }, 'windows'), {
    selectedId: '', view: 'events',
  });
});

test('normalizeEdrQuery validates EDR pagination and search input', () => {
  assert.deepEqual(normalizeEdrQuery({ page: '2', perPage: 100, q: ' 192.0.2.50 ' }), {
    page: 2, perPage: 100, q: '192.0.2.50',
  });
  assert.deepEqual(normalizeEdrQuery({ page: 0, perPage: 500, q: 42 }), {
    page: 1, perPage: 50, q: '',
  });
});


test('tracePresetFromQuery restores the full source context', () => {
  assert.deepEqual(tracePresetFromQuery(new URLSearchParams({
    anchor: '1700000000', module: 'windows', batch: 'batch-a', ip: '192.0.2.60',
  })), {
    attackTime: 1700000000, module: 'windows', batchId: 'batch-a', ipHint: '192.0.2.60',
  });
});

test('normalizeTraceState rejects invalid persisted scope and time window', () => {
  assert.deepEqual(normalizeTraceState({
    attackTime: '1700000000', windowHours: 99, module: 'unknown', batchId: '../bad', ipHint: 42,
  }), {
    attackTime: 1700000000, windowHours: 12, module: '', batchId: '', ipHint: '',
  });
});

test('traceEvidenceHref links only supported event workbenches', () => {
  assert.equal(traceEvidenceHref(
    { module: 'middleware', batch: 'batch-a', actor: '192.0.2.70' },
    [100, 200],
  ), '#/middleware/?batch=batch-a&t0=100&t1=200&ip=192.0.2.70');
  assert.equal(traceEvidenceHref({ module: 'edr', batch: 'batch-a' }, [100, 200]), null);
});


test('traceEvidenceHref falls back to the selected batch for composite evidence', () => {
  assert.equal(traceEvidenceHref(
    { module: 'windows', batch: '', actor: '192.0.2.70' },
    [100, 200],
    { batchId: 'batch-a' },
  ), '#/windows/?batch=batch-a&t0=100&t1=200&ip=192.0.2.70');
});

test('normalizeSearchState trims the restored global search keyword', () => {
  assert.deepEqual(normalizeSearchState({ q: ' 192.0.2.80 ' }), { q: '192.0.2.80' });
  assert.deepEqual(normalizeSearchState({ q: 42 }), { q: '' });
});


test('formFilterValues converts cleared query values back to empty form controls', () => {
  assert.deepEqual(formFilterValues({ eventId: null, ip: '192.0.2.10', timeStart: null }), {
    eventId: undefined, ip: '192.0.2.10', timeStart: undefined,
  });
});
