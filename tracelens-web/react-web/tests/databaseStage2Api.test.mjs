import assert from 'node:assert/strict';
import test from 'node:test';
import { createPilotApi } from '../src/api.js';

test('database pilot sends only the existing database read commands', async (t) => {
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (path, request) => {
    calls.push([path, JSON.parse(request.body)]);
    return Response.json({ data: [], total: 0 });
  });
  const api = createPilotApi(() => ({ token: 'fixture' }), () => {}, () => {}, { module: 'database', uploads: true });
  const scope = { file: 'database-batch', page: 2, perPage: 25 };
  await api.command('database_get_file_list', {});
  await api.command('database_get_log', { ...scope, kind: 'auth_failed', timeStart: 0 });
  await api.command('database_fuzzy_search', { ...scope, q: '%_literal' });
  await assert.rejects(api.command('database_get_errors', scope));
  await assert.rejects(api.command('database_set_remark', {}));
  await assert.rejects(api.command('middleware_get_log', scope));
  await assert.rejects(api.upload('windows', new File(['fixture'], 'windows.zip'), () => {}, new AbortController().signal, 'local-key'));
  assert.deepEqual(calls, [
    ['/api/cmd/database_get_file_list', {}],
    ['/api/cmd/database_get_log', { ...scope, kind: 'auth_failed', timeStart: 0 }],
    ['/api/cmd/database_fuzzy_search', { ...scope, q: '%_literal' }],
  ]);
});
