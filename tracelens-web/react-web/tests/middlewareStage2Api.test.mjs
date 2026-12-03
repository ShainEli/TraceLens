import assert from 'node:assert/strict';
import test from 'node:test';
import { createPilotApi } from '../src/api.js';

test('middleware pilot admits access and error queries only within its module', async (t) => {
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (path, request) => {
    calls.push([path, JSON.parse(request.body)]);
    return Response.json({ data: [], total: 0 });
  });
  const api = createPilotApi(() => ({ token: 'fixture' }), () => {}, () => {}, { module: 'middleware', uploads: true });
  const scope = { file: 'middleware-batch', page: 1, perPage: 25 };
  await api.command('middleware_get_file_list', {});
  await api.command('middleware_get_log', { ...scope, group: true });
  await api.command('middleware_fuzzy_search', { ...scope, q: '/fixture' });
  await api.command('middleware_get_errors', { ...scope, kind: 'app_error' });
  await assert.rejects(api.command('middleware_set_remark', {}));
  await assert.rejects(api.command('linux_get_log', scope));
  await assert.rejects(api.upload('linux', new File(['fixture'], 'fixture.linux'), () => {}, new AbortController().signal, 'local-key'));
  assert.deepEqual(calls, [
    ['/api/cmd/middleware_get_file_list', {}],
    ['/api/cmd/middleware_get_log', { ...scope, group: true }],
    ['/api/cmd/middleware_fuzzy_search', { ...scope, q: '/fixture' }],
    ['/api/cmd/middleware_get_errors', { ...scope, kind: 'app_error' }],
  ]);
});
