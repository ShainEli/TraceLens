import assert from 'node:assert/strict';
import test from 'node:test';
import { createPilotApi } from '../src/api.js';

test('EDR pilot preserves ordered columns, NULL and BLOB display data while excluding derived queries', async (t) => {
  const calls = [];
  const payload = { columns: ['payload', 'label'], data: [{ payload: 'A\0�', label: null }],
    columnDefs: [{ name: 'payload', type: 'BLOB' }, { name: 'label', type: 'TEXT' }],
    sourcePaths: ['evidence/sample.db'], total: 1 };
  t.mock.method(globalThis, 'fetch', async (path, request) => {
    calls.push([path, JSON.parse(request.body)]);
    return Response.json(path.endsWith('get_log') ? payload : []);
  });
  const api = createPilotApi(() => ({ token: 'fixture' }), () => {}, () => {}, { module: 'edr', uploads: true });
  const params = { file: 'edr-batch', table: 'sample', page: 1, perPage: 25, q: '%_literal' };
  await api.command('edr_get_file_list', {});
  await api.command('edr_get_tables', { file: 'edr-batch' });
  assert.deepEqual(await api.command('edr_get_log', params), payload);
  await assert.rejects(api.command('edr_dns_records', {}));
  await assert.rejects(api.command('edr_net_connections', {}));
  await assert.rejects(api.command('edr_process_tree', {}));
  await assert.rejects(api.command('database_get_log', {}));
  assert.deepEqual(calls, [
    ['/api/cmd/edr_get_file_list', {}],
    ['/api/cmd/edr_get_tables', { file: 'edr-batch' }],
    ['/api/cmd/edr_get_log', params],
  ]);
});
