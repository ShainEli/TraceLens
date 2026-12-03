import assert from 'node:assert/strict';
import test from 'node:test';
import { createPilotApi } from '../src/api.js';
import { sameGovernanceBatchId } from '../src/session.js';

test('governance is confined to the enabled pilot module and explicit batch', async (t) => {
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (path, options) => {
    calls.push([path, JSON.parse(options.body)]);
    return Response.json({ status: 'ready', signals: [] });
  });
  const create = (module, inspection, governance) => createPilotApi(() => ({ token: 'fixture' }),
    () => {}, () => {}, { module, inspection, governance });
  const modules = ['windows', 'linux', 'middleware', 'database', 'edr'];
  const requestId = '0c56802b-a743-4560-8b5d-93abc9130296';
  for (const module of modules) {
    const api = create(module, true, true);
    const id = { module, batchId: 'classic-id' };
    await api.command('batch_health', id);
    await api.command('batch_set_remark', { ...id, requestId, remark: '' });
    await api.command('risk_rescan', { ...id, requestId });
    await api.command(`${module}_delete_batch`, { file: 'classic-id', requestId });
    const other = modules.find(candidate => candidate !== module);
    await assert.rejects(api.command('risk_rescan', { module: 'all', requestId }));
    await assert.rejects(api.command('batch_health', { ...id, module: other }));
    await assert.rejects(api.command(`${other}_delete_batch`, { file: 'classic-id', requestId }));
    await assert.rejects(create(module, false, true).command('batch_health', id));
    await assert.rejects(create(module, true, false).command('batch_health', id));
  }
  assert.equal(calls.length, modules.length * 4);
  assert.deepEqual(calls[1], ['/api/cmd/batch_set_remark',
    { module: 'windows', batchId: 'classic-id', requestId, remark: '' }]);
});

test('governance deep links normalize UUID forms while preserving historical text ID case', () => {
  const uuid = '0c56802b-a743-4560-8b5d-93abc9130296';
  assert.equal(sameGovernanceBatchId(uuid, uuid.replaceAll('-', '').toUpperCase()), true);
  assert.equal(sameGovernanceBatchId(uuid, uuid.slice(1)), false);
  assert.equal(sameGovernanceBatchId('classic-id', 'classic-id'), true);
  assert.equal(sameGovernanceBatchId('classic-id', 'Classic-id'), false);
  assert.equal(sameGovernanceBatchId('classic-id', 'classicid'), false);
});
