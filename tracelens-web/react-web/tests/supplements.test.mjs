import assert from 'node:assert/strict';
import test from 'node:test';
import { createPilotApi } from '../src/api.js';
import { comparableCategory } from '../src/supplements.js';

test('only the supplements pilot admits scoped ransom, first-seen, and two-sided comparison reads', async (t) => {
  const called = [];
  t.mock.method(globalThis, 'fetch', async (path, request) => {
    called.push([path, JSON.parse(request.body)]);
    return Response.json({ available: false, reason: 'unregistered' });
  });
  const create = (module, supplements) => createPilotApi(() => ({ token: 'fixture' }), () => {}, () => {},
    { module, uploads: true, inspection: true, supplements });
  const windows = create('windows', true);
  const linux = create('linux', true);
  const compare = { a: 'first', b: 'second' };
  const reference = { module: 'linux', file: 'second', kind: 'diff', ...compare, side: 'b', category: 'process', itemKey: 'fixture.sh' };

  await windows.command('windows_get_ransom_notes', { file: 'first', page: 2, perPage: 25, q: 'fixture' });
  await linux.command('file_first_seen', { module: 'linux', batchId: 'first' });
  await linux.command('linux_diff_batches', compare);
  await linux.command('evidence_get_reference', reference);
  await assert.rejects(linux.command('evidence_get_reference', { ...reference, file: 'first' }));
  await assert.rejects(linux.command('file_first_seen', { module: 'windows', batchId: 'first' }));
  await assert.rejects(linux.command('windows_diff_batches', compare));
  await assert.rejects(create('linux', false).command('linux_diff_batches', compare));
  await assert.rejects(create('linux', false).command('evidence_get_reference', reference));
  assert.equal(linux.upload, undefined);
  assert.equal(called.length, 4);
  assert.deepEqual(called[3], ['/api/cmd/evidence_get_reference', reference]);
});

test('only ready and explicitly empty snapshots can classify additions and removals', () => {
  assert.equal(comparableCategory({ statusA: 'ready', statusB: 'empty' }), true);
  assert.equal(comparableCategory({ statusA: 'empty', statusB: 'ready' }), true);
  for (const state of ['missing', 'unavailable', 'corrupt', undefined]) {
    assert.equal(comparableCategory({ statusA: 'ready', statusB: state }), false);
    assert.equal(comparableCategory({ statusA: state, statusB: 'ready' }), false);
  }
});
