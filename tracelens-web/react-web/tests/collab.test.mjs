import assert from 'node:assert/strict';
import test from 'node:test';
import { createPilotApi } from '../src/api.js';
import { collabFeatures } from '../src/collab.js';

test('collaboration routes are isolated to the opted-in same-origin pilot', async t => {
  const sent = [];
  t.mock.method(globalThis, 'fetch', async (path, request) => {
    sent.push([path, request]);
    return path.startsWith('/api/reports/')
      ? new Response('<!doctype html><title>test</title>', { headers: { 'Content-Type': 'text/html' } })
      : Response.json({ ok: true });
  });
  const create = (module, collab) => createPilotApi(() => ({ token: 'fixture' }), () => {}, () => {},
    { module, cross: true, collab });
  const view = create('collaboration', true);
  const reportId = '01a44e9c-a36b-4dbd-b5c5-f71515e167d1';
  const customer = { customerId: 71 };
  const locator = { module: 'edr', batchId: 'old-fixture', table: 'old_table', kind: 'edr_row', id: '201' };
  await view.command('movement_graph', customer);
  await view.command('add_note', { data: { victimHost: 'synthetic' } });
  await view.command('cross_evidence_open', { source: locator, target: locator });
  await view.command('ioc_progress', { jobId: reportId });
  await view.command('edr_get_file_list', {});
  const result = await view.downloadReport(reportId);
  assert.match(await result.text(), /<!doctype html>/);
  await assert.rejects(view.downloadReport('../about'));
  await assert.rejects(view.command('export_batch_package', customer));
  await assert.rejects(create('collaboration', false).command('movement_graph', customer));
  await assert.rejects(create('search', true).command('movement_graph', customer));
  assert.equal(sent.length, 6);
  assert.deepEqual(JSON.parse(sent[0][1].body), customer);
  const [downloadPath, request] = sent.at(-1);
  assert.equal(downloadPath, `/api/reports/${reportId}`);
  assert.equal(request.method, 'GET');
  assert.equal(request.headers.Authorization, 'Bearer fixture');
});

test('only confirmed phase and profile combinations activate collaboration writes', () => {
  assert.deepEqual(collabFeatures({ collabStage: 'analysis', collabProfile: 'candidate' }),
    { collaboration: false, reports: false, writable: true });
  assert.deepEqual(collabFeatures({ collabStage: 'collaboration', collabProfile: 'candidate' }),
    { collaboration: true, reports: false, writable: true });
  assert.deepEqual(collabFeatures({ collabStage: 'reports', collabProfile: 'compatibility' }),
    { collaboration: true, reports: true, writable: false });
  assert.equal(collabFeatures({ collabStage: 'reports', collabProfile: 'unknown' }), null);
});
