import assert from 'node:assert/strict';
import test from 'node:test';
import { createPilotApi } from '../src/api.js';
import { crossFeatures, evidenceDisplayPath, sameCrossReference, validCrossReference } from '../src/cross.js';

const event = { module: 'windows', batchId: 'old-fixture', kind: 'event', id: 41 };

test('cross mode preserves exact source and target locators and exposed commands by page', async (t) => {
  const seen = [];
  t.mock.method(globalThis, 'fetch', async (path, options) => {
    seen.push([path, options.headers.Authorization, options.body ? JSON.parse(options.body) : null]);
    return Response.json({ crossStage: 'search', crossProfile: 'candidate' });
  });
  const create = (module, cross) => createPilotApi(() => ({ token: 'fixture-token' }), () => {}, () => {},
    { module, cross, inspection: true });
  const search = create('search', true);
  const timeline = create('timeline', true);
  const searchArgs = { q: '%_ literal', samplePerBatch: 5, workbenchesOnly: true,
    batchIds: [{ module: 'windows', batchId: 'old-fixture' }] };
  const timelineArgs = { q: '%_ literal', page: 2, perPage: 5 };
  const target = { module: 'edr', batchId: 'edr-fixture', kind: 'edr_row', id: '9007199254740993', table: 'q%foo' };
  await search.crossMode();
  await search.command('global_search', searchArgs);
  await timeline.command('unified_timeline', timelineArgs);
  await timeline.command('cross_evidence_open', { source: event, target });
  await assert.rejects(search.command('unified_timeline', timelineArgs));
  await assert.rejects(timeline.command('global_search', searchArgs));
  await assert.rejects(search.command('global_search', { ...searchArgs, workbenchesOnly: false }));
  await assert.rejects(search.command('cross_evidence_open', { source: event, target: { ...target, module: 'search' } }));
  await assert.rejects(create('windows', true).command('global_search', searchArgs));
  await assert.rejects(create('search', false).command('global_search', searchArgs));
  assert.deepEqual(seen, [
    ['/api/healthz', undefined, null],
    ['/api/cmd/global_search', 'Bearer fixture-token', searchArgs],
    ['/api/cmd/unified_timeline', 'Bearer fixture-token', timelineArgs],
    ['/api/cmd/cross_evidence_open', 'Bearer fixture-token', { source: event, target }],
  ]);
});

test('only recognized cross phases open their UI and literal EVTX percent is treated as display', () => {
  assert.deepEqual(crossFeatures({ crossStage: 'search', crossProfile: 'candidate' }),
    { timeline: false, evidence: false, compatibility: false });
  assert.deepEqual(crossFeatures({ crossStage: 'timeline', crossProfile: 'candidate' }),
    { timeline: true, evidence: false, compatibility: false });
  assert.deepEqual(crossFeatures({ crossStage: 'evidence', crossProfile: 'compatibility' }),
    { timeline: true, evidence: true, compatibility: true });
  assert.equal(crossFeatures({ crossStage: 'unknown', crossProfile: 'candidate' }), null);
  const channel = 'evidence/evtx/Microsoft-Windows-Security%4Operational.evtx';
  assert.equal(evidenceDisplayPath(channel), channel);
  for (const invalid of ['../path', '/absolute/path', 'C:/host/file', 'evidence//invalid', 'raw\\external', 'a\x00b']) {
    assert.equal(evidenceDisplayPath(invalid), '');
  }
  assert.equal(sameCrossReference(event, { ...event, id: '41', table: null }), true);
  assert.equal(sameCrossReference(event, { ...event, id: 42 }), false);
  assert.equal(validCrossReference({ ...event, id: 9007199254740992 }), false);
  assert.equal(validCrossReference({ ...event, id: '9007199254740992' }), true);
  assert.equal(validCrossReference({ ...event, batchId: '../arbitrary' }), false);
});
