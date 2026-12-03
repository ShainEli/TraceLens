import assert from 'node:assert/strict';
import test from 'node:test';
import { createPilotApi } from '../src/api.js';
import { analysisPolicy, analysisRunStatus } from '../src/analysis.js';

const runId = 'a2c56d71-9e61-41af-8663-94d6ad007d1a';
const batchId = 'legacy-sqlite-id';
const report = { id: runId, markdown: '受控单批次结论', createdAt: '2026-11-22T01:00:00Z' };

for (const module of ['windows', 'linux', 'edr', 'middleware', 'database']) test(`Analysis ${module} uses its own authenticated analysis routes, replica headers and status recovery`, async t => {
  const routes = `/api/${module}/analysis`;
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (path, options) => {
    calls.push([path, options]);
    if (path === '/api/healthz') return Response.json({ analysisProfile: 'candidate', analysisReplica: 'a' });
    if (path === `${routes}/runs`) {
      return new Response(`event: delta\ndata: {"text":"前段"}\n\nevent: delta\ndata: {"text":"后段"}\n\nevent: done\ndata: ${JSON.stringify(report)}\n\n`, {
        headers: { 'Content-Type': 'text/event-stream', 'X-TraceLens-Analysis-Replica': 'a', 'X-TraceLens-Analysis-Profile': 'candidate' },
      });
    }
    if (options.method === 'DELETE') return new Response(null, {
      status: 204, headers: { 'X-TraceLens-Analysis-Replica': 'b', 'X-TraceLens-Analysis-Profile': 'candidate' },
    });
    return Response.json(path.includes('/runs/') ? { status: 'cancelled' } : { models: [], platforms: [] });
  });
  const create = (module, analysis) => createPilotApi(() => ({ token: 'fixture-only' }), () => {}, () => {},
    { module, analysisFlag: analysis, inspection: true });
  const api = create(module, true);
  const newRun = { runId, batchId, platformId: 'controlled', mode: 'single' };
  let delivery;
  const deltas = [];
  assert.deepEqual(await api.analysisMode(), { analysisProfile: 'candidate', analysisReplica: 'a' });
  assert.deepEqual(await api.startAnalysis(newRun, {
    onReady: value => { delivery = value; }, onDelta: value => deltas.push(value),
  }), { status: 'done', report });
  assert.deepEqual(delivery, { replica: 'a', profile: 'candidate' });
  assert.deepEqual(deltas, ['前段', '后段']);
  assert.deepEqual(await api.stopAnalysis(batchId, runId), { replica: 'b', profile: 'candidate' });
  assert.deepEqual(await api.analysisStatus(batchId, runId), { status: 'cancelled' });
  await api.analysisHistory(batchId, 'single');
  await api.analysisReport(batchId, runId, 'single');
  await api.analysisModels();
  await api.analysisConfig();
  const model = { id: 'controlled', name: 'controlled name', model: 'controlled-model', enabled: true, expectedRevision: 2 };
  await api.saveAnalysisConfig(model);
  await assert.rejects(api.startAnalysis({ ...newRun, mode: 'fusion' }, {}));
  await assert.rejects(api.analysisReport('../other', runId, 'single'));
  await assert.rejects(api.analysisHistory(batchId, 'fusion'));
  await assert.rejects(api.stopAnalysis(batchId, 'a/../wrong'));
  assert.equal(create('collaboration', true).analysisModels, undefined);
  assert.equal(create(module, false).analysisModels, undefined);
  assert.deepEqual(calls.map(([path, options]) => [path, options.method]), [
    ['/api/healthz', 'GET'],
    [`${routes}/runs`, 'POST'],
    [`${routes}/runs/${runId}?batchId=${batchId}`, 'DELETE'],
    [`${routes}/runs/${runId}?batchId=${batchId}`, 'GET'],
    [`${routes}/history?batchId=${batchId}&mode=single`, 'GET'],
    [`${routes}/history/${runId}?batchId=${batchId}&mode=single`, 'GET'],
    [`${routes}/models`, 'GET'],
    [`${routes}/config`, 'GET'],
    [`${routes}/config`, 'PUT'],
  ]);
  for (const [, options] of calls.slice(1)) assert.equal(options.headers.Authorization, 'Bearer fixture-only');
  assert.equal(calls[1][1].headers.Accept, 'text/event-stream');
  assert.deepEqual(JSON.parse(calls[1][1].body), newRun);
  assert.deepEqual(JSON.parse(calls.at(-1)[1].body), model);
});

for (const [module, label] of [['middleware', '中间件'], ['database', '数据库日志']]) {
  test(`${module} Analysis accepts model errors but rejects an unexpected EDR fallback terminal`, async t => {
    const frames = [
      'event: error\ndata: {"message":"模型研判失败"}\n\n',
      'event: local_fallback\ndata: {"markdown":"unexpected evidence"}\n\n',
    ];
    t.mock.method(globalThis, 'fetch', async (path) => {
      assert.equal(path, `/api/${module}/analysis/runs`);
      return new Response(frames.shift(), { headers: { 'Content-Type': 'text/event-stream' } });
    });
    const api = createPilotApi(() => ({ token: 'fixture-only' }), () => {}, () => {},
      { module, analysisFlag: true, inspection: true });
    const request = { runId, batchId, platformId: 'controlled', mode: 'single' };
    const handlers = { onReady: () => {}, onDelta: () => assert.fail('unexpected protected delta') };
    await assert.rejects(api.startAnalysis(request, handlers), { message: '模型研判失败', terminal: true });
    await assert.rejects(api.startAnalysis(request, handlers), { message: `${label}研判服务返回了无效终态`, terminal: true });
  });
}

test('Analysis login refresh can resubmit authorization with the same id and never adds an idempotency variant', async t => {
  const sent = [];
  let session = { token: 'old', refreshToken: 'fixed-refresh', role: 'responder' };
  t.mock.method(globalThis, 'fetch', async (path, request) => {
    if (path === '/api/auth/refresh') return Response.json({ accessToken: 'fresh' });
    const body = JSON.parse(request.body);
    sent.push([request.headers.Authorization, body.runId]);
    return request.headers.Authorization === 'Bearer old' ? new Response(null, { status: 401 })
      : new Response('event: cancelled\ndata: {}\n\n', { headers: { 'Content-Type': 'text/event-stream' } });
  });
  const api = createPilotApi(() => session, next => { session = next; }, () => assert.fail('session expired'), { analysisFlag: true });
  const outcome = await api.startAnalysis({ runId, batchId, platformId: 'controlled', mode: 'single' },
    { onReady: () => {}, onDelta: () => {} });
  assert.deepEqual(outcome, { status: 'cancelled' });
  assert.deepEqual(sent, [['Bearer old', runId], ['Bearer fresh', runId]]);
});

test('opt-in Analysis Windows fusion requests coverage read-only and keeps receipts and history in one mode', async t => {
  const coverage = { sources: [{ module: 'edr', status: 'unavailable', totalRows: null, sampledRows: 0 }] };
  const fusionReport = { ...report, mode: 'fusion', coverage };
  const prefix = '/api/windows/analysis';
  const requests = [];
  const frames = [
    `event: done\ndata: ${JSON.stringify(fusionReport)}\n\n`,
    'event: error\ndata: {"message":"模型断流"}\n\n',
    'event: local_fallback\ndata: {"markdown":"unexpected"}\n\n',
    `event: done\ndata: ${JSON.stringify(report)}\n\n`,
  ];
  t.mock.method(globalThis, 'fetch', async (path, options) => {
    requests.push([path, options.method]);
    assert.equal(options.headers.Authorization, 'Bearer fixture-only');
    if (path === `${prefix}/coverage?batchId=${batchId}`) return Response.json(coverage);
    if (path === `${prefix}/runs`) {
      assert.equal(JSON.parse(options.body).mode, 'fusion');
      return new Response(frames.shift(), { headers: { 'Content-Type': 'text/event-stream' } });
    }
    if (options.method === 'DELETE') return new Response(null, { status: 204 });
    return Response.json({});
  });
  const build = (module, analysisFusion) => createPilotApi(() => ({ token: 'fixture-only' }), () => {}, () => {},
    { module, analysisFlag: true, analysisFusion });
  assert.equal(build('windows', false).analysisCoverage, undefined);
  assert.equal(build('linux', true).analysisCoverage, undefined);
  const api = build('windows', true);
  const request = { runId, batchId, platformId: 'controlled', mode: 'fusion' };
  const handlers = { onReady: () => {}, onDelta: () => assert.fail('unexpected protected delta') };
  assert.deepEqual(await api.analysisCoverage(batchId), coverage);
  assert.deepEqual(await api.startAnalysis(request, handlers), { status: 'done', report: fusionReport });
  await assert.rejects(api.startAnalysis(request, handlers), { message: '模型断流', terminal: true });
  await assert.rejects(api.startAnalysis(request, handlers), { message: '融合研判服务返回了无效终态', terminal: true });
  await assert.rejects(api.startAnalysis(request, handlers), { message: '服务未返回有效的融合研判覆盖', terminal: true });
  await api.stopAnalysis(batchId, runId, undefined, 'fusion');
  await api.analysisStatus(batchId, runId, undefined, 'fusion');
  await api.analysisHistory(batchId, 'fusion');
  await api.analysisReport(batchId, runId, 'fusion');
  await api.analysisHistory(batchId, 'single');
  await assert.rejects(api.analysisCoverage('../other'));
  await assert.rejects(api.analysisHistory(batchId, 'agent'));
  assert.deepEqual(requests, [
    [`${prefix}/coverage?batchId=${batchId}`, 'GET'],
    ...Array.from({ length: 4 }, () => [`${prefix}/runs`, 'POST']),
    [`${prefix}/runs/${runId}?batchId=${batchId}&mode=fusion`, 'DELETE'],
    [`${prefix}/runs/${runId}?batchId=${batchId}&mode=fusion`, 'GET'],
    [`${prefix}/history?batchId=${batchId}&mode=fusion`, 'GET'],
    [`${prefix}/history/${runId}?batchId=${batchId}&mode=fusion`, 'GET'],
    [`${prefix}/history?batchId=${batchId}&mode=single`, 'GET'],
  ]);
});

test('only known Analysis profiles allow the compatible read-only panel and bounded run states', () => {
  assert.deepEqual(analysisPolicy({ analysisProfile: 'candidate', analysisReplica: 'a' }), { writable: true, replica: 'a' });
  assert.deepEqual(analysisPolicy({ analysisProfile: 'compatibility', analysisReplica: 'r' }), { writable: false, replica: 'r' });
  assert.equal(analysisPolicy({ analysisProfile: 'other' }), null);
  assert.equal(analysisRunStatus({ status: 'done' }), 'done');
  assert.equal(analysisRunStatus({ state: 'abandoned' }), 'abandoned');
  assert.equal(analysisRunStatus({ state: 'running' }), 'recovering');
  assert.equal(analysisRunStatus({ status: 'revoked' }), 'revoked');
  assert.equal(analysisRunStatus({ state: 'disconnected' }), 'abandoned');
  assert.equal(analysisRunStatus({ state: 'lost' }), 'lost');
  assert.equal(analysisRunStatus({ state: 'local_fallback' }), 'local_fallback');
  assert.equal(analysisRunStatus({ state: 'succeeded' }), 'done');
  assert.equal(analysisRunStatus({ status: 'other' }), null);
});

test('opt-in Windows tiered routes qualify run status, cancellation and reports by tier', async t => {
  const prefix = '/api/windows/analysis';
  const coverage = { sources: [] };
  const turn = { round: 1, seq: 1, tool: 'event_detail', args: { id: 3 }, resultHead: '合成事件', protocol: 'native' };
  const tier2Report = { ...report, mode: 'tier2', coverage, turns: [turn] };
  const request = { runId, batchId, platformId: 'controlled', mode: 'tier2', leads: '合成线索' };
  const paths = [];
  const build = (module, analysisTiered) => createPilotApi(() => ({ token: 'fixture-only' }), () => {}, () => {},
    { module, analysisFlag: true, analysisTiered });
  t.mock.method(globalThis, 'fetch', async (path, params) => {
    paths.push([path, params.method]);
    assert.equal(params.headers.Authorization, 'Bearer fixture-only');
    if (params.method === 'DELETE') return new Response(null, { status: 204 });
    if (params.method === 'POST') {
      assert.deepEqual(JSON.parse(params.body), request);
      const frames = `event: turn\ndata: ${JSON.stringify(turn)}\n\nevent: done\ndata: ${JSON.stringify(tier2Report)}\n\n`;
      return new Response(frames, { headers: { 'Content-Type': 'text/event-stream' } });
    }
    return Response.json(path.includes('/coverage') ? coverage : tier2Report);
  });
  await assert.rejects(build('windows', false).analysisHistory(batchId, 'tier2'));
  await assert.rejects(build('linux', true).analysisHistory(batchId, 'tier1'));
  const api = build('windows', true);
  await assert.rejects(api.startAnalysis({ ...request, leads: 'a'.repeat(1001) }, {}));
  await assert.rejects(api.startAnalysis({ ...request, leads: '\u0000' }, {}));
  await assert.rejects(api.analysisHistory(batchId, 'agent'));
  const frames = [];
  assert.deepEqual(await api.startAnalysis(request, { onReady: () => {}, onDelta: () => {},
    onEvent: (event, value) => frames.push([event, value]) }), { status: 'done', report: tier2Report });
  assert.deepEqual(frames, [["turn", turn], ["done", tier2Report]]);
  await api.stopAnalysis(batchId, runId, undefined, 'tier2');
  await api.analysisStatus(batchId, runId, undefined, 'tier2');
  assert.deepEqual(await api.analysisCoverage(batchId, undefined, 'tier1'), coverage);
  assert.deepEqual(await api.analysisReport(batchId, runId, 'tier2'), tier2Report);
  assert.deepEqual(paths, [
    [`${prefix}/runs`, 'POST'],
    [`${prefix}/runs/${runId}?batchId=${batchId}&mode=tier2`, 'DELETE'],
    [`${prefix}/runs/${runId}?batchId=${batchId}&mode=tier2`, 'GET'],
    [`${prefix}/coverage?batchId=${batchId}&mode=tier1`, 'GET'],
    [`${prefix}/history/${runId}?batchId=${batchId}&mode=tier2`, 'GET'],
  ]);
});
