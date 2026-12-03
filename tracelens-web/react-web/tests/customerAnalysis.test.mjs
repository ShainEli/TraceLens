import assert from 'node:assert/strict';
import test from 'node:test';
import { createPilotApi } from '../src/api.js';
import { customerHistoryRow, customerAnalysisId, customerAnalysisMode, customerAnalysisPolicy } from '../src/customerAnalysis.js';

const runId = 'a2c56d71-9e61-41af-8663-94d6ad007d1a';
const routes = '/api/customer/analysis';
const customerId = 61;
const coverage = { sources: [
  { module: 'windows', batchId: 'host-a', status: 'available', totalRows: 3, sampledRows: 3, maxRows: 100, storage: 'pg', truncated: false },
] };
const fusionReport = {
  id: runId, markdown: '受控多主机融合结论', createdAt: '2026-11-23T01:00:00Z',
  mode: 'fusion', sessionRound: 3, coverage,
};
const turn = { round: 1, seq: 1, tool: 'windows_events', args: { batchId: 'host-a' }, resultHead: '合成事件', protocol: 'native' };
const agentReport = { ...fusionReport, mode: 'agent', sessionRound: 4, turns: [turn] };
const config = { defaultPlatformId: 'controlled', platforms: [] };

function build(module = 'customer', customerAnalysis = true) {
  return createPilotApi(() => ({ token: 'fixture-only' }), () => {}, () => {}, { module, customerAnalysisFlag: customerAnalysis });
}

test('customer analysis routes stay authenticated and scoped by customer and mode', async t => {
  const calls = [];
  const frames = [
    `event: delta\ndata: {"text":"前段"}\n\nevent: done\ndata: ${JSON.stringify(fusionReport)}\n\n`,
    `event: turn\ndata: ${JSON.stringify(turn)}\n\nevent: delta\ndata: {"text":"后段"}\n\nevent: done\ndata: ${JSON.stringify(agentReport)}\n\n`,
  ];
  t.mock.method(globalThis, 'fetch', async (path, options) => {
    calls.push([path, options]);
    if (path === '/api/healthz') return Response.json({ customerAnalysis: true, analysisProfile: 'candidate', analysisReplica: 'a' });
    if (path === `${routes}/runs`) return new Response(frames.shift(), { headers: {
      'Content-Type': 'text/event-stream',
      'X-TraceLens-Analysis-Replica': 'a',
      'X-TraceLens-Analysis-Profile': 'candidate',
    } });
    if (options.method === 'DELETE') return new Response(null, { status: 204, headers: {
      'X-TraceLens-Analysis-Replica': 'b', 'X-TraceLens-Analysis-Profile': 'candidate',
    } });
    if (path === `${routes}/history/${runId}?customerId=${customerId}&mode=agent`) return Response.json(agentReport);
    if (path === `${routes}/history?customerId=${customerId}&mode=agent`) return Response.json({ items: [agentReport] });
    if (path === `${routes}/session?customerId=${customerId}`) return Response.json({
      sessionRound: 4, members: [{ module: 'windows', batchId: 'host-a' }], mode: 'agent', llmError: false, conclusion: '上次会话结论',
    });
    if (path === `${routes}/customers`) return Response.json({ customers: [{ id: customerId, name: '合成客户' }] });
    if (path === `${routes}/models`) return Response.json({ platforms: [], defaultPlatformId: 'controlled' });
    if (path === `${routes}/config`) return Response.json(config);
    return Response.json({ status: 'cancelled' });
  });

  const api = build();
  const fusionRequest = { runId, customerId, platformId: 'controlled', mode: 'fusion', leads: '合成线索' };
  const agentRequest = { ...fusionRequest, mode: 'agent' };
  const deltas = [];
  const ready = [];
  const fusionEvents = [];
  const agentEvents = [];
  const handlers = sink => ({
    onReady: value => ready.push(value),
    onDelta: value => deltas.push(value),
    onEvent: (event, value) => sink.push([event, value]),
  });

  assert.deepEqual(customerAnalysisPolicy(await api.customerMode()), { writable: true, replica: 'a' });
  assert.deepEqual(await api.startCustomerAnalysis(fusionRequest, handlers(fusionEvents)),
    { status: 'done', report: fusionReport });
  assert.deepEqual(await api.startCustomerAnalysis(agentRequest, handlers(agentEvents)),
    { status: 'done', report: agentReport });
  assert.deepEqual(deltas, ['前段', '后段']);
  assert.deepEqual(fusionEvents, [['delta', { text: '前段' }], ['done', fusionReport]]);
  assert.deepEqual(agentEvents, [['turn', turn], ['delta', { text: '后段' }], ['done', agentReport]]);
  assert.deepEqual(ready, [
    { replica: 'a', profile: 'candidate' },
    { replica: 'a', profile: 'candidate' },
  ]);
  assert.deepEqual(await api.stopCustomerAnalysis(customerId, runId, undefined, 'agent'), { replica: 'b', profile: 'candidate' });
  assert.deepEqual(await api.customerStatus(customerId, runId, undefined, 'agent'), { status: 'cancelled' });
  assert.deepEqual(await api.customerHistory(customerId, 'agent'), { items: [agentReport] });
  assert.deepEqual(await api.customerReport(customerId, runId, 'agent'), agentReport);
  const session = await api.customerSession(customerId);
  assert.equal(session.llmError, false);
  assert.deepEqual(await api.customerList(), { customers: [{ id: customerId, name: '合成客户' }] });
  assert.deepEqual(await api.customerModels(), { platforms: [], defaultPlatformId: 'controlled' });
  assert.deepEqual(await api.customerConfig(), config);
  await api.saveCustomerConfig(config);

  assert.deepEqual(calls.map(([path, options]) => [path, options.method]), [
    ['/api/healthz', 'GET'],
    [`${routes}/runs`, 'POST'],
    [`${routes}/runs`, 'POST'],
    [`${routes}/runs/${runId}?customerId=${customerId}&mode=agent`, 'DELETE'],
    [`${routes}/runs/${runId}?customerId=${customerId}&mode=agent`, 'GET'],
    [`${routes}/history?customerId=${customerId}&mode=agent`, 'GET'],
    [`${routes}/history/${runId}?customerId=${customerId}&mode=agent`, 'GET'],
    [`${routes}/session?customerId=${customerId}`, 'GET'],
    [`${routes}/customers`, 'GET'],
    [`${routes}/models`, 'GET'],
    [`${routes}/config`, 'GET'],
    [`${routes}/config`, 'PUT'],
  ]);
  for (const [, options] of calls.slice(1)) assert.equal(options.headers.Authorization, 'Bearer fixture-only');
  const [, submission] = calls[1];
  assert.equal(submission.headers.Accept, 'text/event-stream');
  assert.deepEqual(Object.keys(submission.headers).sort(), ['Accept', 'Authorization', 'Content-Type']);
  assert.deepEqual(JSON.parse(submission.body), fusionRequest);
  assert.deepEqual(JSON.parse(calls[2][1].body), agentRequest);
  assert.deepEqual(JSON.parse(calls.at(-1)[1].body), config);
});

test('customer fusion accepts a local fallback terminal while agent rejects it', async t => {
  const fallback = 'event: local_fallback\ndata: {"markdown":"本地证据摘要"}\n\n';
  const frames = [
    fallback,
    fallback,
    `event: done\ndata: ${JSON.stringify({ ...fusionReport, mode: 'agent' })}\n\n`,
    `event: done\ndata: ${JSON.stringify({ ...fusionReport, coverage: null })}\n\n`,
  ];
  t.mock.method(globalThis, 'fetch', async path => {
    assert.equal(path, `${routes}/runs`);
    return new Response(frames.shift(), { headers: { 'Content-Type': 'text/event-stream' } });
  });
  const api = build();
  const request = { runId, customerId, platformId: 'controlled', mode: 'fusion' };
  const handlers = { onReady: () => {}, onDelta: () => assert.fail('unexpected protected delta') };
  assert.deepEqual(await api.startCustomerAnalysis(request, handlers),
    { status: 'local_fallback', markdown: '本地证据摘要' });
  await assert.rejects(api.startCustomerAnalysis({ ...request, mode: 'agent' }, handlers),
    { message: '智能体调查服务返回了无效终态', terminal: true });
  await assert.rejects(api.startCustomerAnalysis({ ...request, mode: 'agent' }, handlers),
    { message: '服务未返回有效的多主机研判记录', terminal: true });
  await assert.rejects(api.startCustomerAnalysis(request, handlers),
    { message: '服务未返回有效的多主机研判记录', terminal: true });
});

test('customer requests reject invalid ids, modes and leads before any network call', async t => {
  const calls = [];
  t.mock.method(globalThis, 'fetch', async path => {
    calls.push(path);
    return Response.json({});
  });
  const api = build();
  const request = { runId, customerId, platformId: 'controlled', mode: 'agent', leads: '合成线索' };
  const handlers = { onReady: () => {}, onDelta: () => {} };
  for (const customerId of [0, -1, 1.5, '61', Number.MAX_SAFE_INTEGER + 2]) {
    await assert.rejects(api.startCustomerAnalysis({ ...request, customerId }, handlers), { message: '无效的研判请求' });
    await assert.rejects(api.customerHistory(customerId, 'agent'), { message: '无效的客户编号' });
    await assert.rejects(api.customerSession(customerId), { message: '无效的客户编号' });
  }
  for (const badRunId of ['run-1', '../other', 'a2c56d71-9e61-41af-8663-94d6ad007d1', '']) {
    await assert.rejects(api.startCustomerAnalysis({ ...request, runId: badRunId }, handlers), { message: '无效的研判请求' });
    await assert.rejects(api.customerReport(customerId, badRunId, 'agent'), { message: '无效的研判编号或模式' });
    await assert.rejects(api.stopCustomerAnalysis(customerId, badRunId, undefined, 'agent'), { message: '无效的研判编号或模式' });
  }
  for (const mode of ['single', 'tier1', '', undefined]) {
    await assert.rejects(api.startCustomerAnalysis({ ...request, mode }, handlers), { message: '无效的研判请求' });
    await assert.rejects(api.customerHistory(customerId, mode), { message: '试点暂未开放此研判模式' });
    await assert.rejects(api.customerStatus(customerId, runId, undefined, mode), { message: '无效的研判编号或模式' });
  }
  for (const leads of ['a'.repeat(1001), '合成\u0000线索', 61, ['合成线索']]) {
    await assert.rejects(api.startCustomerAnalysis({ ...request, leads }, handlers),
      { message: '研判线索格式无效或超过 1000 个字符' });
  }
  assert.equal(calls.length, 0);
});

test('customer analysis surface needs the customer module and the pilot opt-in', () => {
  const disabled = build('customer', false);
  for (const method of ['startCustomerAnalysis', 'stopCustomerAnalysis', 'customerStatus', 'customerHistory',
    'customerReport', 'customerSession', 'customerMode', 'customerList']) {
    assert.equal(disabled[method], undefined, `${method} must stay hidden without the opt-in`);
  }
  const wrongModule = build('windows', true);
  assert.equal(wrongModule.startCustomerAnalysis, undefined);
  assert.equal(wrongModule.customerSession, undefined);
  const enabled = build();
  assert.equal(typeof enabled.startCustomerAnalysis, 'function');
  assert.equal(typeof enabled.customerSession, 'function');
});

test('an expired customer token refreshes and resubmits the same run id and body', async t => {
  const sent = [];
  let session = { token: 'old', refreshToken: 'fixed-refresh', role: 'responder' };
  t.mock.method(globalThis, 'fetch', async (path, request) => {
    if (path === '/api/auth/refresh') return Response.json({ accessToken: 'fresh' });
    const body = JSON.parse(request.body);
    sent.push({ path, auth: request.headers.Authorization, body, headers: Object.keys(request.headers).sort() });
    return request.headers.Authorization === 'Bearer old' ? new Response(null, { status: 401 })
      : new Response(`event: done\ndata: ${JSON.stringify(fusionReport)}\n\n`,
        { headers: { 'Content-Type': 'text/event-stream' } });
  });
  const api = createPilotApi(() => session, next => { session = next; }, () => assert.fail('session expired'),
    { module: 'customer', customerAnalysisFlag: true });
  const request = { runId, customerId, platformId: 'controlled', mode: 'fusion', leads: '合成线索' };
  const outcome = await api.startCustomerAnalysis(request, { onReady: () => {}, onDelta: () => {} });
  assert.deepEqual(outcome, { status: 'done', report: fusionReport });
  assert.equal(session.token, 'fresh');
  assert.equal(sent.length, 2);
  assert.deepEqual(sent.map(({ path }) => path), [`${routes}/runs`, `${routes}/runs`]);
  assert.deepEqual(sent.map(({ auth }) => auth), ['Bearer old', 'Bearer fresh']);
  assert.deepEqual(sent[0].body, request);
  assert.deepEqual(sent[1].body, sent[0].body);
  assert.equal(sent[1].body.runId, runId);
  for (const { headers } of sent) assert.deepEqual(headers, ['Accept', 'Authorization', 'Content-Type']);
});

test('customer history rows mark revoked entries as non-openable metadata', () => {
  assert.deepEqual(customerHistoryRow({ id: 'visible', readable: true }), { openable: true, revokedLabel: null });
  assert.deepEqual(customerHistoryRow({ id: 'revoked', readable: false, revokedReason: 'members_changed' }),
    { openable: false, revokedLabel: '成员已变更' });
  // Legacy payloads without the flag keep opening; any unreadable row must not.
  assert.equal(customerHistoryRow({ id: 'legacy' }).openable, true);
  assert.equal(customerHistoryRow({ id: 'silent', readable: false }).openable, false);
  assert.equal(customerHistoryRow(null).openable, false);
});

test('customer mode, id and policy helpers accept only confirmed pilot values', () => {
  assert.equal(customerAnalysisMode('fusion'), true);
  assert.equal(customerAnalysisMode('agent'), true);
  for (const mode of ['single', 'tier1', 'tier2', '', undefined, null]) assert.equal(customerAnalysisMode(mode), false);
  assert.equal(customerAnalysisId(61), true);
  for (const value of [0, -1, 1.5, '61', null, undefined, Number.NaN, Number.POSITIVE_INFINITY]) {
    assert.equal(customerAnalysisId(value), false);
  }
  assert.deepEqual(customerAnalysisPolicy({ customerAnalysis: true, analysisProfile: 'candidate', analysisReplica: 'a' }),
    { writable: true, replica: 'a' });
  assert.deepEqual(customerAnalysisPolicy({ customerAnalysis: true, analysisProfile: 'compatibility', analysisReplica: 'b' }),
    { writable: false, replica: 'b' });
  assert.equal(customerAnalysisPolicy({ customerAnalysis: false, analysisProfile: 'candidate' }), null);
  assert.equal(customerAnalysisPolicy({ analysisProfile: 'candidate' }), null);
  assert.equal(customerAnalysisPolicy({ customerAnalysis: true, analysisProfile: 'other' }), null);
});