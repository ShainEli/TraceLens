import assert from 'node:assert/strict';
import test from 'node:test';
import { createPilotApi } from '../src/api.js';

test('Workbench exposes only each module’s inspection reads and sends scoped evidence records', async (t) => {
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (path, request) => {
    calls.push([path, JSON.parse(request.body)]);
    return Response.json({ available: false });
  });
  const build = (module, inspection) => createPilotApi(() => ({ token: 'fixture' }), () => {}, () => {}, { module, inspection });
  const win = build('windows', true);
  const linux = build('linux', true);
  const file = 'fixture-batch';
  await win.command('windows_get_artifact', { file, kind: 'service' });
  await linux.command('linux_get_process_tree', { file });
  await win.command('evidence_get_reference', { module: 'windows', file, kind: 'event', id: 10 });
  await assert.rejects(linux.command('windows_host_summary', { file }));
  await assert.rejects(linux.command('linux_get_artifact', { file }));
  await assert.rejects(build('linux', false).command('linux_stats', { file }));
  await assert.rejects(build('windows', false).command('evidence_get_reference', { module: 'windows', file, kind: 'event', id: 10 }));
  assert.equal(win.upload, undefined);
  assert.equal(linux.taskEvents, undefined);
  assert.deepEqual(calls, [
    ['/api/cmd/windows_get_artifact', { file, kind: 'service' }],
    ['/api/cmd/linux_get_process_tree', { file }],
    ['/api/cmd/evidence_get_reference', { module: 'windows', file, kind: 'event', id: 10 }],
  ]);
});

test('middleware inspection can use the Workbench upload lifecycle while database stays read-only', async (t) => {
  t.mock.method(globalThis, 'fetch', async (path, request) => Response.json({ path, args: JSON.parse(request.body) }));
  const create = module => createPilotApi(() => ({ token: 'fixture' }), () => {}, () => {}, { module, uploads: true, inspection: true });
  const middleware = create('middleware');
  const database = create('database');
  const file = 'fixture-batch';
  assert.equal(typeof middleware.upload, 'function');
  assert.equal(database.upload, undefined);
  assert.equal((await middleware.command('middleware_sessions', { file, gapSec: 60 })).args.gapSec, 60);
  assert.equal((await middleware.command('middleware_list_rules', {})).path, '/api/cmd/middleware_list_rules');
  await middleware.command('evidence_get_reference', { file, module: 'middleware', kind: 'error', id: 1 });
  await database.command('database_stats', { file });
  await assert.rejects(database.command('middleware_save_rule', {}));
  await assert.rejects(middleware.command('evidence_get_reference', { file, module: 'database', kind: 'event', id: 1 }));
});

test('the unified instance exposes the upload lifecycle on all five modules', async (t) => {
  t.mock.method(globalThis, 'fetch', async (path, request) => Response.json({ path, args: request.body ? JSON.parse(request.body) : undefined }));
  const create = (module, unified) => createPilotApi(() => ({ token: 'fixture' }), () => {}, () => {},
    { module, uploads: true, inspection: true, unified });
  // 页面上的“导入日志”按钮在统一构建下五个模块都显示，上传函数必须一并存在，
  // 否则点击后报 api.upload is not a function。
  for (const module of ['windows', 'linux', 'middleware', 'database', 'edr']) {
    const api = create(module, true);
    assert.equal(typeof api.upload, 'function', module);
    assert.equal(typeof api.task, 'function', module);
    assert.equal(typeof api.taskEvents, 'function', module);
    assert.equal((await api.task('task-1')).path, '/api/tasks/task-1');
    // 上传只接受本模块的文件（在进入传输层之前就被拒绝）
    await assert.rejects(api.upload(module === 'linux' ? 'windows' : 'linux', {}, () => {}, new AbortController().signal, 'key'),
      /试点仅接受本模块/);
  }
  // 旧试点口径不变：检查类工作台仍只有中间件能上传
  for (const module of ['windows', 'linux', 'database', 'edr']) assert.equal(create(module, false).upload, undefined);
  assert.equal(typeof create('middleware', false).upload, 'function');
});

test('EDR Workbench reads derived data and resolves only a table-scoped source row', async (t) => {
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (path, request) => {
    calls.push([path, JSON.parse(request.body)]);
    return Response.json({ available: false, reason: 'unregistered' });
  });
  const build = inspection => createPilotApi(() => ({ token: 'fixture' }), () => {}, () => {}, { module: 'edr', uploads: true, inspection });
  const phase3 = build(true);
  const file = 'fixture-batch';
  const reference = { module: 'edr', file, kind: 'edr_row', table: 'processes', id: 10 };
  assert.equal(phase3.upload, undefined);
  await phase3.command('edr_dns_records', { file, page: 2, perPage: 25, q: '%_literal' });
  await phase3.command('edr_net_connections', { file });
  await phase3.command('edr_get_process_tree', { file });
  assert.deepEqual(await phase3.command('evidence_get_reference', reference), { available: false, reason: 'unregistered' });
  await assert.rejects(phase3.command('evidence_get_reference', { ...reference, table: '' }));
  await assert.rejects(phase3.command('evidence_get_reference', { ...reference, id: undefined }));
  await assert.rejects(phase3.command('evidence_get_reference', { ...reference, kind: 'event' }));
  await assert.rejects(build(false).command('edr_dns_records', { file }));
  assert.equal(calls.length, 4);
  assert.deepEqual(calls[3], ['/api/cmd/evidence_get_reference', reference]);
});
