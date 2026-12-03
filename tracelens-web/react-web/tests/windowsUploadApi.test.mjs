import assert from 'node:assert/strict';
import test from 'node:test';
import { createPilotApi, watchUpload } from '../src/api.js';

const session = { token: 'token', refreshToken: 'refresh', role: 'responder' };

test('Windows upload uses multipart and preserves its idempotency key after an uncertain response', async (t) => {
  const attempts = [];
  class UploadRequest extends EventTarget {
    headers = {};
    upload = new EventTarget();
    open(method, path) { this.method = method; this.path = path; }
    setRequestHeader(key, value) { this.headers[key] = value; }
    send(body) {
      attempts.push({ method: this.method, path: this.path, headers: this.headers, body });
      if (attempts.length === 1) this.dispatchEvent(new Event('error'));
      else {
        this.status = 202;
        this.responseText = JSON.stringify({ taskId: 'task-123' });
        this.dispatchEvent(new Event('load'));
      }
      this.dispatchEvent(new Event('loadend'));
    }
  }
  const oldXhr = globalThis.XMLHttpRequest;
  globalThis.XMLHttpRequest = UploadRequest;
  t.after(() => { globalThis.XMLHttpRequest = oldXhr; });
  const api = createPilotApi(() => session, () => {}, () => {}, { uploads: true });
  const signal = new AbortController().signal;
  const upload = (module) => api.upload(module, new File(['fixture'], 'windows.zip'), () => {}, signal, 'same-logical-key');

  await assert.rejects(upload('linux'));
  await assert.rejects(upload('windows'), { status: 0 });
  assert.equal(await upload('windows'), 'task-123');
  assert.equal(attempts.length, 2);
  for (const request of attempts) {
    assert.equal(request.method, 'POST');
    assert.equal(request.path, '/api/batches');
    assert.deepEqual(request.headers, { Authorization: 'Bearer token', 'Idempotency-Key': 'same-logical-key' });
    assert.equal(request.body.get('module'), 'windows');
    assert.equal(request.body.get('file').name, 'windows.zip');
  }
  assert.equal(createPilotApi(() => session, () => {}, () => {}).upload, undefined);
});

test('task stream uses bearer auth and recovers terminal state from the snapshot after disconnection', async (t) => {
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (path, init) => {
    calls.push(path);
    assert.equal(init.headers.Authorization, 'Bearer token');
    assert.equal(init.method, 'GET');
    if (path.endsWith('/events')) {
      assert.equal(init.headers.Accept, 'text/event-stream');
      const bytes = new TextEncoder().encode(': heartbeat\r\n\r\nevent: task\r\ndata: {"status":"running","progress":35,"message":"解析中"}\r\n\r\n');
      return new Response(new ReadableStream({ start(controller) {
        for (const byte of bytes) controller.enqueue(Uint8Array.of(byte));
        controller.close();
      }}), { headers: { 'Content-Type': 'text/event-stream' } });
    }
    return Response.json(calls.length === 1 ? { status: 'pending', progress: 0 }
      : { status: 'done', progress: 100, result: { id: 'batch-123' } });
  });
  const api = createPilotApi(() => session, () => {}, () => {}, { uploads: true });
  const updates = [];
  const result = await watchUpload(api, 'task-123', (status) => updates.push(status), new AbortController().signal);
  assert.equal(result.result.id, 'batch-123');
  assert.deepEqual(calls, ['/api/tasks/task-123', '/api/tasks/task-123/events', '/api/tasks/task-123']);
  assert.deepEqual(updates.map(({ status }) => status), ['pending', 'running', 'reconnecting', 'done']);
  assert.equal(updates[1].message, '解析中');
  assert.equal(updates[2].progress, 35);
});

test('a denied task stream stops without opening another stream or polling the snapshot', async (t) => {
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (path) => {
    calls.push(path);
    return path.endsWith('/events') ? Response.json({ message: 'not found' }, { status: 404 })
      : Response.json({ status: 'pending' });
  });
  const api = createPilotApi(() => session, () => {}, () => {}, { uploads: true });
  await assert.rejects(watchUpload(api, 'other-task', () => {}, new AbortController().signal), { status: 404 });
  assert.deepEqual(calls, ['/api/tasks/other-task', '/api/tasks/other-task/events']);
});
