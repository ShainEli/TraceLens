import assert from 'node:assert/strict';
import test from 'node:test';
import { createPilotApi } from '../src/api.js';

test('Linux pilot authorizes only Linux reads and a Linux multipart upload', async (t) => {
  const requests = [];
  t.mock.method(globalThis, 'fetch', async (path) => {
    requests.push(path);
    return Response.json([]);
  });
  class UploadRequest extends EventTarget {
    upload = new EventTarget();
    open(method, path) { requests.push(path); }
    setRequestHeader(name, value) {
      if (name === 'Idempotency-Key') assert.equal(value, 'logical-linux-key');
    }
    send(body) {
      assert.equal(body.get('module'), 'linux');
      assert.equal(body.get('file').name, 'fixture.linux');
      this.status = 202;
      this.responseText = '{"taskId":"linux-task"}';
      this.dispatchEvent(new Event('load'));
      this.dispatchEvent(new Event('loadend'));
    }
  }
  const oldXhr = globalThis.XMLHttpRequest;
  globalThis.XMLHttpRequest = UploadRequest;
  t.after(() => { globalThis.XMLHttpRequest = oldXhr; });
  const api = createPilotApi(() => ({ token: 'local-fixture' }), () => {}, () => {}, { module: 'linux', uploads: true });

  await api.command('linux_get_file_list', {});
  await api.command('linux_get_log', { group: true });
  await api.command('linux_fuzzy_search', { q: 'fixture' });
  await assert.rejects(api.command('linux_get_event_detail', {}));
  await assert.rejects(api.command('windows_get_log', {}));
  const signal = new AbortController().signal;
  const file = new File(['fixture'], 'fixture.linux');
  await assert.rejects(api.upload('windows', file, () => {}, signal, 'logical-linux-key'));
  assert.equal(await api.upload('linux', file, () => {}, signal, 'logical-linux-key'), 'linux-task');
  assert.deepEqual(requests, ['/api/cmd/linux_get_file_list', '/api/cmd/linux_get_log', '/api/cmd/linux_fuzzy_search', '/api/batches']);
});
