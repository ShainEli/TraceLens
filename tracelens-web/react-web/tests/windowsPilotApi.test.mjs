import assert from 'node:assert/strict';
import test from 'node:test';
import { createPilotApi } from '../src/api.js';

test('Windows pilot retries concurrent expired reads with one refresh and keeps permission denials', async (t) => {
  let session = { token: 'old', refreshToken: 'refresh', role: 'viewer' };
  let refreshes = 0;
  let expired = 0;
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (path, init) => {
    calls.push(path);
    if (path === '/api/auth/refresh') {
      refreshes += 1;
      assert.deepEqual(JSON.parse(init.body), { refresh_token: 'refresh' });
      return Response.json({ accessToken: 'new' });
    }
    if (init.headers.Authorization === 'Bearer old') return Response.json({}, { status: 401 });
    assert.equal(init.headers.Authorization, 'Bearer new');
    if (path.endsWith('event_detail')) return Response.json({ message: 'forbidden' }, { status: 403 });
    return Response.json([]);
  });
  const api = createPilotApi(() => session, (next) => { session = next; }, () => { expired += 1; });

  assert.deepEqual(await Promise.all([
    api.command('windows_get_file_list', {}),
    api.command('windows_get_log', { group: true }),
  ]), [[], []]);
  assert.equal(session.token, 'new');
  assert.equal(refreshes, 1);
  await api.command('windows_fuzzy_search', {});
  await assert.rejects(api.command('windows_get_event_detail', {}), { status: 403 });
  await assert.rejects(api.command('windows_delete_batch', {}));
  assert.equal(calls.some((path) => path.endsWith('delete_batch')), false);
  assert.equal(expired, 0);
  assert.equal(refreshes, 1);
});

test('Windows pilot expires an invalid refresh but preserves a session on a temporary failure', async (t) => {
  const session = { token: 'old', refreshToken: 'refresh', role: 'responder' };
  let expired = 0;
  let refreshStatus = 503;
  t.mock.method(globalThis, 'fetch', async (path) => Response.json({}, {
    status: path === '/api/auth/refresh' ? refreshStatus : 401,
  }));
  const api = createPilotApi(() => session, () => assert.fail('unexpected token update'), () => { expired += 1; });

  await assert.rejects(api.command('windows_get_file_list', {}), { status: 503 });
  assert.equal(expired, 0);
  refreshStatus = 401;
  await assert.rejects(api.command('windows_get_file_list', {}), { status: 401 });
  assert.equal(expired, 1);
});
