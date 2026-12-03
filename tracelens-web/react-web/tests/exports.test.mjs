import assert from 'node:assert/strict';
import test from 'node:test';
import { createPilotApi } from '../src/api.js';

const artifactId = '513ebf5a-93cc-429a-9049-ca3fa3ee2a09';
const modules = ['windows', 'linux', 'middleware', 'database', 'edr'];
const create = (module, inspection, exports) => createPilotApi(
  () => ({ token: 'fixture-token' }), () => {}, () => {}, { module, inspection, exports },
);

test('export profiles issue same-module creates and use protected byte streams and multipart restoration', async (t) => {
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (path, options) => {
    calls.push([path, options]);
    if (path === '/api/healthz') return Response.json({ exports: 'write' });
    if (path === '/api/exports/restore') return Response.json({ id: 'legacy-id', customerAssignment: 'unassigned' });
    if (path.startsWith('/api/exports/')) return new Response(new Uint8Array([0, 11, 255]));
    return Response.json({ artifactId });
  });
  for (const module of modules) {
    const api = create(module, true, true);
    const fields = { module, batchId: 'legacy-id', kind: 'excel', q: '保全', requestId: artifactId };
    assert.deepEqual(await api.exportMode(), { exports: 'write' });
    assert.deepEqual(await api.command('batch_export_create', fields), { artifactId });
    const response = await api.downloadExport(artifactId);
    assert.deepEqual([...new Uint8Array(await response.arrayBuffer())], [0, 11, 255]);
    const file = new File(['raw payload'], '批次包.zip', { type: 'application/zip' });
    assert.deepEqual(await api.restoreExport(file), { id: 'legacy-id', customerAssignment: 'unassigned' });
    await assert.rejects(api.downloadExport('../restore'));
    await assert.rejects(api.command('batch_export_create', { ...fields, module: module === 'edr' ? 'linux' : 'edr' }));
    await assert.rejects(api.command('batch_export_create', { ...fields, kind: 'other' }));
    await assert.rejects(create(module, true, false).command('batch_export_create', fields));
    assert.equal(create(module, false, true).restoreExport, undefined);
  }
  assert.equal(calls.length, modules.length * 4);
  for (const [index, module] of modules.entries()) {
    const [, [createPath, createRequest], [downloadPath, downloadRequest], [restorePath, restoreRequest]] =
      calls.slice(index * 4, (index + 1) * 4);
    assert.equal(createPath, '/api/cmd/batch_export_create');
    assert.equal(JSON.parse(createRequest.body).module, module);
    assert.equal(downloadPath, `/api/exports/${artifactId}`);
    assert.deepEqual(downloadRequest.headers, { Authorization: 'Bearer fixture-token' });
    assert.equal(downloadRequest.method, 'GET');
    assert.equal(restorePath, '/api/exports/restore');
    assert.equal(restoreRequest.method, 'POST');
    assert.equal(restoreRequest.headers['Content-Type'], undefined);
    assert.equal(restoreRequest.body.get('module'), module);
    assert.equal(restoreRequest.body.get('file').name, '批次包.zip');
    assert.equal(await restoreRequest.body.get('file').text(), 'raw payload');
  }
});
