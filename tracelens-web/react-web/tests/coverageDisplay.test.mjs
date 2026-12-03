import assert from 'node:assert/strict';
import test from 'node:test';
import { TRUNCATION_MARK, coverageFlags, coverageRows, isTruncated, storageText } from '../src/coverageDisplay.js';

const singleModule = {
  sources: [
    { module: 'windows', status: 'available', totalRows: 107213, sampledRows: 24, maxRows: 24 },
    { module: 'artifacts', status: 'available', totalRows: 376, sampledRows: 18, maxRows: 18, parts: [
      { module: 'process', status: 'available', totalRows: 361, sampledRows: 4, maxRows: 4 },
      { module: 'network', status: 'unavailable', totalRows: null, sampledRows: 0, maxRows: 4 },
    ] },
  ],
};

test('single-module coverage keeps module keys and exposes no member-only columns', () => {
  const rows = coverageRows(singleModule);
  assert.deepEqual(rows.map((row) => [row.key, row.nested]), [
    ['windows', false],
    ['artifacts', false],
    ['artifacts/process', true],
    ['artifacts/network', true],
  ]);
  assert.deepEqual(coverageFlags(rows), { storage: false, truncated: false });
});

test('same-module customer members get unique stable keys and keep their batch id', () => {
  const rows = coverageRows({ sources: [
    { module: 'windows', batchId: 'host-a', status: 'available', totalRows: 3, sampledRows: 3, maxRows: 100, storage: 'pg', truncated: false },
    { module: 'windows', batchId: 'host-b', status: 'available', totalRows: null, sampledRows: 100, maxRows: 100, storage: 'sqlite', truncated: true },
    { module: 'edr', batchId: 'host-c', status: 'unavailable', totalRows: null, sampledRows: 0, maxRows: 100, storage: null, truncated: false },
  ] });
  assert.deepEqual(rows.map((row) => row.key), ['windows/host-a', 'windows/host-b', 'edr/host-c']);
  assert.equal(new Set(rows.map((row) => row.key)).size, rows.length);
  assert.deepEqual(rows.map((row) => row.batchId), ['host-a', 'host-b', 'host-c']);
  assert.deepEqual(coverageFlags(rows), { storage: true, truncated: true });
});

test('nested parts under a batched member keep the parent batch in their key', () => {
  const rows = coverageRows({ sources: [
    { module: 'artifacts', batchId: 'host-a', status: 'available', parts: [{ module: 'process' }, { module: 'network' }] },
  ] });
  assert.deepEqual(rows.map((row) => row.key), ['artifacts/host-a', 'artifacts/host-a/process', 'artifacts/host-a/network']);
  assert.deepEqual(rows.map((row) => row.nested), [false, true, true]);
});

test('member storage and truncation are described without inventing values', () => {
  assert.equal(storageText('pg'), 'PG');
  assert.equal(storageText('sqlite'), 'SQLite');
  assert.equal(storageText(null), '—');
  assert.equal(storageText(undefined), '—');
  assert.equal(storageText('mixed'), '—');
  assert.equal(isTruncated({ truncated: true }), true);
  assert.equal(isTruncated({ truncated: false }), false);
  assert.equal(isTruncated({}), false);
  assert.equal(isTruncated(null), false);
  assert.equal(TRUNCATION_MARK, '已截断');
});