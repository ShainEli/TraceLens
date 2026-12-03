import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const source = readFileSync(new URL('../src/events.jsx', import.meta.url), 'utf8');
const structuredForm = source.slice(source.indexOf('function StructuredForm'), source.indexOf('const errorKinds'));

test('StructuredForm wires the shared form instance into both module branches', () => {
  assert.equal((structuredForm.match(/form=\{form\}/g) ?? []).length, 2);
});
