import assert from 'node:assert/strict';
import test from 'node:test';
import { searchSampleTimeLabel } from '../src/cross.js';
import { aggregateHours24, normalizeEntityKind } from '../src/entityHelpers.js';
import { normalizeEventQuery } from '../src/investigationState.js';

test('TLSC-04: normalizeEntityKind maps legacy account to user and falls back to ip', () => {
  assert.equal(normalizeEntityKind('account'), 'user');
  assert.equal(normalizeEntityKind('user'), 'user');
  assert.equal(normalizeEntityKind('ip'), 'ip');
  assert.equal(normalizeEntityKind('host'), 'host');
  assert.equal(normalizeEntityKind('unknown'), 'ip');
});

test('TLSC-04: aggregateHours24 ignores hour<=0 and folds unix hour buckets into 0..23', () => {
  const day1H8 = 1760000400; // 任意有效 unix 整点
  const day2H8 = day1H8 + 86400;
  const day1H14 = day1H8 + 6 * 3600;
  // 注入确定性 hourOf 避免 CI 时区差异
  const hourOf = (ts) => Math.floor((ts % 86400) / 3600);
  const res = aggregateHours24([
    { hour: 0, count: 99 },
    { hour: -3600, count: 5 },
    { hour: day1H8, count: 3 },
    { hour: day2H8, count: 4 },
    { hour: day1H14, count: 2 },
  ], hourOf);
  assert.equal(res.buckets.length, 24);
  assert.equal(res.datedTotal, 9);
  assert.equal(res.maxCount, 7);
  assert.equal(res.buckets[hourOf(day1H8)].count, 7);
  assert.equal(res.buckets[hourOf(day1H14)].count, 2);
  // hour=0 桶不得混入 0 时
  assert.equal(res.buckets[0].count, 0);
});

test('TLSC-03: normalizeEventQuery preserves valid timeMode and strips default/invalid values', () => {
  const winUndated = normalizeEventQuery({ filters: { timeMode: 'undated', ip: '1.2.3.4' } }, 'windows');
  assert.equal(winUndated.filters.timeMode, 'undated');
  const winInclude = normalizeEventQuery({ filters: { timeMode: 'include_undated' } }, 'linux');
  assert.equal(winInclude.filters.timeMode, 'include_undated');
  const winAll = normalizeEventQuery({ filters: { timeMode: 'all' } }, 'database');
  assert.equal(winAll.filters.timeMode, undefined);
  const mw = normalizeEventQuery({ filters: { timeMode: 'undated' } }, 'middleware');
  assert.equal(mw.filters.timeMode, undefined);
});

test('TLSC-05: searchSampleTimeLabel renders formatted time for positive unix seconds and 未知时间 for undated', () => {
  assert.equal(searchSampleTimeLabel(1700000000, () => '2023-11-15 06:13:20'), '2023-11-15 06:13:20');
  assert.equal(searchSampleTimeLabel(0, () => '—'), '未知时间');
  assert.equal(searchSampleTimeLabel(-1, () => '—'), '未知时间');
  assert.equal(searchSampleTimeLabel(null, () => '—'), '未知时间');
  assert.equal(searchSampleTimeLabel(undefined, () => '—'), '未知时间');
});
