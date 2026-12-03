import assert from 'node:assert/strict';
import test from 'node:test';
import { selectedBucketRange } from '../src/middlewareTrend.js';

const series = [{ t: 3600 }, { t: 7200 }, { t: 14400 }];

test('middleware bucket selection uses inclusive unix seconds, including across missing buckets', () => {
  assert.deepEqual(selectedBucketRange(series, 3600, [1]), { timeStart: 7200, timeEnd: 10799 });
  assert.deepEqual(selectedBucketRange(series, 3600, [2, 0, 2]), { timeStart: 3600, timeEnd: 17999 });
  assert.deepEqual(selectedBucketRange([{ t: 86400 }], 86400, [0]), { timeStart: 86400, timeEnd: 172799 });
});

test('empty and malformed chart selections cannot create a filter', () => {
  assert.equal(selectedBucketRange(series, 3600, []), null);
  assert.equal(selectedBucketRange(series, 3600, [-1, 5, 0.5]), null);
  assert.equal(selectedBucketRange(series, 0, [0]), null);
  assert.equal(selectedBucketRange([{ t: Number.MAX_SAFE_INTEGER }], 3600, [0]), null);
});
