export function selectedBucketRange(series, bucketSec, indices) {
  if (!Number.isSafeInteger(bucketSec) || bucketSec <= 0) return null;
  let timeStart = Infinity;
  let last = -Infinity;
  for (const index of indices) {
    const time = series[index]?.t;
    if (!Number.isSafeInteger(index) || !Number.isSafeInteger(time)) continue;
    timeStart = Math.min(timeStart, time);
    last = Math.max(last, time);
  }
  const timeEnd = last + (bucketSec - 1);
  return Number.isSafeInteger(timeEnd) ? { timeStart, timeEnd } : null;
}
