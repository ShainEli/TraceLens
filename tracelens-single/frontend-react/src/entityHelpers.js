// 实体档案纯函数工具（TLSC-04）：类型归一化与 24 小时活动分布聚合。

export function normalizeEntityKind(kind) {
  if (kind === 'account') return 'user';
  return kind === 'ip' || kind === 'user' || kind === 'host' ? kind : 'ip';
}

/**
 * 将后端返回的 Unix 整点时间戳小时桶 [{ hour: unixSec, count }] 按本地时区聚合为 0~23 时。
 * 忽略 hour <= 0 的无时间戳桶，防止无时间事件被误画成「0 时」。
 */
export function aggregateHours24(histogram, hourOf = (ts) => new Date(ts * 1000).getHours()) {
  const counts = new Array(24).fill(0);
  let datedTotal = 0;
  for (const item of Array.isArray(histogram) ? histogram : []) {
    const ts = Number(item?.hour);
    const count = Number(item?.count);
    if (!Number.isFinite(ts) || ts <= 0 || !Number.isFinite(count) || count <= 0) continue;
    const h = hourOf(ts);
    if (Number.isInteger(h) && h >= 0 && h < 24) {
      counts[h] += count;
      datedTotal += count;
    }
  }
  const buckets = counts.map((count, hour) => ({ hour, count }));
  const maxCount = Math.max(1, ...counts);
  return { buckets, maxCount, datedTotal };
}
