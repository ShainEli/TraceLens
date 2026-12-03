export const comparisonStatus = new Map([
  ["ready", "可用"], ["empty", "已采集，无记录"], ["unavailable", "未采集"],
  ["missing", "文件缺失"], ["corrupt", "文件损坏"],
]);

export function comparableCategory({ statusA, statusB }) {
  return [statusA, statusB].every(status => status === "ready" || status === "empty");
}
