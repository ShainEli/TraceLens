export const crossModuleLabels = Object.freeze({
  windows: "Windows",
  linux: "Linux",
  middleware: "中间件",
  database: "数据库日志",
  edr: "EDR",
});

export function crossFeatures(mode) {
  if (!["search", "timeline", "evidence"].includes(mode?.crossStage)
      || !["candidate", "compatibility"].includes(mode?.crossProfile)) return null;
  return {
    timeline: mode.crossStage !== "search",
    evidence: mode.crossStage === "evidence",
    compatibility: mode.crossProfile === "compatibility",
  };
}

function acceptableRowId(id) {
  return Number.isSafeInteger(id) ||
    typeof id === "string" && /^-?(?:0|[1-9]\d{0,18})$/.test(id);
}

export function validCrossReference(value) {
  return Boolean(value && Object.hasOwn(crossModuleLabels, value.module)
    && typeof value.batchId === "string" && /^[a-z\d-]{1,64}$/i.test(value.batchId)
    && typeof value.kind === "string" && /^[a-z\d_-]{1,32}$/i.test(value.kind)
    && acceptableRowId(value.id)
    && (value.table == null || (typeof value.table === "string" && value.table.trim()
      && value.table.length <= 512 && !/[\x00-\x1f\x7f]/.test(value.table))));
}

export function sameCrossReference(first, second) {
  return validCrossReference(first) && validCrossReference(second) && first.module === second.module
    && first.batchId === second.batchId && first.kind === second.kind && (first.table ?? null) === (second.table ?? null)
    && String(first.id) === String(second.id);
}

// Registered EVTX channels can contain a literal percent. The returned value is display text.
export function evidenceDisplayPath(value) {
  if (typeof value !== "string" || /[\x00-\x1f\x7f:]/.test(value)) return "";
  return value.split("/").every(part => part && part !== "." && part !== ".." && !part.includes("\\"))
    ? value : "";
}

// TLSC-05: 全局检索样例的时间前缀，无有效时间戳显式标注「未知时间」而非静默省略
export function searchSampleTimeLabel(time, formatTime) {
  if (typeof time === "number" && Number.isFinite(time) && time > 0) {
    const formatted = typeof formatTime === "function" ? formatTime(time) : String(time);
    if (formatted && formatted !== "—") return formatted;
  }
  return "未知时间";
}
