export function validateModelUrl(value) {
  if (typeof value !== "string" || value.length > 2048 || /[\u0000-\u001f\s]/.test(value)) return false;
  if (!value.trim()) return true;
  try {
    const url = new URL(value);
    const path = url.pathname.replace(/\/+$/, "");
    return ["http:", "https:"].includes(url.protocol) && Boolean(url.hostname) && !url.username && !url.password
      && !url.search && !url.hash && (path === "" || path === "/v1" || path === "/v1/chat/completions");
  } catch {
    return false;
  }
}

export function validateMatcher(value) {
  if (typeof value !== "string" || !value.trim() || value.length > 65536) return { valid: false, error: "matcher 不能为空" };
  try {
    const matcher = JSON.parse(value);
    if (!matcher || Array.isArray(matcher) || typeof matcher !== "object") return { valid: false, error: "matcher 必须是对象" };
    if (matcher.threshold && (!matcher.threshold.ref || !(matcher.threshold.count >= 1))) {
      return { valid: false, error: "threshold 需要 ref 且 count ≥ 1" };
    }
    if (matcher.sequence && (!Array.isArray(matcher.sequence) || matcher.sequence.length < 2)) {
      return { valid: false, error: "sequence 至少需要两个环节" };
    }
    return { valid: true, matcher };
  } catch {
    return { valid: false, error: "matcher 不是有效 JSON" };
  }
}

export function validateRulePackage(value) {
  if (!value || value.format !== "tracelens-rules" || value.version !== 1) return false;
  const trace = Array.isArray(value.trace) ? value.trace : value.trace?.data;
  return Array.isArray(trace) && trace.length <= 512 && Array.isArray(value.middleware?.rules)
    && value.middleware.rules.length <= 512;
}

export function newSecretValues(values) {
  return { apiKey: values.apiKey || "", clearKey: values.clearKey === true };
}
