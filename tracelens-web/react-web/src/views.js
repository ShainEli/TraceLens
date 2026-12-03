// 调查视图（前端）：视图即「路径 + 查询串」的分享链接，加名称/备注/归属。
// 纯函数部分可单测；打开视图时权限仍由服务端逐次校验，前端只负责导航。

const META_PARAMS = ["view", "next", "expired"];

// 捕获当前现场为视图目标。现场已同步到地址栏；去掉导航元参数（view/next/expired）。
export function captureTarget(loc = globalThis.location) {
  const params = new URLSearchParams(loc.search);
  for (const key of META_PARAMS) params.delete(key);
  let path = loc.pathname;
  if (!path.endsWith("/")) path += "/";
  return { path, query: params.toString() };
}

// 视图的完整导航目标（打开视图即跳到此处）。
export function viewTargetHref(view) {
  if (!view || typeof view.path !== "string") return null;
  return view.path + (view.query ? "?" + view.query : "");
}

// 视图短链：?view=<编号>，落地后由解析器取回完整目标再跳转。
export function viewShortLink(view) {
  if (!view || typeof view.path !== "string" || view.id == null) return null;
  return view.path + "?view=" + view.id;
}

// 从地址栏参数取视图编号（仅接受正整数）。
export function viewIdFromParams(params) {
  const raw = params.get("view");
  return raw && /^[1-9]\d{0,11}$/.test(raw) ? raw : null;
}

// 视图归属展示：私有 / 客户编号。
export function ownershipLabel(view) {
  return view && view.customerId != null ? "客户 " + view.customerId : "仅本人";
}
