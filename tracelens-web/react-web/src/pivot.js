// Pivot 动作定义：右键菜单与行内可见操作共用同一份，保证两处入口行为一致。
import { WORKBENCH_MODULES, collabHref, kindOf, searchHref, timelineHref } from "./investigation.js";

/** 复制文本。非安全上下文（纯 HTTP 部署）下 navigator.clipboard 不可用，降级为 execCommand。 */
export async function copyText(text) {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // 落到下方的降级路径。
  }
  try {
    const area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.cssText = "position:fixed;top:0;left:0;opacity:0";
    document.body.appendChild(area);
    area.select();
    const copied = document.execCommand("copy");
    area.remove();
    return copied;
  } catch {
    return false;
  }
}

/**
 * kind: ip|user|host|domain|hash|text（user/host 依赖列语义，由调用方指定）。
 * onFilter/onSlice 由事件表注入；features 标明当前构建存在的目标页，缺失的目标不出现对应动作。
 */
export function pivotActions({ value, kind = kindOf(value), module, batch, anchor, onFilter, onSlice, features = {}, copy = copyText }) {
  const subject = typeof value === "string" ? value.trim() : "";
  if (!subject) return [];
  const actions = [];
  if (onFilter && kind !== "host") {
    actions.push({ key: "filter", label: "过滤本批次", run: () => onFilter(subject, kind) });
  }
  if (features.search) actions.push({ key: "search", label: "全局检索此值", href: searchHref({ q: subject }) });
  if (features.collaboration && ["ip", "user", "host"].includes(kind)) {
    actions.push({ key: "entity", label: "查看实体档案", href: collabHref({ tab: "entity", kind, value: subject }) });
  }
  if (features.collaboration && ["ip", "domain", "hash"].includes(kind)) {
    actions.push({ key: "ioc", label: "IOC 查询", href: collabHref({ tab: "ioc", ioc: subject }) });
  }
  if (features.collaboration && kind === "ip" && batch && WORKBENCH_MODULES.includes(module)) {
    actions.push({ key: "trace", label: "设为溯源锚点",
      href: collabHref({ tab: "trace", module, batch, anchor: anchor > 0 ? anchor : undefined, ip: subject }) });
  }
  if (features.timeline && ["ip", "user"].includes(kind)) {
    actions.push({ key: "timeline", label: "超级时间线此值", href: timelineHref({ [kind]: subject }) });
  }
  if (onSlice && anchor > 0) actions.push({ key: "slice", label: "前后 ±30 分钟", run: () => onSlice(anchor) });
  actions.push({ key: "copy", label: "复制", run: () => copy(subject) });
  return actions;
}
