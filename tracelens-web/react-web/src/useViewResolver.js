import { useEffect, useRef } from "react";
import { history } from "@umijs/max";
import { currentParams } from "./investigation.js";
import { viewIdFromParams, viewTargetHref } from "./views.js";

// 短链解析：地址栏带 ?view=<编号> 时取回视图并跳到其完整目标。
// 无权或不存在则去掉 view 参数留在当前页；权限由服务端校验。
export function useViewResolver(api, enabled) {
  const resolved = useRef(null);
  useEffect(() => {
    if (!enabled) return undefined;
    const id = viewIdFromParams(currentParams());
    if (!id || resolved.current === id) return undefined;
    resolved.current = id;
    const request = new AbortController();
    api.command("view_get", { id: Number(id) }, request.signal)
      .then((view) => {
        if (request.signal.aborted) return;
        const href = viewTargetHref(view);
        if (href) history.replace(href);
      })
      .catch(() => {
        if (request.signal.aborted) return;
        const url = new URL(location.href);
        url.searchParams.delete("view");
        history.replace(url.pathname + url.search);
      });
    return () => request.abort();
  }, [api, enabled]);
}
