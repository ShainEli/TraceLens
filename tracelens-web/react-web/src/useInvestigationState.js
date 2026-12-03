import { useEffect, useRef, useState } from "react";
import { useLocation } from "@umijs/max";
import { currentParams, hasParam, readState, syncParams, writeState } from "./investigation.js";

/**
 * 调查现场：链接带了本作用域的参数就完全按链接（没带的项取默认值），否则恢复本标签页的现场。
 * 状态变化后写回 sessionStorage，并同步到地址栏——只改写本作用域拥有的参数。
 * 不缓存查询结果、证据正文或研判结论。
 */
export function useInvestigationState({ scope, fallback, keys, fromParams, toParams, normalize = (value) => value }) {
  // 路由层看到的地址栏：站内跳转到本页（同一路由、不同参数）时也会变化。
  // 同步现场用的是原生 replaceState，不经过路由，不会反过来触发重载。
  const routeSearch = useLocation().search;
  const seen = useRef(routeSearch);

  function load() {
    const params = currentParams();
    return normalize(hasParam(params, keys) ? fromParams(params) : readState(scope, fallback));
  }

  function reload(previous) {
    const next = load();
    return JSON.stringify(previous) === JSON.stringify(next) ? previous : next;
  }

  const [state, setState] = useState(load);

  useEffect(() => {
    writeState(scope, state);
  }, [scope, state]);

  useEffect(() => {
    syncParams(keys, toParams(state));
  }, [keys, state]);

  useEffect(() => {
    if (seen.current === routeSearch) return;
    seen.current = routeSearch;
    setState(reload);
  }, [routeSearch]);

  useEffect(() => {
    // 前进/后退落到另一条历史记录：按当时的地址栏还原。
    const onPopState = () => setState(reload);
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  });

  return [state, setState];
}
