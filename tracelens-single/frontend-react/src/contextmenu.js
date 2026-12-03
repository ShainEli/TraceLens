import { routeQuery } from './investigationState.js';

// U1 全局右键 Pivot 上下文菜单状态（外部 store，ContextMenu.jsx 单例消费）。
// openCtx(e, { value, kind, module, batch, anchor, onFilter, onSlice })
// kind: ip|user|host|domain|hash|path|text；onFilter/onSlice 由事件视图注入。
let state = { open: false, x: 0, y: 0, value: '', kind: 'text', module: '', batch: '', anchor: 0, onFilter: null, onSlice: null };
const listeners = new Set();

function emit() { listeners.forEach((l) => l()); }

export function openCtx(e, opts) {
  e.preventDefault();
  state = {
    open: true,
    x: Math.min(e.clientX, window.innerWidth - 220),
    y: Math.min(e.clientY, window.innerHeight - 330),
    value: opts.value ?? '', kind: opts.kind || 'text', module: opts.module || '',
    batch: opts.batch || '', anchor: opts.anchor || 0,
    onFilter: opts.onFilter || null, onSlice: opts.onSlice || null,
  };
  emit();
}

export function closeCtx() {
  if (state.open) { state = { ...state, open: false }; emit(); }
}

export function subscribe(listener) { listeners.add(listener); return () => listeners.delete(listener); }
export function getSnapshot() { return state; }

export function hashQuery() {
  return routeQuery(window.location);
}
