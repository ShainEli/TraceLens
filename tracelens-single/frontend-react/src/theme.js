// 明暗主题状态（外部 store）：localStorage 持久化，antd ConfigProvider 算法切换。
const KEY = 'tl-theme';
let mode = (typeof localStorage !== 'undefined' && localStorage.getItem(KEY)) || 'light';
const listeners = new Set();

function emit() { listeners.forEach((l) => l()); }

export function getTheme() { return mode; }
export function toggleTheme() {
  mode = mode === 'dark' ? 'light' : 'dark';
  try { localStorage.setItem(KEY, mode); } catch { /* 忽略 */ }
  emit();
}
export function subscribeTheme(listener) { listeners.add(listener); return () => listeners.delete(listener); }
