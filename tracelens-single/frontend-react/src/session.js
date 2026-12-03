import { workbenchHref } from './investigationState.js';

export const base = '/';
/** 单机版：无登录（Tauri 本地进程即边界），角色恒为管理员；无试点旗标。 */
export const pilotModule = '';
export const pilotCross = false;
export const pilotCollab = false;
export const pilot = false;
export const pilotUploads = false;
export const pilotInspection = true;
export const pilotSupplements = true;
export const pilotGovernance = false;
export const pilotExports = false;
export const pilotAnalysis = false;
export const pilotAnalysisFusion = false;
export const pilotAnalysisTiered = false;
export const pilotCustomerAnalysis = false;

export function sameGovernanceBatchId(first, second) {
  return first === second;
}

export const workbenchModules = {
  windows: { label: 'Windows', title: 'Windows 事件分析', extensions: ['.zip', '.gz', '.evtx', '.json'] },
  linux: { label: 'Linux', title: 'Linux 事件分析', extensions: ['.zip', '.gz', '.json', '.linux'] },
  middleware: { label: '中间件', title: '中间件日志分析', extensions: ['.zip', '.gz', '.log', '.txt', '.out'] },
  database: { label: '数据库', title: '数据库日志分析', extensions: ['.zip', '.gz', '.txt', '.log', '.json', '.csv', '.sql', '.aud', '.trc'] },
  edr: { label: 'EDR', title: 'EDR 数据工作台', extensions: ['.zip', '.gz', '.json', '.db', '.sqlite', '.db3'] },
  search: { label: '检索', title: '全局检索', extensions: [] },
  timeline: { label: '时间线', title: '超级时间线', extensions: [] },
};

/** hash 路由（Tauri asset 协议无路径路由），从 #/ 后首段取模块。 */
export function workbenchModule(pathname = location.href) {
  const hash = pathname.includes('#') ? pathname.slice(pathname.indexOf('#') + 1) : pathname;
  const [segment] = hash.split('?')[0].split('/').filter(Boolean);
  if (segment && Object.hasOwn(workbenchModules, segment)) {
    return segment;
  }
  return 'windows';
}

export function legacyLink() {
  return '/';
}

export function searchResultHref(module, batchId) {
  if (['search', 'timeline'].includes(module) || !Object.hasOwn(workbenchModules, module)) return null;
  return workbenchHref(module, { batch: batchId });
}

export function readSession() {
  return { token: 'local', role: 'admin', refreshToken: '' };
}

export function writeSession() {
  // 单机版无会话可写。
}

export function goToLogin() {
  // 单机版无登录页。
}

export function goToWorkbench() {
  location.hash = `#/${workbenchModule()}/`;
}
