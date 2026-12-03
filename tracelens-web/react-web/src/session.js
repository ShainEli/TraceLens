import { ROLE_KEY, TOKEN_KEY } from './api.js';
import { clearInvestigation, safeNextPath } from './investigation.js';

export const base = '/';
/** @type {'windows' | 'linux' | 'middleware' | 'database' | 'edr' | 'customer' | ''} */
const pilotModule = typeof TL_PILOT_MODULE !== 'undefined' ? TL_PILOT_MODULE : '';
export const pilotCross = typeof TL_PILOT_CROSS !== 'undefined' && TL_PILOT_CROSS;
export const pilotCollab = typeof TL_PILOT_COLLAB !== 'undefined' && TL_PILOT_COLLAB;
export const pilot = Boolean(pilotModule) || pilotCross;
export const pilotUploads = typeof TL_PILOT_UPLOADS !== 'undefined' && TL_PILOT_UPLOADS;
export const pilotInspection = typeof TL_PILOT_INSPECTION !== 'undefined' && TL_PILOT_INSPECTION;
export const pilotSupplements = typeof TL_PILOT_SUPPLEMENTS !== 'undefined' && TL_PILOT_SUPPLEMENTS;
export const pilotGovernance = typeof TL_PILOT_GOVERNANCE !== 'undefined' && TL_PILOT_GOVERNANCE;
export const pilotExports = typeof TL_PILOT_EXPORTS !== 'undefined' && TL_PILOT_EXPORTS;
export const pilotAnalysis = typeof TL_PILOT_ANALYSIS !== 'undefined' && TL_PILOT_ANALYSIS;
export const pilotAnalysisFusion = typeof TL_PILOT_ANALYSIS_FUSION !== 'undefined' && TL_PILOT_ANALYSIS_FUSION;
export const pilotAnalysisTiered = typeof TL_PILOT_ANALYSIS_TIERED !== 'undefined' && TL_PILOT_ANALYSIS_TIERED;
export const pilotCustomerAnalysis = typeof TL_PILOT_CUSTOMER_ANALYSIS !== 'undefined' && TL_PILOT_CUSTOMER_ANALYSIS;
export const pilotUnified = typeof TL_UNIFIED !== 'undefined' && TL_UNIFIED;
const REFRESH_KEY = 'tl_refresh_token';
const UUID_BATCH_ID = /^(?:[0-9a-f]{32}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$/i;

export function sameGovernanceBatchId(first, second) {
  if (first === second) return true;
  return typeof first === 'string' && typeof second === 'string' &&
    UUID_BATCH_ID.test(first) && UUID_BATCH_ID.test(second) &&
    first.replaceAll('-', '').toLowerCase() === second.replaceAll('-', '').toLowerCase();
}

export const workbenchModules = {
  windows: { label: 'Windows', title: 'Windows 事件分析', extensions: ['.zip', '.gz', '.evtx', '.json'] },
  linux: { label: 'Linux', title: 'Linux 事件分析', extensions: ['.zip', '.gz', '.json', '.linux'] },
  middleware: { label: '中间件', title: '中间件日志分析', extensions: ['.zip', '.gz', '.log', '.txt', '.out'] },
  database: { label: '数据库', title: '数据库日志分析', extensions: ['.zip', '.gz', '.txt', '.log', '.json', '.csv', '.sql', '.aud', '.trc'] },
  edr: { label: 'EDR', title: 'EDR 数据工作台', extensions: ['.zip', '.gz', '.json', '.db', '.sqlite', '.db3'] },
  search: { label: '检索', title: '全局检索', extensions: [] },
  timeline: { label: '时间线', title: '超级时间线', extensions: [] },
  collaboration: { label: '调查与协作', title: '调查与协作', extensions: [] },
  customer: { label: '客户多主机', title: '客户多主机会话', extensions: [] },
  settings: { label: '设置', title: '设置', extensions: [] },
};

export function workbenchModule(pathname = location.pathname) {
  if (pilotModule) return pilotModule;
  if (pathname.startsWith(base)) {
    const [segment] = pathname.slice(base.length).split('/');
    if (Object.hasOwn(workbenchModules, segment) && (segment !== 'timeline' || pilotCross)
        && (segment !== 'collaboration' || pilotCollab) && (segment !== 'customer' || pilotCustomerAnalysis)) {
      return /** @type {keyof typeof workbenchModules} */ (segment);
    }
  }
  return pilotCross ? 'search' : 'windows';
}

export function legacyLink(module, batchId) {
  if (module === 'edr') return '/windows';
  return batchId ? `/${module}?${new URLSearchParams({ batch: batchId })}` : `/${module}`;
}

export function searchResultHref(module, batchId) {
  if (['search', 'timeline', 'collaboration', 'customer', 'settings'].includes(module) || !Object.hasOwn(workbenchModules, module)
      || typeof batchId !== 'string' || !batchId) return null;
  return `${base}${module}/?${new URLSearchParams({ batch: batchId })}`;
}

export function readSession() {
  const storage = pilot ? sessionStorage : localStorage;
  return {
    token: storage.getItem(TOKEN_KEY) || '',
    role: storage.getItem(ROLE_KEY) || 'viewer',
    refreshToken: pilot ? storage.getItem(REFRESH_KEY) || '' : '',
  };
}

export function writeSession(session) {
  const storage = pilot ? sessionStorage : localStorage;
  if (session) {
    storage.setItem(ROLE_KEY, session.role);
    storage.setItem(TOKEN_KEY, session.token);
    if (pilot && session.refreshToken) storage.setItem(REFRESH_KEY, session.refreshToken);
    else if (pilot) storage.removeItem(REFRESH_KEY);
  } else {
    storage.removeItem(TOKEN_KEY);
    storage.removeItem(ROLE_KEY);
    if (pilot) storage.removeItem(REFRESH_KEY);
    // 退出登录或登录失效：现场只属于当前身份，一并清掉，避免共用浏览器串现场。
    if (pilot) clearInvestigation();
  }
}

export function goToLogin(expired = false, returnTo = true) {
  const next = workbenchUrl('user/login/');
  // 会话失效或未登录时打开调查链接：登录后回到原处。
  // 主动退出（returnTo=false）不带目标：下一位登录的人不应落到上一位的筛选现场。
  const target = returnTo ? safeNextPath(location.pathname + location.search) : null;
  if (target) next.searchParams.set('next', target);
  if (expired) next.searchParams.set('expired', '1');
  location.replace(next);
}

/** 登录后的回跳目标：只接受本站模块根路径，其余一律回到工作台首页。 */
export function returnTarget(params = new URLSearchParams(location.search)) {
  return safeNextPath(params.get('next'));
}

function workbenchUrl(suffix = '') {
  const next = new URL(`${base}${workbenchModule()}/${suffix}`, location.origin);
  const batch = new URLSearchParams(location.search).get('batch');
  if (batch) next.searchParams.set('batch', batch);
  return next;
}

export function goToWorkbench() {
  location.replace(workbenchUrl());
}
