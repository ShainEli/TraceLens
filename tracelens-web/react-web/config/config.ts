import { defineConfig } from '@umijs/max';
import defaultSettings from './defaultSettings';

const publicPath = '/';
// 阶段 6 统一入口：TL_UNIFIED=1 时全部试点面同时启用；模块级门控（fusion/tiered 仅
// Windows、上传/规则/治理按模块）保留在 api.js 与 session.js 的运行时判定里。
const unified = process.env.TL_UNIFIED === '1';
const pilotAnalysisTiered = unified || process.env.TL_WINDOWS_TIERED === '1';
const pilotCustomerAnalysis = unified || process.env.TL_PILOT_CUSTOMER_ANALYSIS === '1';
const pilotAnalysisFusion = pilotAnalysisTiered || process.env.TL_WINDOWS_FUSION === '1';
const analysisModule = unified ? 'windows' : pilotAnalysisFusion ? 'windows' : ['windows', 'linux', 'edr', 'middleware', 'database'].find(
  (module) => process.env[`TL_ANALYSIS_${module.toUpperCase()}`] === '1',
);
const pilotAnalysis = unified || Boolean(analysisModule);
const pilotCollab = unified || (!pilotAnalysis && !pilotCustomerAnalysis && process.env.TL_COLLAB === '1');
const pilotCross = unified || (!pilotAnalysis && !pilotCustomerAnalysis && (pilotCollab || process.env.TL_CROSS === '1'));
const uploadModule = ['edr', 'database', 'middleware', 'linux', 'windows'].find(
  (module) => process.env[`TL_${module.toUpperCase()}_UPLOAD`] === '1',
);
const supplementModule = ['linux', 'windows'].find(
  (module) => process.env[`TL_${module.toUpperCase()}_SUPPLEMENTS`] === '1',
);
const workbenchModule = supplementModule ?? ['edr', 'database', 'middleware', 'linux', 'windows'].find(
  (module) => process.env[`TL_${module.toUpperCase()}_WORKBENCH`] === '1',
);
const pilotModule = unified ? '' : pilotCustomerAnalysis ? 'customer' : analysisModule ?? (pilotCross ? '' :
  workbenchModule ?? uploadModule ?? (process.env.TL_WINDOWS_PILOT === '1' ? 'windows' : ''));
const pilotUploads = unified || (!pilotCross && !pilotAnalysis && (workbenchModule ? workbenchModule === 'middleware' : Boolean(uploadModule)));
const pilotGovernance = unified || Boolean(workbenchModule && process.env.TL_GOVERNANCE === '1');
const pilotExports = unified || Boolean(workbenchModule && process.env.TL_EXPORTS === '1');
const pilotFlavor = unified ? 'unified' : pilotCustomerAnalysis ? 'analysis-customer' : pilotAnalysisTiered ? 'analysis-tiered' : pilotAnalysisFusion ? 'analysis-fusion' : pilotAnalysis ? 'analysis' : pilotExports ? 'workbench-exports' : pilotGovernance ? 'workbench-governance' : supplementModule ? 'workbench-supplements' :
  workbenchModule ? 'workbench' : pilotUploads ? 'upload' : 'pilot';
const pilotRoutes = ['/', `/${pilotModule}`, `/${pilotModule}/user/login`];

export default defineConfig({
  base: publicPath,
  publicPath,
  hash: true,
  ...(unified ? { outputPath: '.cache/unified' } :
    pilotCross ? { outputPath: pilotCollab ? '.cache/collaboration-collab' : '.cache/collaboration-cross' } :
    pilotModule && { outputPath: `.cache/${pilotModule}-${pilotFlavor}` }),
  define: { TL_UNIFIED: unified, TL_PILOT_MODULE: pilotModule, TL_PILOT_UPLOADS: pilotUploads,
    TL_PILOT_INSPECTION: pilotAnalysis || pilotCross || Boolean(workbenchModule),
    TL_PILOT_SUPPLEMENTS: unified || (!pilotCross && !pilotAnalysis && Boolean(supplementModule)),
    TL_PILOT_GOVERNANCE: unified || (!pilotCross && !pilotAnalysis && pilotGovernance),
    TL_PILOT_EXPORTS: unified || (!pilotCross && !pilotAnalysis && pilotExports), TL_PILOT_CROSS: pilotCross, TL_PILOT_COLLAB: pilotCollab,
    TL_PILOT_ANALYSIS: pilotAnalysis, TL_PILOT_ANALYSIS_FUSION: pilotAnalysisFusion, TL_PILOT_ANALYSIS_TIERED: pilotAnalysisTiered,
    TL_PILOT_CUSTOMER_ANALYSIS: pilotCustomerAnalysis },
  exportStatic: {},
  routes: [
    { path: '/', redirect: `/${unified ? 'windows' : pilotCross ? 'search' : pilotModule || 'windows'}/` },
    { path: '/windows', name: 'Windows 事件', icon: 'windows', component: './Windows' },
    { path: '/linux', name: 'Linux 事件', icon: 'code', component: './Linux' },
    { path: '/middleware', name: '中间件日志', icon: 'global', component: './Middleware' },
    { path: '/database', name: '数据库日志', icon: 'database', component: './Database' },
    { path: '/edr', name: 'EDR 数据', icon: 'safety', component: './Edr' },
    { path: '/search', name: '全局检索', icon: 'search', component: './Search' },
    ...(pilotCross ? [{ path: '/timeline', name: '超级时间线', icon: 'unorderedList', component: './Timeline' }] : []),
    ...(pilotCollab ? [{ path: '/collaboration', name: '调查与协作', icon: 'team', component: './Collaboration' }] : []),
    ...(pilotCustomerAnalysis ? [{ path: '/customer', name: '客户多主机', icon: 'team', component: './Customer' }] : []),
    ...(unified ? [{ path: '/settings', name: '设置', icon: 'setting', component: './Settings' }] : []),
    { path: '/windows/user/login', name: '登录', layout: false, component: './user/login' },
    { path: '/linux/user/login', name: '登录', layout: false, component: './user/login' },
    { path: '/middleware/user/login', name: '登录', layout: false, component: './user/login' },
    { path: '/database/user/login', name: '登录', layout: false, component: './user/login' },
    { path: '/edr/user/login', name: '登录', layout: false, component: './user/login' },
    { path: '/search/user/login', name: '登录', layout: false, component: './user/login' },
    ...(pilotCross ? [{ path: '/timeline/user/login', name: '登录', layout: false, component: './user/login' }] : []),
    ...(pilotCollab ? [{ path: '/collaboration/user/login', name: '登录', layout: false, component: './user/login' }] : []),
    ...(pilotCustomerAnalysis ? [{ path: '/customer/user/login', name: '登录', layout: false, component: './user/login' }] : []),
    ...(unified ? [{ path: '/settings/user/login', name: '登录', layout: false, component: './user/login' }] : []),
  ].filter(({ path }) => !pilotModule || pilotRoutes.includes(path)),
  proxy: {
    '/api': { target: process.env.TL_DEV_API_ORIGIN || 'http://127.0.0.1:8080' },
  },
  fastRefresh: true,
  routePrefetch: {},
  manifest: {},
  model: {},
  initialState: {},
  layout: { ...defaultSettings, locale: false },
  locale: { default: 'zh-CN', antd: true, baseNavigator: false },
  antd: {
    appConfig: {},
    configProvider: { variant: 'filled' },
  },
  tailwindcss: {},
  utoopack: {},
  mock: false,
  title: 'TraceLens',
  favicons: [publicPath + 'pro-assets/logo.svg'],
  metas: [
    { name: 'viewport', content: 'width=device-width, initial-scale=1' },
    { name: 'referrer', content: 'same-origin' },
  ],
  npmClient: 'npm',
});
