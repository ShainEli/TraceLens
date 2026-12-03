import { defineConfig } from '@umijs/max';
import defaultSettings from './defaultSettings';

// 单机端 React 前端（批次 1）：hash 路由（Tauri asset 协议），页面复用 tracelens-web 的
// 五模块工作台（传输层已换 Tauri invoke，见 src/api.js 与 src/services/transport.js）。
export default defineConfig({
  hash: true,
  history: { type: 'hash' },
  base: '/',
  publicPath: './',
  outputPath: '../dist-react',
  antd: {},
  model: {},
  // 单机版传输走 Tauri invoke（services/transport.js），不用 Umi request 插件；
  // 关闭以免把未使用的 fetch 请求层打进 bundle（亦消除 SSRF 误报面）。
  request: false,
  initialState: {},
  routes: [
    { path: '/', redirect: '/home' },
    { path: '/home', name: '概览', icon: 'home', component: './Home' },
    { path: '/windows', name: 'Windows 事件', icon: 'windows', component: './Windows' },
    { path: '/linux', name: 'Linux 事件', icon: 'code', component: './Linux' },
    { path: '/middleware', name: '中间件日志', icon: 'global', component: './Middleware' },
    { path: '/database', name: '数据库日志', icon: 'database', component: './Database' },
    { path: '/edr', name: 'EDR 数据', icon: 'safety', component: './Edr' },
    { path: '/search', name: '全局检索', icon: 'search', component: './Search' },
    { path: '/timeline', name: '超级时间线', icon: 'unorderedList', component: './Timeline' },
    { path: '/scanner', name: 'Fscan 分析', icon: 'scan', component: './Scanner' },
    { path: '/memory', name: '内存取证', icon: 'experiment', component: './Memory' },
    { path: '/forensics', name: '主机取证', icon: 'fileSearch', component: './Forensics' },
    { path: '/memshell', name: '内存马检测', icon: 'bug', component: './Memshell' },
    { path: '/ioc', name: 'IOC 研判', icon: 'alert', component: './Ioc' },
    { path: '/trace', name: '攻击溯源', icon: 'aim', component: './Trace' },
    { path: '/customer', name: '目标管理', icon: 'team', component: './Customer' },
    { path: '/entity', name: '实体档案', icon: 'profile', component: './Entity' },
    { path: '/settings', name: '设置', icon: 'setting', component: './Settings' },
  ],
  layout: { ...defaultSettings, locale: false },
  locale: { default: 'zh-CN', antd: true, baseNavigator: false },
  esbuildMinifyIIFE: true,
  npmClient: 'npm',
});
