# TraceLens 单机版（tracelens-single）

应急响应场景的**离线日志分析桌面应用**：Tauri 2 + **React 19 / Ant Design Pro（Umi Max）** 前端（`frontend-react/`，2026-11-23 起取代 Vue）+ `src-tauri/crates/tracelens-core`（业务核心，零 Tauri 依赖）+ TL-Collector 采集工具（`collector/`，双端 getlogs）。全部分析本地完成，适合隔离环境取证。

Scanner（Fscan 报告分析）、内存取证、主机取证、内存马检测、整目录备份还原等仅保留在单机端。

## 结构

- `frontend-react/`：React 前端（17 视图）。传输层 `src/services/transport.js` 以**字面量分派表**把命令映射到 Tauri invoke；桌面能力（上传对话框 / LLM 流式）在 `src/services/desktop.js`。
- `src-tauri/`：Tauri 壳 + `crates/tracelens-core`（业务核心）+ `crates/tracelens-parser`（归一化 CLI）。
- `collector/`：TL-Collector 采集工具 workspace。

## 构建与运行

```bash
npm install                          # 根（仅 @tauri-apps/cli）
npm --prefix frontend-react install  # 前端依赖
npm run tauri dev                    # 开发（beforeDevCommand 起 frontend-react dev server）
npm run tauri build                  # 打包（beforeBuildCommand 构建 frontend-react → dist-react）
cd src-tauri && cargo test --workspace && cd ..   # 平台：core + app + parser（不带 --workspace 只跑桌面壳包）
cd collector && cargo test           # 采集工具 workspace
```

`tauri.conf.json`：`frontendDist=../dist-react`、`beforeBuildCommand=npm --prefix frontend-react run build`。前端为 hash 路由（Tauri asset 协议无路径路由）。

注意：`tracelens-core` 以 path 依赖引用 `../collector/crates/tl-core`（TLSC 类型码表两端共用），`src-tauri` 与 `collector` 必须保持同级。

构建、测试与交付（Windows NSIS 主线、macOS 附章、采集器打包、已知坑与验证状态）见 [docs/操作手册_单机应用生成.md](../docs/操作手册_单机应用生成.md)。

项目总说明见根目录 `AGENTS.md`。
