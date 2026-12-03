# TraceLens 项目说明（AGENTS.md）

> 本文档为项目唯一权威说明，代码变更最后一步必须同步更新本文档。
> 历史变更记录见 [docs/changelogs.md](docs/changelogs.md)；单机端 Tauri 命令完整清单见 [docs/api.md](docs/api.md)。

## 项目概述

TraceLens（溯镜）：应急响应场景下的**离线日志分析平台**，全部分析本地完成，适合隔离环境取证。取名「溯镜」——以放大镜追溯攻击者的每一步足迹。

仓库含两个**互不引用、可独立构建发布**的应用：

- **`tracelens-single/`（单机版）**：Tauri 2 桌面应用 + React 19 / Ant Design Pro 前端 + Rust 业务核心 + TL-Collector 双端采集工具。功能最全：五模块日志（中间件 / Windows / Linux / 数据库 / EDR）上传→解析→入库→查询→统计→LLM 研判，主机工件与进程链还原，分级研判（融合单轮 / 智能体工具循环），攻击溯源，IOC 威胁情报，目标管理与多主机关联，超级时间线，实体档案，应急报告导出，PowerShell 解码，勒索信采集研判。调查路径支持 hash 跳转预填、sessionStorage 轻量现场恢复及溯源与事件双向联动。**Scanner（fscan 过滤）、内存取证（vol3）、主机取证（plaso）、内存马检测、整目录备份还原仅保留在单机端。**
- **`tracelens-web/`（Web 版）**：Spring Boot 统一实例（`TL_UNIFIED=true`）+ Ant Design Pro（React）。覆盖五模块上传/查询/统计/工件、批次治理与导出、跨模块协作（检索/时间线/溯源/IOC/笔记/报告）、五类研判与客户多主机会话。调查路径支持右键与行内 Pivot、目标页链接预填、在批次中定位、sessionStorage 轻量现场恢复、可分享链接与服务端保存视图（有归属、`?view=` 短链）。Axum（tracelens-server）与 Vue 已于 2026-11-23 移除。

离线红线：不依赖任何运行时外联（图标/组件构建期内置）；LLM 研判 prompt 为自研中文 prompt，不使用任何第三方原文；客户端禁用 `danger_accept_invalid_certs`。

## 仓库结构

```
├── tracelens-single/                 # 单机版（独立构建）
│   ├── frontend-react/               # React 19 + Ant Design Pro（Umi Max 4.7，hash 路由）
│   │   └── src/
│   │       ├── pages/                # 17+ 视图：Home/Windows/Linux/Middleware/Database/Edr/Ioc/
│   │       │                         #   Scanner/Memshell/Memory/Forensics/Timeline/Trace/Entity/
│   │       │                         #   Search/Settings/Customer/Collaboration
│   │       ├── services/transport.js # 命令→Tauri invoke 字面量分派表（Mimosa 动态 invoke 只认字面量）
│   │       ├── services/desktop.js   # 桌面能力（上传对话框 / LLM 流式）
│   │       └── *.jsx / *.js          # 共享面板与 composable（AnalysisPanel/BatchGovernance/Collab*/…）
│   ├── src-tauri/                    # Tauri 壳（workspace 根，root package = 桌面壳）
│   │   ├── crates/tracelens-core/    # 业务核心（零 Tauri 依赖；EventSink 事件出口抽象）
│   │   │   └── src/services/         # note/host/safety/entity/movement/fileline/risk/health/
│   │   │                             #   source_diag/timeline/llm/middleware/windows/linux/database/
│   │   │                             #   edr/trace/memory/forensics/scanner/memshell/ioc/customer/
│   │   │                             #   correlate/report/export_excel/fts/global_search/diff/…
│   │   ├── crates/tracelens-parser/  # 归一化 CLI：windows/linux/middleware/database/edr 子命令
│   │   │                             #   （版本化清单 + NDJSON + 证据相对路径 + 派生候选）
│   │   └── src/commands/             # Tauri 命令层（薄封装，调 core）
│   ├── collector/                    # TL-Collector 采集工具（独立 Rust workspace）
│   │   └── crates/{tl-core,tl-linux,tl-win}  # TLSC 规范核心 / Linux getlogs / Windows getlogs-win
│   ├── dist-react/                   # 前端构建产物（tauri frontendDist）
│   └── README.md
├── tracelens-web/                    # Web 版（独立构建）
│   ├── spring-import/                # 唯一 Web 后端（Spring Boot 统一实例，JDK 17+）
│   │   └── src/main/java/io/tracelens/importer/  # ImportApplication/Controller/Catalog/
│   │       │                         #   BatchImportService/*QueryService/*Evidence/Governance/
│   │       │                         #   Analysis/Customer*/Collab*/Cross/Ioc/Export/…
│   ├── react-web/                    # Ant Design Pro 前端（TL_UNIFIED=1 统一入口构建）
│   │   └── src/                     # investigation.js/pivot.js（链接编解码·动作定义，纯函数）
│   │                                 #   Pivot.jsx（行内操作·右键菜单单例）· useInvestigationState.js
│   ├── deploy/                       # 本地直跑：unified_gateway.py / unified_vm.py /
│   │   │                             #   local_provider.py / data_transition.py
│   ├── tests/
│   └── README.md
├── docs/                             # changelogs.md / api.md / materials/（测试素材）
├── .github/workflows/ci.yml          # CI：平台/双端采集器/Spring 测试 + 双端前端测试与 build + clippy
├── AGENTS.md / README.md / task_progress.md / LICENSE
```

> `tracelens-core` 以 path 依赖引用 `../collector/crates/tl-core`（TLSC 类型码表两端共用），`src-tauri` 与 `collector` 必须保持同级。

## 技术栈

- **单机后端**：Rust 2021 · Tauri 2 · tokio · rusqlite(bundled) · reqwest(rustls) · regex · chrono · fern · encoding_rs · zip/flate2 · uuid · evtx。
- **单机前端**：React 19 · Ant Design Pro（@ant-design/pro-components）· Umi Max 4.7（hash 路由适配 Tauri asset 协议）· @tauri-apps/api + plugin-dialog · markdown-it + DOMPurify · ECharts。Vue 3 / Nuxt UI 已整体移除（历史可溯）。
- **Web 后端**：Spring Boot（JDK 17+）· PostgreSQL 16 · MinIO（对象存储）· Maven。
- **Web 前端**：Ant Design Pro v6.0.3（React，Umi Max）。
- **采集工具**：Rust workspace（tl-core/tl-linux/tl-win），Windows 端 windows-rs + WDK NtQuery，Linux 端 musl 静态发布。
- **打包**：单机 NSIS（x64）/ macOS app,dmg；Web 为 Spring JAR + React 静态产物，或 `deploy/docker/` 的 Compose 镜像（`tracelens-web-app` / `tracelens-web-web`）。

## 开发环境搭建

- Node 22 LTS（两套前端的 `engines` 均要求 ≥ 22）、Rust stable（Windows MSVC / macOS Xcode CLT）、JDK 17+（Web）、Maven（Web）。
- 单机 Tauri CLI：`npx @tauri-apps/cli`（项目内 npm 依赖）。
- Web 本地依赖：podman 起 PostgreSQL 16 与 MinIO。

## 构建与运行

### 单机版（tracelens-single/）

```bash
npm install                          # 根（仅 @tauri-apps/cli）
npm --prefix frontend-react install  # 前端依赖
npm run tauri dev                    # 开发（beforeDevCommand 起 frontend-react dev server）
npm run tauri build                  # 打包（beforeBuildCommand 构建 frontend-react → dist-react）
cargo test --workspace               # 于 src-tauri/（不带 --workspace 只跑桌面壳包，漏 core/parser）
cd collector && cargo test           # 采集工具 workspace
# macOS 打包：npx tauri build -b app,dmg（bundle.targets 仅 nsis，需 --bundles 覆盖）
# Linux 采集器发布：musl 静态（rustup target add x86_64-unknown-linux-musl，详见 collector/README.md）
```

`tauri.conf.json`：`frontendDist=../dist-react`、`beforeBuildCommand=npm --prefix frontend-react run build`。运行期产物落 exe 同目录：`logs/app.log`、`db/*.db`、`data/{windows,linux,memshell,web,edr,db,memory,forensics}/`、`backups/数据备份_*.zip`（绿色便携）。

构建、测试与交付手册（Windows NSIS 主线、macOS 附章、采集器打包、已知坑与验证状态）：[docs/操作手册_单机应用生成.md](docs/操作手册_单机应用生成.md)。

### Web 版（tracelens-web/）

```bash
cd spring-import && mvn package                          # 后端（JDK 17+，离线依赖可用 -o）
cd react-web && TL_UNIFIED=1 npm ci && TL_UNIFIED=1 npm run build   # 前端（产物 .cache/unified）
```

本地直跑（macOS）：podman 起 PG16 + MinIO；`deploy/unified_gateway.py` 为入口（React 静态 + `/api` 代理 + SSE 中继 + 上传分块透传），`deploy/local_provider.py` 为受控研判 provider，`deploy/unified_vm.py` 为统一 flag 集单一事实源。Web 入口 `/`（默认跳转 `/windows/`），旧 `/react/*` 深链 302 去前缀。详见 [tracelens-web/README.md](tracelens-web/README.md)。

**容器部署**（`deploy/docker/`）：Docker Compose 四服务 + 一次性 `init`——nginx 入口（React 静态 + `/api` 反代，SSE 与上传流式透传，取代 `unified_gateway.py`；其命令白名单未复刻，鉴权由服务端强制）、Spring 统一实例（含 `tracelens-parser` 与引导工具 `AdminTool`：预置 note.db 的 customer/batch_ref、建桶、创建首个管理员）、PostgreSQL 16、MinIO。脚本：`build.sh`（联网多阶段构建，parser 源码暂取自 `tracelens-single/`，支持 cargo/npm/Maven 镜像源）/`export.sh`（离线包）/`deploy.sh`/`admin.sh`/`verify.sh`（含受控模型 SSE 验证叠加 `docker-compose.test.yml`）/`backup.sh`/`restore.sh`（整库重建恢复）。手册：[docs/操作手册_Web_Docker部署.md](docs/操作手册_Web_Docker部署.md)。

前端开发模式（`react-web/` 下 `TL_UNIFIED=1 npm run dev`，Umi dev server 热更新，`/api` 经 `TL_DEV_API_ORIGIN` 直连 Spring）：utoopack 开发服务器不带主机调用 `listen`，**默认监听全部网卡，`HOST` 只影响横幅**，需只监听回环时以 `NODE_OPTIONS=--require` 预载脚本给缺省主机的 `listen` 补 `127.0.0.1`；开发产物写入配置里的输出目录，**会覆盖 `.cache/unified` 中的静态构建产物**，改走静态入口前须重新构建，且不要在开发服务器运行时构建。编译缓存 `.turbopack/` 已忽略。

## 架构概述

### 单机

- Tauri 2 前后端分离：React 经 `invoke` 调命令层（薄封装）→ `tracelens-core` 服务；重 IO 用 `spawn_blocking`，进度经事件推送（`EventSink` 抽象，桌面经 `emit_safe` 跳回 UI 线程）。单机端无登录页、无账号口令：本地进程即信任边界，顶栏不显示角色、不提供退出。
- 数据落盘 exe 同目录。三个持久库（config/model/note.db）启动自动建表；日志按「批次」组织：`data/<module>/<uuid>/` = 解压产物 + 模块 db + `meta.json`。
- 中间件链路：解压（zip-slip 防护/体积上限）→ 编码探测（UTF-8/GB18030）→ 规则匹配（detect_keyword 优先，priority 升序正则）→ named-group 解析 → 分块入库（chunk 5000，事务，journal/synchronous OFF + 大页缓存）→ 索引 + ANALYZE。
- LLM：OpenAI 兼容 `/chat/completions`，平台配置存 model.db；流式 + 取消 + 失败回退非流式。
- TLSC 双栈：上传先探测批次根 `manifest.json`（spec=tlsc/1）→ `tlsc.rs` 按 JSONL envelope 归一化为旧 source/kind 语义；否则走旧格式解析。类型码表 `tl-core::schema` 两端共用，映射测试互锁。
- 采集器证据可见性（Windows 端，2026-11-25）：遍历/读取/解压失败逐项计数并写入 manifest 的降级原因（任务目录、Prefetch、进程命令行、中间件日志），禁止静默空结果；Prefetch 的 MAM 压缩件先解压再解析，解不开或不完整的保全原件；`sys_process` 因系统与受保护进程读不到命令行而恒为 `degraded`，属如实上报。标准用户打不开系统服务进程的句柄时，创建时间经一次 WMI `Win32_Process` 查询补全，降级原因里给出补全数量。
- 一包多库 / 一次导入分发：主机包内嵌 EDR db / Oracle / 中间件日志按内容自动派生独立批次（`derived_logs.rs`，meta.edrBatch/dbBatch/middlewareBatch 关联），派生失败写 file_reports/健康度。
- 跨模块智能路由上传：误传页面的日志按签名/规则认领自动转正确模块管线。

### Web

- Spring 统一实例单进程服务身份、五模块上传/查询/统计/工件、治理与导出、跨模块、五类研判与客户多主机会话；事件入 PostgreSQL，原件入 MinIO，任务队列 + SSE 多副本协调。统一构建（`TL_UNIFIED`）下五个模块页面都挂上传生命周期（`api.js` 以 `unified` 标志放行，旧试点检查类工作台仍仅中间件可上传）。
- 设置接口强制管理员校验；模型/TI 密钥用 `TL_SETTINGS_KEY` 做 AES-GCM 服务端加密，接口只返回 `hasKey`（留空保持，显式清除才删）。
- 首次启动事务迁移旧 PG 表/索引/约束与 note.db 协作表为业务名称（幂等；新旧同名对象共存即中止）。升级前备份 PG 与 note.db、停写入、确认无 running 任务；前后端/网关/配置同版本，不混合滚动发布。
- 调查路径（前端）：右键菜单与行内主体操作共用 `pivot.js` 一份动作定义，当前构建没有的目标页不出现对应动作。现场（筛选/页签/分页/时间窗/检索词/EDR 表与视图）存 sessionStorage，经原生 `replaceState` 持续同步到地址栏且只改写本作用域的参数；链接带了本页参数即完全按链接，否则恢复现场；同一路由的站内跳转经 `useLocation` 重载。落地即查询的仅事件查询与超级时间线，检索/IOC 研判/本地溯源只预填。登出或登录失效清空现场，主动退出不带回跳目标。URL 与本地状态只作导航意图，权限一律由服务端逐次校验。
- 保存视图（`InvestigationViews` + 前端 `views.js`/`SavedViews.jsx`）：视图即「路径 + 查询串」的分享链接加名称/备注/归属，存 note.db `investigation_view` 表。归属沿用应急笔记模型（仅本人或归属客户；写需 responder/admin，改归属仅创建者与管理员），写入沿用笔记的请求指纹防重放与审计。服务端校验路由白名单、查询参数白名单/长度/数值范围，带 `batch` 时须对保存者可见。`view_list/get/save/update/delete` 五命令在所有调查页可用（页头下拉），协作页另有「调查视图」管理页签；`?view=<编号>` 短链由 `useViewResolver` 取回目标后跳转。视图只存导航意图，不存事件结果/证据正文/研判结论。
- 主机注册表 `host`/`host_batch` 由 `CollabStore` 启动幂等补建（与桌面端 H0 同构），全新部署不再因缺表使 `entity_profile` 命中即 503（WEB-001 根治）。

## API / 接口

- **单机 Tauri 命令**：完整清单见 [docs/api.md](docs/api.md)。模块索引：初始化/统计、笔记、中间件规则、LLM 平台、中间件、Windows（含分级研判 `windows_deep_analysis`）、Linux、IOC/TI、fscan、内存马、内存取证、主机取证、超级时间线、批次删除/备注、Excel 导出、AI 研判历史、应急报告、目标管理、攻击溯源、数据库日志、主机注册表、实体/移动/落地、会话、风险评估、通用工具（PS 解码/备份还原/全局检索）、EDR。
- **Web API**：Spring 统一实例 `/api/*`（身份/客户授权/五模块上传查询统计工件/治理导出/跨模块/研判/客户会话/设置/调查视图 `view_list·view_get·view_save·view_update·view_delete`），由 `Controller`/`ImportController`/`CustomerController` 等暴露；前端经网关代理（命令白名单含 `view_*`）。详见 [tracelens-web/README.md](tracelens-web/README.md)。

## 数据模型

### 单机持久库

- **note.db**：`note`（victimHost/attackMachine/attackMethod/attackTime/aiConclusion/manualConclusion）、`ioc_history`、`analysis_history`（module/batch_id/batch_name/model_type/conclusion/created_at）、`customer`（name UNIQUE/remark）、`batch_ref`（module+batch_id UNIQUE→customer_id）、`host`/`host_batch`（H0 主机注册表）。
- **config.db**：`middleware_rule`（name UNIQUE、pattern/fieldMap/timeFormat/detectKeyword/priority/enabled/is_system，幂等迁移）；`trace_rule` 统一规则库（name UNIQUE、title/module/attack_type/kill_chain/severity/mitre/matcher JSON 谓词/enabled/is_system，**116 条种子**，事务原子补种；matcher 按模块：windows{event_id|text_regex}/linux{source,text_regex}/middleware·database·forensics{text_regex}；E1 组合谓词 threshold 滑窗 / sequence 时序链，validate 查引用存在性+环检测）。
- **model.db**：`llm_platform`（platformName UNIQUE/apiKey/baseUrl/model）、`llm_config`（KV，含 TI 配置 ti_base_url/ti_api_key/ti_insecure）。
- **scanfilter.db**：`filter_rule`/`scan_task`/`scan_result`（fscan，path 抽取）。

### 单机批次库（data/<module>/<uuid>/）

- **中间件 log.db**：`MiddlewareAccessLog`（中文列名：时间/源IP/源端口/方法/URI BLOB/状态码/请求大小/响应大小/响应耗时/Refer BLOB/UserAgent BLOB/中间件类型/XFF BLOB）+ `MiddlewareErrorEvent`（M18）+ FTS5 `log_fts`（trigram）+ `meta.json`。
- **Windows win.db**：`windows_event`（source_file/record_id/time/event_id/provider/channel/level/login_type/user/ip/data_json/summary）+ meta（hostname）。
- **Linux linux.db**：`linux_event`（source/kind/time/hostname/user/ip/path/content/summary）+ meta（hostname/bySource）。
- **数据库 db.db**：`database_event`（source/kind/time/ip/hostname/user/program/service/content/summary；解析器工厂 SourceParser 扩展，未认领入 evidence_file）+ meta（bySource/parsers）。
- **EDR edr.db**：已知源表固定结构（E1 列集扩展）+ 行为表族 + 通用回退表；SQLite 原库表签名直读；派生视图查询期 JOIN。
- **内存 mem.db**（Q4）：`memory_event`（kind=pslist/netscan/malfind/cmdline/other）+ meta；隐藏进程/历史连接差集。
- **主机取证 forensics.db**（Q6）：`forensics_event`（time/desc_kind/source/parser/message/hostname/username/extra）+ meta。
- **meta 通用可选字段**：risk（F1：level/types/reason/anchorTime）、heuristic（M23）、remark（A6.1）、unknownCodes（Q9）、dbBatch/edrBatch/middlewareBatch（派生关联）。

### Web

- 事件入 PostgreSQL（按批次分区，保留证据相对路径与主机名）；原件入 MinIO；note.db 协作表（客户/笔记/IOC/研判历史/报告/调查视图 `investigation_view`/主机注册表 `host`·`host_batch`）过渡迁入或启动幂等补建；批次归属与权限按客户授权集校验。`investigation_view`（name/remark/path/query/owner/customer_id）存调查视图链接与归属。

## 配置项

- 单机 `src-tauri/tauri.conf.json`：窗口 1440×900、NSIS 简中、`frontendDist=../dist-react`；`capabilities/default.json`：core:default + dialog + opener。上传限制：单文件 ≤ 4GB；解压累计 ≤ 32GB、单条目 ≤ 8GB；查询 perPage 夹在 1~500。
- Web 业务键：`TL_UNIFIED`/`TL_UNIFIED_MODULES`/`TL_UPLOAD_ENABLED`/`TL_WORKBENCH_ENABLED`/`TL_ANALYSIS_ENABLED`/`TL_CUSTOMER_ANALYSIS_ENABLED`/`TL_SETTINGS_KEY`；规模护栏 `TL_WORKBENCH_TIMEOUT_SECONDS`/`TL_WORKBENCH_RESPONSE_MB`/网关 `MAX_REPLY`。旧 `TL_STAGE*` 键不再作为运行输入。

## 依赖清单

- 单机后端（src-tauri/Cargo.toml）：tauri 2、tauri-plugin-{dialog,opener} 2、serde/serde_json、tokio（rt-multi-thread/macros/fs/sync）、rusqlite 0.32(bundled)、reqwest 0.12(rustls+stream，禁默认)、regex、chrono、fern/humantime/log、anyhow、walkdir、zip 2(deflate/bzip2，禁默认)、flate2、encoding_rs、uuid(v4)、evtx 0.12、sha2 0.10。
- 单机前端（frontend-react/package.json）：react 19、@ant-design/pro-components、@umijs/max 4.7、@tauri-apps/api 2.9、plugin-dialog/opener、markdown-it、dompurify、echarts。
- 采集工具（collector/）：serde/serde_json/chrono/anyhow/sha2/regex/flate2(rust)/walkdir/zip(deflate)/xpress-huffman =0.1.3（Prefetch 的 MAM 解压，纯 Rust、无依赖）；Windows 端 windows-rs 0.62 + rusqlite(bundled)；tl-core 的测试辅助特性 `test-util`（自动清理的临时目录，仅 dev-dependencies 启用）；src-tauri 以 path 依赖引入 tl-core。
- Web 后端（spring-import/pom.xml）：Spring Boot、PostgreSQL 驱动、MinIO/S3 SDK、Maven 构建。

## 测试

- **单机**：`cargo test --workspace`（tracelens-single/src-tauri 下，workspace = core + app + parser，单元 + 集成，2026-11-30 实测 360 项）。平台测试同样统一用 `tracelens_core::testutil::TempRoot`（特性 `test-util`，仅 dev-dependencies 启用）自动清理临时目录，断言失败展开时同样生效（TST-02）。**不带 `--workspace` 只运行桌面壳包**（83 项），漏掉 core 单元测试与 parser 测试（CI 已同步修正为 `--workspace`）；`cd collector && cargo test`（tl-core/tl-linux/tl-win；2026-11-25 实测 Windows 61 项、Linux 69 项全绿。测试统一用 `tl_core::testutil::TempRoot`（特性 `test-util`，仅 dev-dependencies 启用）建临时目录，离开作用域自动删除，断言失败展开时同样生效。依赖 Unix 路径语义的 5 个 Linux 采集器测试已加 `#[cfg(unix)]`，在非 Windows 宿主上不编译；Linux 主机需有 C 工具链才能编译带 rusqlite 的 tl-win）。真实包回归素材在 `docs/materials/日志/`，**素材缺失自动跳过**；测试以 `CARGO_MANIFEST_DIR/../../docs/materials/日志` 定位（src-tauri→single→仓库根）。PG/MinIO 门控测试设 `TL_TEST_PG_URL`/`TL_TEST_S3_ENDPOINT` 才跑，未设跳过。
- **单机调查路径**：`node --test frontend-react/tests/*.test.mjs`（2026-11-30 共 24 项）覆盖 hash 参数、预填优先级、轻量状态规范化、存储回退、溯源链接、时间模式、实体小时分布聚合与检索样例时间前缀；浏览器实测五模块与溯源往返，隔离 Tauri 命令实测 `TRACE_OK`/`EVENTS_OK`。macOS 屏幕录制与辅助访问受限时，不声称原生 WKWebView 自动化通过；全量 TypeScript 检查仍有其他既有页面错误。
- **Web**：`cd spring-import && mvn test`（2026-11-30 离线 157 项，45 项环境门控跳过；PG 门控需 `TL_IMPORT_TEST_JDBC`+`TL_IMPORT_TEST_PARSER`，迁移测试须空库、导入测试须已初始化 schema）；前端 `node --test tests/*.test.mjs`（于 react-web，2026-11-30 共 100 项：含调查路径、统一构建五模块上传、视图纯函数与共享契约、`timeMode`、实体小时分布聚合与检索样例时间前缀）。后端 `InvestigationViewsTest` 7 项覆盖归属/防重放/校验，并与前端共用 `tracelens-web/tests/fixtures/investigation-view.json` 契约夹具。
- **Web 调查路径**：浏览器实测在独立临时栈上进行（PG/MinIO/Spring/网关，五模块样本，管理员与只读两个身份），批次 1 30 余条路径 + 批次 2 保存/打开/短链跨页/管理页签/改归属/只读角色均有 DOM 证据；内置浏览器工具不支持真实鼠标右键，主体单元格自身的右键处理未覆盖，剪贴板内容不可回读。
- **冒烟**：运行 release exe 后检查 `logs/app.log` 启动日志、`db/` 四库（note/config/model/scanfilter）与规则种子。
- CI：`.github/workflows/ci.yml`（平台 `--workspace` 测试 + Windows/Ubuntu 采集器测试 + 单机/Web 前端 Node 22 测试与生产构建 + Spring `mvn test` + `--workspace` clippy）。

## 已知问题

> 以下为 standing 记录，多数已修复；保留供防回潮与语义参考。详细审计过程见 [docs/changelogs.md](docs/changelogs.md)。

- **[ML-001~006]** fieldMap 已实现；压缩包单层 zip/gz + 内嵌 gz 一层（嵌套 zip 按需）；收尾仅索引+ANALYZE 不 VACUUM（设计取舍）；`get_notes`/`get_note_count` 预留；真实 evtx 测试无管理员权限自动跳过；快照型 JSON 不入事件库改主机工件按需读取。
- **[BUG-001~008]** logs/ 缺失 panic（先 create_dir_all）；跨线程 emit 死锁（emit_safe 经 run_on_main_thread）；WebView2 抑制原生弹窗（弹窗内化）；等宽表撑破容器（横向滚动包裹）；纯中间件 F1 判低（2xx 成功信号 + XFF 归因）；渲染风暴/白屏（Vue 期 USelect 空值/UApp 根，已随 React 迁移消除）。
- **[SEC-01]** 还原 zip-slip 反斜杠绕过 → `Path::components()` 只放行 Normal 段 + 拒 `:`，与上传解压同口径。
- **[SEC-02~05]** ECharts tooltip XSS（esc）；apiKey/TI key 明文回传（掩码+hasKey+留空保持+生产 CSP）；database 扩展名白名单含 ""（移除）；/etc/shadow crypt 全文入库（采集器脱敏 + 平台双重 mask_crypt）。
- **[TRC-01]** is_external_ip 索引越界 panic（FQDN/user@host）→ `parse::<Ipv4Addr>()` + risk 线程 catch_unwind。
- **[EVD-*]** 结论正确性十项：规则锚定防全量误报 + 存量条件迁移；stats 打标 ORDER BY + 截断标志；heuristic ≥95% 门槛补 return；SSE 宽容前缀 + seen_done；l2tcsv 双列拼接；CSV 引号内换行状态机；AOF CRLF 帧还原；引擎 LIMIT n+1 触顶判定；白名单只匹配来源标识；TI 字段语义判定。
- **[CRS-*]/[FUN-*]** 崩溃与功能中断十项：非字符边界切片 panic（floor_char_boundary）；proc_tree O(n²) 环检测 + 递归栈溢出（迭代化含 Node::Drop）；prefetch v31 越界降级；edr 派生 NULL 列宽松取值；等。
- **[WEB-001，已修复 2026-11-24 批次 2]** 全新部署的 note.db 曾缺 `host`/`host_batch`（后端启动与 Docker 引导工具只建 `customer`/`batch_ref`），`entity_profile` 有命中结果时查主机注册表返回 503。已在 `CollabStore` 启动幂等补建这两张表（与桌面端 H0 同构），全新部署实体档案命中不再 503。
- **[WEB-002，已修复 2026-11-24]** ProComponents 表单默认 `autoFocusFirstInput` 曾使工作台页加载后首个输入框获得焦点并把页面滚动到查询表单；已在事件查询/模糊/EDR 表单显式置 `autoFocusFirstInput: false`，落地停在页首。同批修复：统一构建五模块上传入口（`api.upload is not a function`）、窄屏表格关键列被挤掉/操作列固定、表单实例未连接时回填触发的开发期 `useForm` 警告。
- **[COL-01~06，已修复 2026-11-25（Windows 采集器本机实采）]** ①非管理员下 `win_task` 静默 `empty`（Tasks 目录不可读被吞）→ 不可读条目计数并降级；②Prefetch 不支持 MAM（XPRESS Huffman）压缩 → 纯 Rust 解码（系统 `RtlDecompressBufferEx` 在部分版本原生崩溃）；③`sys_process` 两种进程权限一次申请致约四成进程详情全空且记 `ok` → 受限查询与内存读分两段、提权启用 SeDebugPrivilege、缺口计数入降级原因；④`raw_middleware` 扫到仅 SYSTEM 可读的 `WMI\RtBackup` 恒降级 → 跳过该子树；⑤`filetime_to_unix` 无 1970 年下限致 UserAssist 出现 1641/1700 年时间戳 → 负值返回空；⑥SAM 克隆检测的文档表述 → 改为「需 SYSTEM」。
- **[COL-07，已修复 2026-11-25]** SAM 克隆检测曾把账户 RID 子键按十进制解析（实际是 8 位十六进制），读得到键也检不出克隆 → 抽出 `sam_rid`（要求恰好 8 位十六进制，`Names` 等键跳过）并补单测。
- **[COL-08，未实装]** 管理员令牌启用 SeBackupPrivilege + `REG_OPTION_BACKUP_RESTORE` 可读 SAM 账户 F 块（实测可行），但被 Kaspersky 21.22 行为检测判为 `PDM:Trojan.Win32.Generic.nblk` 并删除可执行文件；采集器自身（含 SeDebugPrivilege）未触发任何记录。采集器因此不读 SAM 账户数据；如需启用，须显式开关并先由主机管理员把采集器加入安全软件的信任/排除项。
- **[COL-09，已修复 2026-11-25]** 采集器的测试只创建不清理临时目录（全量管线测试还把 `bundle.tlsc.zip` 直接写在系统临时目录下），失败即在 `%TEMP%`、`/tmp` 留下目录 → 统一改用 `tl_core::testutil::TempRoot`（离开作用域自动删除，断言失败展开时同样生效），覆盖 30 处目录创建；两个平台各做过故障注入。
- **[COL-10，已修复 2026-11-25]** `sys_process` 非管理员下系统服务进程的创建时间为空（实测 139/392）→ 直接读不到时查一次 WMI `Win32_Process` 补全（进程号与映像名都对上才采用），降级原因里给出补全数量，进程行字段不变。**经提供程序的 WMI 查询（`root\cimv2` 下的 `Win32_*`）必须先 `CoSetProxyBlanket` 设模拟级别，否则 `ExecQuery` 返回 `WBEM_E_ACCESS_DENIED`**（本机实测，提权也一样；不经提供程序的 `root\subscription` 查询不受影响）。
- **[COL-11，已修复 2026-11-25]** `sys_info` 的补丁清单查询因同一原因在本机一直静默失败（`patches` 字段在历次采集包里都不存在，提权也一样，且无任何标注）→ 补设模拟级别后恢复（实测 5 条，与独立查询一致）；该查询耗时约 1 秒。
- **[TLSC-01，已修复 2026-11-25]** 采集器（TLSC）未给出时间的事件入库记为 0（`tlsc.rs` 对空 `ts` 取 0），Windows 与 Linux 的统计和导入时写入元数据的批次时间范围此前取裸 `MIN(time)`，起点被拉成 0（database / memory / forensics 早已带 `time > 0`，这两处是漏改）→ 统计加 `WHERE time > 0`，导入累计只计有效时间；无时间事件照常入库与计数，整批无有效时间时仍为 `[0, 0]`。**存量批次不处理**：元数据是导入时写下的，重新导入后才生效（统计是查询时现算的，旧批次立即正常）。本机非管理员与提权两个采集包各有 1662 条无时间事件（控制台历史 1462、UserAssist 176、自启动注册表项 19、账户 5），修复后时间范围起点为库内真实的最早时间。
- **[TLSC-02，已修复 2026-11-25]** 7 处把时间戳格式化成文本的位置不判 0，无有效时间被渲染成 1970 年：主机关联研判的主机清单（实测提示里出现 `1970-01-01 00:00 ~ …`）、溯源研判提示、内存取证与主机取证的研判文本、中间件自动研判、溯源理由里的两处成功登录时刻 → 统一对不大于 0 的时间输出 `services::UNKNOWN_TIME_TEXT`（「未知时间（无有效时间戳）」，与 `event_time` 共用），有效时间的格式不变。
- **[TLSC-03，已修复 2026-11-27（单机 + Web 双端）]** ①**事件列表三态筛选与排除提示**：Windows/Linux/数据库事件查询新增 `timeMode`（`all` 默认 / `include_undated` 时间窗内混排 / `undated` 仅看无时间戳）并在返回体附 `undatedCount`，前端设时间窗排除无时间行时展示提示与一键切换按钮；Web 端 `investigation.js`、`InvestigationViews.java` 与共享契约夹具同步支持 `timeMode` 参数；②**超级时间线排除提示**：单机 `timeline.rs` 与 Web `Readers.java`/`Cross.java` 维持 `time > 0` 不伪造时间，新增按非时间条件统计 `undated` 与 `undatedCount`，两端 `Timeline.tsx` 显式提示未纳入时间线的无时间条数；③**Windows 溯源锚定与 WMI 规则**：`trace/engine.rs` 抽出共享 `batch_snapshot_anchor`（与 Linux 同口径：manifest `/run/finished` → `timeRange[1]` → `uploadedAt`），`gather_windows` 对 `time=0` 高危采集行按批次锚点入窗并附「不代表行为发生时刻」标注；新增系统规则 `w-wmi-subscription`（高危 / T1546.003 / persistence，种子 115→116，单机兜底表/种子与 Web `trace-rules-builtin-v1.json` 同步且 `TraceRules.initialize` 改 `INSERT OR IGNORE` 幂等补种）；Web `Analysis.traceSource` 同步给 Windows 投影目录透传 `manifest.json` 与 `meta.json`。
- **[TLSC-04，已修复 2026-11-27（单机 + Web 双端）]** ①单机 `entity.rs` 与 Web `Readers.java`/`Analysis.java` 的小时分布查询均加 `time > 0` 排除无时间事件（不再产生 `hour=0` 桶）并透出 `undatedCount`；同时修复单机 `entity.rs` 对中间件表 `MiddlewareAccessLog` 硬编码 `time` 列（实际列名为中文 `时间`）致聚合静默失败的既有缺陷，以及 `kind == "host"` 顶层摘要与 Web 端对齐；②单机 `Entity.tsx` 全量修复 7 处字段契约错配（`account`→`user`、`key`→`value`、`ua`→`uas`、`hosts` 为字符串数组、多批次 `rowKey`、补齐关联账号/IP 与 `host` 视图）；③两端新增纯函数 `entityHelpers.js::aggregateHours24`，将后端 Unix 整点时间戳按本地时区聚合为 0~23 时展示并在卡片角标显式提示无时间戳事件数。
- **[TLSC-05，已修复 2026-11-30（单机 + Web 双端）]** ①**Excel 导出时间列**：单机 `services/export_excel.rs`（覆盖中间件/Windows/Linux/数据库/内存取证/主机取证 `"time"` 列）与 Web `ExcelExport.java`（覆盖 Windows/Linux/中间件访问/数据库首列）统一将有效 Unix 秒格式化为本地时间 `YYYY-MM-DD HH:MM:SS`，`time <= 0` 或空值写「未知时间」（不再输出裸 Unix 秒或 `0`）；②**全局检索样例时间前缀**：单机与 Web 前端共享纯函数 `cross.js::searchSampleTimeLabel`，`Search.tsx` 对无有效时间戳样例显式展示 `未知时间 · ` 前缀；③**多主机会话覆盖范围**：单机 `services/deep_session.rs` 改调共享 `services::format_time_range` 将 `meta["timeRange"]` 渲染为可读本地时间范围（无效端写「未知时间（无有效时间戳）」，不再原样输出 `覆盖=[…]`）。说明：UserAssist 的无时间行（本机 176/435）因注册表最后运行时间字段本身为 0 或无效值，非采集器缺陷，已在 TLSC-06 分级研判中排除并单独说明条数。
- **[TLSC-06，已修复 2026-11-25]** 分级研判的「可疑计划任务 / 可疑下载 / 非常规目录执行」三节、EDR 锚点关联活动、时间窗活动行、同日动作、智能体工具 `artifact_rows` 与落地时间线，此前都按旧格式采集包的来源文件名（`%taskschedule%`、`%download%`、`%lastactivity%`、`'LastActivity.json'`）和旧格式摘要短语取数；TLSC 事件来源名是 `tlsc:win_task` 这类，对不上 → 对采集器包恒为 0 行。→ 新增 `services/event_source.rs` 来源归类模块（任务/下载/最近活动/安装四类，集中定义旧格式文件名模式 + TLSC 来源名与摘要标记），上述取数点统一改用；`run_judge` 兼认 TLSC 摘要（执行痕迹/UserAssist）；**无执行时间的 UserAssist 行候选阶段排除并单独说明条数**。真实采集器包复验：susDownloads/susRuns 由 0 → 各 40 行，无时间 UserAssist 176 条渲染说明。Web 侧同型缺口见 WEB-003。
- **[TST-01，已修复 2026-11-25]** `tlsc_ln_persist_events_and_rules` 在默认数据根（测试程序所在目录）下打开 `db/config.db`，依赖 `target/debug/deps/db/` 已被别的测试建出；目录不存在时单独运行必失败 → `trace/rules.rs::open()` 先 `create_dir_all` 再开库（与 note/config_rules/host 等同口径），删目录后单独运行已通过。
- **[TST-02，已修复 2026-11-25]** 平台测试只创建不清理临时目录（与采集器 COL-09 同类）：集成测试与 core 单元测试约 67 处创建点，成功结尾才删、断言失败即留 → `tracelens-core` 新增 `test-util` 特性与 `testutil::TempRoot`（Drop 式守卫，展开时同样清理；`adopt` 接管既有路径、`AsRef<Path>` 兼容 `std::fs`），仅 dev-dependencies 启用，`compile_error!` 双向探针确认生产不含；48 处接入守卫、6 个返回路径的辅助函数改返回 `TempRoot`（守卫活在调用方）；进程级共享根（pending_tasks_acceptance）改进程号命名 + 启动清历史。350 项全过、故障注入无残留。
- **[TLSC-07，追查记录 2026-11-25]** Linux 采集器包（build 机普通用户实采）无时间事件 833 条：启动脚本 307、服务单元 343、计划任务 46、账户 35、持久化 33、SUID 26、网络 21、命令历史 10、主机信息 8；根因与 Windows 同（空 `ts` 入库记 0）。TLSC-01 修复在真实 Linux 包上生效（时间范围起点为库内真实最早时间）。与 Windows 的关键差异：Linux 溯源有 `snapshot_anchor` 把无时间持久化行挂到采集时刻并标注「不代表行为发生时刻」（真实包取到 3 条），Windows 无此机制（见 TLSC-03）。
- **[WEB-003，已修复 2026-11-25]** Web 版无时间事件处理（追查 + JUnit 实测后修复）：①`Statistics.java` 统计时间范围改 `MIN/MAX(nullif(time,0))`（与单机 TLSC-01 同口径）；②`Evidence.java` Windows 改与 Linux 对称——统计 `unknownTimeCount`、时间范围用 `nullif` 排除 0；③来源名缺口（同 TLSC-06）：新增 `EventSource.java` 归类助手，`WindowsQueryService`/`PilotWindows` 的 sourceFile 过滤支持 `category:` 前缀按类别取数（认旧格式文件名 + TLSC 来源名），`TieredTools`/`CustomerTools` 的 artifact_rows task/recent 改用 `category:task`/`category:run`；④Windows/融合/分级/多主机提示词补「时间 0 表示未知，不可用作否定依据」。Java 侧无 epoch→日期格式化（不出 1970），前端 `dateTime` 与单机一致（0→「—」）；超级时间线 SQL+Java 双重排除（保持）。新增 `WebUndatedTimeFixTest` 3 项，`mvn test` 154 项全过。

## 设计决策记录

1. **License 机制整体移除**：自研工具不携带原版 NaCl box 校验与任何破解产物。
2. **采集器 JSON 双来源**：Windows 上传同时接受 .evtx 与采集器 JSON；事件型映射进 windows_event，快照型只记录不入库；未知 JSON 走通用键值映射容错新版本。
3. **LLM prompt 自写**：原创中文 prompt，不复制原版文本；客户端禁用 `danger_accept_invalid_certs`。
4. **批次目录设计**：每次上传生成 `data/<module>/<uuid>/`，独立 db，天然隔离可整体删除；批次 ID 命令层 `[A-Za-z0-9-]` 白名单防路径穿越。
5. **导入期 PRAGMA 优化**：journal OFF + synchronous OFF + 大 cache + temp MEMORY，收尾恢复并建索引。
6. **BLOB 列原始字节语义**：URI/Refer/UA 存原始字节，展示 lossy 解码，避免转码破坏证据。
7. **前端 React + Ant Design Pro**：单机与 Web 统一 React 19 / Ant Design Pro（Umi Max）；图表用 ECharts；Vue 3 / Nuxt UI 已移除。单机传输层为 Tauri invoke 字面量分派表（services/transport.js）。
8. **时间语义**：combined 类带时区偏移按绝对时刻入库；iis/未知格式按本机时区解释；time=0 用采集完成/批次末条/上传时间锚点并标明非行为发生时间；未知时间明确展示而非渲染为 1970 年。采集器（TLSC）未给出时间的事件入库记为 0：批次时间范围（统计与导入元数据）只统计有效时间，研判与清单文本把不大于 0 的时间当作「未知时间」而不渲染成 1970 年（2026-11-25，TLSC-01/02）。
9. **不采用厂商白名单降噪**：病毒会伪装知名厂商签名，按厂商排除必放走真凶；噪声靠标记行附签名 + 研判层结合路径/威胁情报复核。
10. **双应用独立发布**：tracelens-single 与 tracelens-web 互不引用、不依赖根目录共享源码，各自完整源码与构建依赖；Scanner/内存取证/主机取证/内存马/整目录备份还原仅单机保留。
11. **调查路径轻量状态**：URL 只负责本次跳转意图，sessionStorage 按模块/批次保存筛选、页签和分页且 URL 预填优先；不整页 keep-alive，不缓存事件结果、证据正文或研判结论，避免陈旧证据与大型状态驻留。Web 端（2026-11-24）为多人协作取「现场持续同步到地址栏」：地址栏即分享链接，链接带参按链接、无参才恢复现场；退出或失效清空，主动退出不带回跳目标；两端口径一致的部分是只存输入状态、不存结果，以及权限不依赖 URL。

## 约定与红线

- **离线红线**：图标/组件构建期内置，杜绝运行时外联（Iconify API 等）；取证环境无网络假设。
- **安全单一事实源**：`safety.rs` 的 `valid_batch_id`/`safe_entry_name` 收敛批次白名单与 zip 条目校验；还原与上传同口径拒越界条目（含反斜杠/盘符/ADS）。
- **密钥处理**：apiKey/TI key 不明文回传前端（掩码 + hasKey + 留空保持）；Web 用 `TL_SETTINGS_KEY` AES-GCM 服务端加密，副本间共用，轮换前先重存全部密钥。
- **规则一致性**：trace_rule 种子 / detect_rules 内置兜底 / 存量库条件迁移三处严重度与判据一致，单测双向比对防漂移；用户规则（is_system=0）永不触碰。
- **证据完整性**：有限采样不得作全量强否定；截断/跳过/未认领/读取失败显式上报（健康度 + file_reports），禁止静默 0 入库。
- **文档同步**：代码变更最后一步同步更新本 AGENTS.md；历史记入 docs/changelogs.md。

## 文档导航

- [docs/changelogs.md](docs/changelogs.md)：完整历史变更日志（正序条目 + 演进专题叙述）。
- [docs/api.md](docs/api.md)：单机 Tauri 命令完整清单。
- [docs/操作手册_Web_Docker部署.md](docs/操作手册_Web_Docker部署.md)：Web 版联网构建、离线交付、初始化验收、备份恢复与升级（含验证状态与实测记录）。
- [docs/操作手册_单机应用生成.md](docs/操作手册_单机应用生成.md)：单机版 Windows 安装包、macOS 应用与采集器的构建、测试与交付清单（含已知坑与验证状态）。
- [tracelens-single/README.md](tracelens-single/README.md) / [tracelens-web/README.md](tracelens-web/README.md)：两应用构建与运行细节。
- [tracelens-single/collector/README.md](tracelens-single/collector/README.md)：采集工具构建/用法/发布打包。
- `docs/materials/日志/`：真实包回归测试素材（缺失自动跳过）。
- `task_progress.md`：开发进度记录。
