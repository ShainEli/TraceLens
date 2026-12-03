# TraceLens 开发进度

# Web 调查路径连续化批次 1——2026-11-24 完成并通过用户验收（验收修复见下；批次 2 服务端保存视图进行中）

- **范围**：纯前端，分支 `feat/web-investigation`（自 master 新建）。对齐「调查路径连续」而非单机功能清单；P2 明暗主题不做；EDR 仅作跳转目标与恢复对象；客户多主机会话页不纳入。
- **入口与动作**：`Pivot.jsx` 提供行内可点击主体值与全局右键菜单单例（经 `app.tsx` `rootContainer` 挂载），两处共用 `pivot.js` 一份动作定义：过滤本批次 / 全局检索此值 / 查看实体档案 / IOC 查询 / 设为溯源锚点 / 超级时间线此值 / 前后 ±30 分钟 / 复制；按值的类型与当前构建可用的目标页裁剪。时间单元格提供 ±30 分钟可见入口。
- **预填与定位**：五工作台、全局检索、超级时间线、调查与协作（实体档案 / 本地溯源 / IOC）均可按链接预填；落地即查询的仅事件查询与超级时间线，其余只预填。时间线、检索样例、实体、溯源结果与证据抽屉的「在批次中定位」落到所属批次，带 ±30 分钟时间窗与主体筛选，命中行高亮并滚入视野。
- **现场与链接**：`investigation.js` + `useInvestigationState`。链接带了本页参数即完全按链接，否则恢复本标签页现场；筛选、页签、分页、时间窗、检索词、EDR 表与视图均可恢复，经 `replaceState` 持续同步到地址栏；页头「复制调查链接」。登出或登录失效清空现场，主动退出不带回跳目标；登录回跳只接受站内模块根路径。不缓存事件结果、证据正文或研判结论。
- **测试中修复 8 处**（均为本轮新代码）：切批逻辑清掉链接条件、同页跳转不生效、EDR 两个钩子争用 `q`、时间列按钮丢失、行内菜单缺时间片、时间线新增列挤出证据列、EDR 检索框不回填、退出登录带回跳目标。
- **验证**：前端 `node --test` 90 项（+25）、`TL_UNIFIED=1` 构建通过。独立临时栈（PG/MinIO/Spring/网关，端口与容器名均与既有约定错开，测完已拆除）上以管理员与只读两个身份实测 30 余条路径：登录回跳、行内与右键菜单、过滤本批次、跳时间线、定位高亮、浏览器后退还原、复制链接与新标签页还原、只读角色与无权批次提示、全局检索、溯源锚点与线索高亮、实体档案、页签与刷新恢复（中间件 / EDR）、同页跳转、Windows 详情抽屉、退出清场。
- **未覆盖**：主体单元格自身的右键处理（浏览器工具不支持真实右键）、剪贴板回读、中间件错误页签内过滤、主机与工件面板入口、EDR 作为定位目标的真实行。
- **顺带发现的既有问题（未在本批处理）**：①全新部署的 note.db 缺 `host`/`host_batch`，实体档案有命中时 `entity_profile` 返回 503（后端启动与 Docker 引导工具都未建这两张表）；②ProComponents 表单默认 `autoFocusFirstInput`，工作台加载后被滚动到查询表单；③1440 宽度下中间件 URI 列过窄、Windows 表操作列需横向滚动。

# Web 调查路径批次 1 验收修复——2026-11-24 完成

- **触发**：用户验收批次 1 通过，并报告用 `docs/materials/日志` 物料上传报 `api.upload is not a function`；同时选定处理上述既有问题②③，①并入批次 2。
- **上传入口**：统一构建里 `api.js` 只在中间件页挂上传函数（旧试点限制残留），服务端统一模式五模块都允许上传。`createPilotApi` 增 `unified` 标志、`useWorkbenchSession` 透传 `pilotUnified`，五模块都挂上传生命周期，旧试点口径不变；新增单测锁定。
- **加载不自动滚动（WEB-002 销项）**：事件查询/模糊/EDR 表单显式 `autoFocusFirstInput: false`。
- **窄屏表格**：中间件时间/IP/方法/状态码收窄、URI 保 250 最小宽、时间单元格固定两行（日期/时间+时钟）、「查看证据」固定右侧，1440 宽关键列全可见；Windows 收窄次要列后「查看详情」固定右侧、摘要仍可见；Linux/数据库列多，固定操作列会挡摘要，维持不固定。
- **开发期 useForm 警告**：检索/时间线/IOC 表单回填改为表单渲染后才执行（分别按跨模块状态/可用标志/可写角色守卫）。
- **验证**：前端 `node --test` 91 项（+1）、隔离副本 `TL_UNIFIED=1` 构建通过（不覆盖用户开发栈正在用的 `.cache/unified`）。独立临时栈浏览器实测：页面上传 Linux 物料 449 条、中间件物料 35 条成功，加载停页首，中间件/Windows 关键列完整且操作列可点；用户 :8000 开发栈（热更新）检索/时间线页控制台零警告。上传经页面文件输入框触发应用自身代码验证（浏览器工具的文件选择对话框受限）。
- **待办**：WEB-001（全新部署实体档案 503）已在批次 2 根治（启动幂等补建 `host`/`host_batch`）。

# Web 调查路径连续化批次 2（服务端保存视图）——2026-11-24 完成（待用户验收）

- **范围**：批次 1 验收通过后落地有归属的服务端保存视图 + WEB-001 根治。分支 `feat/web-investigation`。
- **后端**：note.db 新增 `investigation_view` 表；`InvestigationViews` 服务 `view_list/get/save/update/delete`，归属沿用应急笔记模型（仅本人/归属客户，写需 responder/admin，改归属仅创建者与管理员），写入沿用笔记请求指纹防重放与审计。视图即「路径 + 查询串」分享链接；服务端校验路由白名单、参数白名单/长度/数值范围，带 batch 须对保存者可见。`PilotController` 分发、网关白名单加 `view_*`、`customer_delete` 关联检查纳入新表。
- **WEB-001 根治**：`CollabStore` 启动幂等补建 `host`/`host_batch`（与桌面端 H0 同构），全新部署实体档案命中不再 503。
- **前端**：`views.js` 纯函数 + `SavedViews.jsx`（页头「调查视图」下拉保存/打开/复制短链；协作页「调查视图」管理页签重命名/改归属/删除）+ `useViewResolver`（`?view=` 短链解析，挂 `useWorkbenchSession`）；`api.js` 增 `viewCommand` 放行（所有调查页可用）；协作页签白名单加 `views`。
- **共享契约**：`tracelens-web/tests/fixtures/investigation-view.json`，后端 `InvestigationViewsTest` 与前端 `views.test.mjs` 共用，防校验漂移。
- **验证**：后端离线 151、新服务 7、迁移空库 6、导入/查询/队列门控 63 全绿；前端 node 97（+6）、隔离副本统一构建通过。临时栈浏览器实测：页头保存（捕获 batch+user 现场）、`?view=` 跨页短链跳回现场、管理页签列表/编辑弹窗、管理员改归属到客户、只读无保存/编辑/删除但可打开客户视图、坏路径 400、只读保存 403、实体档案 200。
- **说明**：构建在隔离副本进行（不覆盖用户开发栈 :8000 正在用的 `.cache/unified`）；Mimosa 提交钩子无完整扫描结论（非安全通过）。

# 单机调查路径连续化——2026-11-23 完成（原生 UI 自动化权限待补）

- **跳转连续**：统一 hash 路由查询解析，修复全局检索批次链接丢失目标；右键溯源携带模块/批次/IP/锚点，溯源实际传递 `batchId`，证据可回跳 Windows/Linux/中间件/数据库的批次、时间窗和主体。组合规则证据缺少批次字段时回退当前溯源批次，EDR/forensics 不错误跳到 Windows。
- **轻量现场**：新增版本化 sessionStorage 状态层，URL 显式预填优先。五模块保存批次/页签，事件保存查询模式/筛选/模糊词/分页，EDR 保存表/DNS/网络视图与分页，检索、时间线和溯源保存查询上下文。仅保存输入状态，不缓存事件结果、证据正文、LLM 结论或上传任务；返回后重新执行只读查询，溯源和 LLM 不自动重跑。
- **实测修复**：非中间件 StructuredForm 补上表单实例；空数值筛选不再被 `Number(null)` 转为 0；表单恢复与表格查询保持一致。
- **验证**：单机 Node 20 项、Rust workspace 全量回归、React 生产构建通过。浏览器实际完成筛选→第 2 页→全局检索→原批次、统计页签往返、时间线恢复、事件→溯源→证据回跳、中间件时间桶、EDR DNS 第 2 页及损坏存储回退。隔离 macOS `.app` 启动成功，实际 Tauri 命令返回 `TRACE_OK evidence=1 scannedWindows=1 selectedBatch=batch-a` 与 `EVENTS_OK total=4`。
- **边界**：全量 `typecheck` 仍有其他既有页面类型错误，本次触及的 Trace/Timeline/Search 无新增报错。macOS 拒绝屏幕录制和辅助访问，未自动点击原生 WKWebView；浏览器交互与真实后端分别验收，未声称原生 UI 自动化通过。Windows NSIS 实机复核仍待。

# 现役 Stage 标识清理与 Web 根 URL——2026-11-23 完成

- **代码命名**：Web 端 54 个生产 Java 类、20 个测试类及两端 React 同族模块删除 `Stage2`～`Stage6` 前缀；方法、变量、导入和测试文件同步更新。环境变量按业务改为 `TL_UPLOAD_*`、`TL_WORKBENCH_*`、`TL_ANALYSIS_*`、`TL_UNIFIED*`，避免机械删除后产生同名开关。健康检查与响应头同步使用 `analysis*`、`customerAnalysis`、`unified`、`settings` 和 `X-TraceLens-Analysis-*`。
- **数据迁移**：新增 `LegacyNamingMigration`，在 PostgreSQL 启动事务/advisory lock 与 note.db 写事务中幂等迁移表、索引、约束和 retained schema；另迁移缓存 receipt/member 标记及报告目录。新旧对象同时存在即失败，避免覆盖。旧名仅在迁移器、迁移测试和历史留档中保留；冻结 VM 辅助键 `TL_STAGE5_VM_MODULE` 为明确兼容边界。升级须备份、排空任务并协调发布，详见 `tracelens-web/README.md`。
- **根 URL**：Umi `base/publicPath` 与前端链接统一为 `/`，设置入口 `/settings/`；网关先处理 `/api/**`，其余路径提供静态文件和 SPA 深链回退。旧 `/react/*` 以 302 保留查询串跳转，不修改后端 `/api` 路径。
- **自动化验收**：Spring 常规 `mvn -o package` 144 项执行、0 失败（45 环境门控跳过）；独立 PostgreSQL 初始化后全套 164 项、0 失败、0 跳过，含全量旧表映射、真实旧名迁移、二次启动与 retained schema 回滚（NamingMigration 6/6）。Web React 65 项、单机 Node 16 项、Rust 339 项全过，Web 类型检查及两端生产构建通过，Python 网关 2 项测试通过。现役源码残留仅为迁移器/测试/冻结兼容键，构建 HTML 不含 `/react/`。
- **端到端验收**：使用独立 PG/MinIO、受控管理员与本地模型，完成登录、Windows 上传、1 条事件查询、研判 SSE 与历史、viewer 设置 403、批次删除；20 个功能/登录/静态 URL 全为 HTTP 200。浏览器确认旧 `/react` 登录链接保留 batch 跳转、受控登录、根路径、设置、Linux 与中间件后，被用户手动接管，未继续其余页面，未声称浏览器全量验收。测试栈、对象和临时目录已清理，原有容器与数据未改动。
- **验证边界**：单机生产构建通过；`typecheck` 先遇既有 `publicPath` 开发校验，按官方提示临时调整后仍报告大量既有页面类型错误，原配置已恢复，未声称该项通过。本轮未执行 commit/push；并行提交与高级交互改动均已保留。

# Web 设置页面交付——2026-11-23 完成

- **统一设置页**：新增 `/react/settings/` 及登录入口，管理员可见。页签包括用户与审计、中间件解析规则、溯源/检测规则、模型平台、威胁情报与运行策略；业务页的解析规则与研判平台设置入口在统一构建中跳转新页，旧试点保持原弹窗与行为。
- **权限与规则**：用户/角色/启停/客户授权复用既有 Spring 管理命令；中间件新增编辑、删除和真实解析器试解析，保留 `snapshot-v1` 字段与任务快照隔离；统一规则使用版本化 115 条系统种子初始化 `config.db`，支持 CRUD、组合引用校验、修订冲突及规则包导入导出。
- **模型与 TI**：`stage5_models` 增加 `base_url/secret_ciphertext/is_default`，新增 `TL_STAGE6_SETTINGS_KEY` AES-GCM 密钥保护，接口仅返回 `hasKey`。单批次、融合、分级和客户多主机会话均按每次研判的平台修订快照选择端点与密钥；在途配置更新不换端点。统一 IOC 查询接入页面 TI 配置，`insecure` 仅对 TI 生效。
- **自动风险**：新上传成功后按开关执行既有风险重跑并发送 `risk-scan-done`；失败只审计/告警，不改变成功导入。整目录备份还原、vol3/plaso、内存马和 Scanner 仍仅留单机。
- **验证**：Spring `mvn -o package` 138 项执行、0 失败、43 项环境门控跳过；React `node --test tests/*.test.mjs` 62 项全过，类型检查与 `TL_UNIFIED=1 npm run build` 通过。真实 8082/18081 实例 API 验收通过：自定义模型成为默认并完成本机受控研判，TI 保存且密钥不回传，风险开关往返，统一规则创建/启停/删除与导入导出，中间件更新/删除，viewer/responder 设置 API 均 403。管理员内置浏览器五页签渲染正常；非管理员浏览器实测因用户接管中断，权限由 API 与代码测试覆盖。测试用户、模型和规则已清理；合成 Windows 批次 `83d728b1-71a0-4405-ba8a-752e98a3ce2f` 的删除命令因 `Batch data unavailable` 返回 503，未强行物理删除。

# 单机前端 React 重写收官 + Vue 整体移除——2026-11-23 完成

> 路线图最后一步：单机端 17 视图全量 React 化 → 真实 Tauri 离线验收（含 Scanner）→ 一笔 git rm Vue。至此「全仓库移除 Vue」的单机侧前提达成。

## 交付（分三批 + 收官）
- **批次 1**：五模块工作台（移植 react-web Workbench/EdrConsole/inspection/events）+ Tauri invoke **字面量分派传输层** + 上传面（plugin-dialog + `{module}-upload-progress`）+ LLM 流式（llm-stream）+ SingleAiPanel。
- **批次 2**：Scanner（任务/规则/命中明细）、内存取证、主机取证（共享 MemoryForensics）、内存马检测、IOC（单条/批量/历史/TI）。
- **批次 3**：Trace 攻击溯源、Customer 目标管理、Entity 实体档案、Home/Settings 完整化、Markdown（markdown-it+DOMPurify）+ AnalysisHistory。
- **收官**：真实 Tauri 进程**契约自检 36/36 全绿**（自检路由用与页面一致的 command() 逐条调后端，校验参数↔契约）；修复 2 真实 bug（Timeline 缺 pilotCross 守卫致加载崩溃、Home add/update_note 漏 Note.id）；**Vue 整体 git rm**（58 文件）；tauri.conf 重指向 dist-react、根 package.json 去 Vue 依赖；dist-react/.umi 转 gitignore。

## 验收
- 真实 Tauri 契约自检 **PASS 36 / FAIL 0**（含 Scanner 提交、各模块明细/统计、溯源、实体、笔记/客户增删）。
- React build ✓ · cargo check --workspace ✓ · `npm --prefix frontend-react run build` 从根可用 ✓ · 根 npm install 剪除 296 个 Vue 包。
- SSRF 扫描标记=误报：桌面前端非服务端；应用层 fetch 清零；Umi request 插件禁用（plugin-request 移除）；残留 `modifyServerLoaderRequest` 为框架不可达死代码。

## 边界与遗留
- **本提交仅含 tracelens-single + 根 .gitignore**；tracelens-web/spring-import 存在**并行开发线**改动（Stage6Settings/RiskAutomation/SecretBox/TraceRules 等），未纳入本提交。
- 高级交互（右键 Pivot、图表框选、i18n、明暗主题、中间件规则新建/M21 编译器、报告导出打开）为后续打磨项，不影响主干。
- Windows NSIS 实机打包复核仍待（macOS 侧已验证构建链）。

# 终态拆分——2026-11-23 完成

> 阶段 6 收官后按既定决策执行：仓库拆为 `tracelens-single/`（单机）与 `tracelens-web/`（Web）两个独立应用目录，各自完整源码与构建依赖、互不引用、不依赖根目录共享源码。

## 迁移清单（全部 git mv，历史保留）
- **tracelens-web/**：`spring-import/`（统一实例后端）+ `react-web/`（AntD Pro 前端）+ `deploy/`（unified_gateway/unified_vm/data_transition/local_provider，自 stage6 迁入）+ 独立 README。
- **tracelens-single/**：`src/`（Vue 前端，React 重写属后续任务）+ `src-tauri/`（Tauri 壳 + tracelens-core + tracelens-parser）+ `collector/`（TL-Collector）+ 前端工程文件（package.json/vite/index.html/public）+ 独立 README。
- **根目录**：`AGENTS.md`/`README.md`/`task_progress.md`/`docs/`/`deploy/stage1~5`（历史验收脚本，留档）+ `LICENSE`。
- 路径关键点：`tracelens-core → ../../../collector/crates/tl-core` 相对路径在共同下移一层后**不变**；tauri `frontendDist: "../dist"` 由单机侧 `npm run build` 重建生成。

## 拆分后独立验证
- 单机：`cargo check --workspace` 零错（清 target/debug/build 后旧绝对路径缓存消除）+ `cargo test` **339 通过 0 失败** + `npm run build` 7.4s 产出 dist（auto-imports/components.d.ts 随构建再生）。
- Web：`mvn -o package` 通过 + `TL_UNIFIED=1 npm run build` 零错误（.cache/unified 全路由）。
- CI：`.github/workflows/ci.yml` 全路径更新（单机测试/采集器/前端/clippy → tracelens-single/*；新增 web-build job → tracelens-web/react-web，TL_UNIFIED=1）。
- 根残留清理：旧 dist/dist-web/根级 vite 等前端文件清除；node_modules 随单机侧物理迁移。

## 遗留
- 单机前端 React 重写（选型已定 React+AntD Pro；完成后全仓库移除 Vue，含离线验收含 Scanner）——后续独立任务。
- 经典 Web 历史规则/任务/命中明细保全与 `deploy/stage1~5` 去留，随单机前端重写一并处置。
- 本地运行栈（127.0.0.1:18080 统一入口）与 podman 容器不受拆分影响（脚本已随迁 tracelens-web/deploy/）。

# 阶段 6 切流下线（本地直接运行形态）——2026-11-23 完成

> 用户决定：不使用隔离 VM，整个项目在 macOS 本机直接运行，PG/MinIO 走 podman；VM 留给 Windows 开发环境。轮 1′–3′ 为本地化验收。

## 交付（未提交，待用户指示）
- **统一实例（Spring，加法式 `TL_STAGE6_UNIFIED` + `TL_STAGE6_MODULES`）**：`Stage5Mode` 部署级单例 + `forModule()` 按模块视图（fusion/tiered 锁 Windows）；新增 `Stage5Stacks` 工厂（每模块一套 Model/Runs，生命周期工厂接管）；`Stage5Controller` 改 `/api/{module}/analysis` 路径分发；`PilotController` 放宽试点不变量 + `govern()` 多模块 + healthz 上报 `stage6Unified/stage5Modules`；`Stage5CustomerMode` 同步放宽；`Stage2Queue` 多模块化（`module = ANY(?)` 认领、任务自带模块、reserve 按模块幂等、`serves()/servedKeys()`）；`Stage3Rules` 与 Stage5 共存；`Stage5Transport/CustomerTransport` 统一模式允许运营方端点（http/https，legacy 试点保持 loopback）。已关账试点 flag 组合行为零影响（`Stage6UnifiedModeTest` 6 项互锁）。
- **React 统一构建**：`config.ts` 增 `TL_UNIFIED=1`（全 define 开、`.cache/unified`、全 9 路由页面）；`Workbench` 规则按钮解除与 Stage5 互斥；模块级门控保留在 api.js 运行时。
- **规模护栏参数化**（真实大库暴露）：`TL_STAGE3_WORKBENCH_TIMEOUT_SECONDS`（默认 25）、`TL_STAGE3_WORKBENCH_RESPONSE_MB`（默认 32，52 万进程树实际 100MB）、网关 `MAX_REPLY` 512MB。
- **deploy/stage6/**：`unified_vm.py`（统一 flag 集单一事实源）、`unified_gateway.py`（全 allowlist：全命令集+五模块分析流+customer+上传分块透传+SSE 中继）、`data_transition.py`（note.db 拷贝指纹/Scanner 定位/密钥存在性，JSONL 证据）、`local_provider.py`（本地受控研判 provider）。
- **删码**：`git rm` `src-tauri/crates/tracelens-server`（Axum 全部）+ workspace member + `deploy/Dockerfile`/`docker-compose.yml`（Axum 部署件）。桌面 root package 从不依赖 server（NSIS 不含），删后 workspace `cargo check` 零错、**339 通过 0 失败**（原 390 差额 51 = server 自身测试随码退役）。

## 本地验收（真实样本，全对历史基准）
- Linux `kube-node3` TLSC 包全链（网关 multipart→幂等任务→worker→parser→PG→查询）：**449 事件 = 基准**；stats/host_summary/process_tree（82/2/1 风险）✓。
- EDR `datasrvnew.db` 62MB：**processes=523,387、net=1318 = 逐表基准**；dns=498；进程树 200/100MB/9.1s，**5,748 边全生效**（Web 行级口径 vs 桌面 hash 去重口径，已知设计差异）。
- 研判流：`/api/linux/analysis/runs` SSE → 本地 provider 流式 → 历史落库 ✓；global_search 双模块 ✓；浏览器 UI 全 9 菜单渲染零错误。
- 冷启动：冷停→重启后批次/EDR 派生/研判历史全部存活（PG 持久）✓；`data_transition.py` 本地链路可运行。

## 环境事实（复用必读）
- 本机有截获回环的代理层：JVM 连本地 PG 需 `-DsocksProxyHost= -DsocksProxyPort= -Djava.net.useSystemProxies=false` + `localhost` + `sslmode=disable`（已固化 `/tmp/tl-stage6/run.sh`）。
- 本地栈：podman `tl-stage6-pg`(postgres:16@15432, db=stage6) + `tl-stage6-minio`(@19000, stage6/stage6-local-minio, 桶 tl-batch/tl-raw)；admin 账号 `admin/stage6-admin-local`（argon2 经 fat jar 内 crypto+bcprov+spring-jcl 生成）；入口 [http://127.0.0.1:18080/react/](http://127.0.0.1:18080/react/windows/)（网关→Spring:8081→provider:26785）。
- note.db 需预建 `customer` 表（经典 schema；Stage4CollabStore 只建自有表）——统一实例运维硬前提。

## 遗留
- 全部变更**未 commit**（18 改 + 6 新文件，沿用用户指示后提交惯例）。
- React 统一构建产物在 `react-web/.cache/unified`；VM 形态的 `unified_vm.py`/`stage6_acceptance.py` 现场迭代未做（改本地形态后不需要）。
- 经典 Web 的 Vue `src/` 仍保留（终态拆分 tracelens-single/web 属后续独立任务，单机前端选型已定 React+AntD Pro）。

# 阶段 5 客户多主机会话加固验收——2026-11-23 完成

> 隔离 VM 上的独立加固试点（端口偏移 +800，相对 26780 基线：ingress 27580 / A 27582 / compatibility 27583 / B 27584 / provider 27585），主试点 27480 全程未触碰。验收合同：A1 夹具语义修复后按 `snapshot → compatibility → reenter → reentry → 浏览器 → 60s 资源窗口 → verify-final` 顺序放行。

## 交付
- **代码归属（更正）**：产品侧加固随本分支交付——`Stage5CustomerController`／`Evidence`／`Model`／`Runs` 四个 Java 生产文件、`react-web/src/{AnalysisPanel,CustomerSession}.jsx`、新增 `coverageDisplay.js` 及 `Stage5CustomerRunsTest`／`coverageDisplay.test.mjs`／`stage5Customer.test.mjs`；**VM 首轮验收窗口用的是冻结产物**（JAR `5de8486b…`、React `2eda59c3…`），该窗口内唯一代码变动是验收夹具（批准选项 A1）：新增 `SCOPE_MODULES` / `MAX_MEMBERS=40` / `UUID_ID` 与 `identity()` / `members()` / `pinned()`；`snapshot()` 增 `'sourceBatches',source_batches`（34/34 行携带）；`compatibility()` 逐行判定「saved 非空且 ⊆ 当前成员」→ 200 且 markdown / coverage 逐字节一致，否则 403 并以独立 PG 计数证明历史仍在库，收尾 `record("actual-customer-compatibility-rollback",…)`。新 SHA-256 `1fc80b1f…`（旧 `d728c2ca…`），worktree / 加固根 / ops 三处一致；五个脚本 AST 通过，`git diff --check` 干净。产品严格成员授权语义不变（403 是加固规格内结果：钉扎成员搬移后历史留存但不可读）。
- **文档**：新增 `docs/阶段5客户多主机会话加固验收证据.jsonl`（原 17 行 + 本轮评审补丁追加用例）；`docs/Web平台演进规划.md` 尾部 `## 四十三、阶段 5 客户多主机会话加固验收（2026-11-23）`；`AGENTS.md` 三处（迁移状态 bullet / 测试条 / 变更日志）；本文件顶部本节。
- **证据**（VM `…/evidence/`）：`accepted-history.json`（34 行 61,581 B）、`final-resource-window.json`、`final-health.json`、`acceptance.jsonl`（33 行全 pass）、两张浏览器截图（145,292 B / 142,736 B，sha256 见 JSONL）；评审补丁追加 `final-resource-window-post-fix.json`、`transition-{baseline,reenter}-post-fix.json` 与 `browser-customer-history-revoked-tag.png`（141,050 B）。

## 验收
- `snapshot`：34 行，`withSourceBatches=34`；只读预演预测 22 可读 / 12 撤权 → **实测 `actual200=22` / `actual403=12`，`mismatches=0`**。
- `compatibility`：`{"blockedWrites":3,"case":"actual-customer-compatibility-rollback","histories":34,"readable":22,"result":"pass","revoked":12}`。
- `reenter` 8.241 s：profile=candidate、三端 200、`businessStateExact=true`、`staticAssetsExact=23`、available 7332→7200 MiB、PSI 0.0、换出 0、`onlyExpectedJvmsActive=true`、`oldProfile=compatibility`。`reentry`：cancelled `e72a026d-ce3b-43a1-9f55-1e6666a3592b`、pass。
- 浏览器（内置浏览器，`pilot-responder-a`）：客户列表仅 1 个；`/api/windows/analysis/history` 实测 404（网关允许清单只放 `/api/customer/analysis*`）；fusion 历史 `d7042e4a-4704-494e-88af-1a4bb648bd9f` round 5、两次增量（首段 120 ms / 总 202 ms）、覆盖五源全 available；agent 历史 `e3217ab7-c576-43be-9ecc-d997ecef6fed` round 6、1 轮 `windows_events` native、38 B 报告、13 个原生工具闻名；llmError 告警出现/消失闭环，最终 61→round 6、62→round 2（llmError 均 false）。
- 60 秒资源窗口（240 样本，60.255 s）：`resourcesPassed=true`、availableMin 7130 MiB、diskFreeMin 136175 KB、PSI full avg10 0.0、连续换出 0、OOM 0、容器 104、onlyActiveStage5=[A,B]。
- `verify-final`：35 入口健康、`old34Exact=true`、终态 {succeeded 34, lost 1, cancelled 3, revoked 5, local_fallback 3, failed 1, running 0}、successByMode {fusion 23, agent 11}、providerCalls 67（fusion 30 / agent 37，全授权、fusion 无重放）、34 历史 = 34 审计、staticAssets 23、`profileSwitchesExact=true`、夹具全 exact、OOM 0。

## 结论
- 加固验收已关账；阶段 6 未启动，主试点 27480 未触碰，未 commit / push。产品侧加固（Java / React / 单测）随本分支交付，VM 首轮窗口引用的是冻结产物；评审补丁 I-3 后已定向重部署到同一加固试点并复验（见下节）。
- 证据边界（已写入 JSONL）：浏览器控制台无异常**未直接读取**（内置浏览器无 console / network / evaluate，`mcp__chrome-devtools__*` 连的是另一 Chrome 实例），仅以刷新后 DOM 复核 + 网关结构性 404 + 服务端三方收据（PG 历史 / provider 调用 / 审计）作替代证据；浏览器→Spring 逐条 URL **无服务端访问日志**（网关 `log_message` 置空、容器无 Tomcat accesslog、`docker logs | grep /api/` 为 0 行），只能由响应内容与 PG / 审计一致性推断。

## 评审补丁 I-3 与定向重部署——2026-11-23

- **代码变更**：`Stage5CustomerRuns.history` 对 `authorizePinned` 失败的历史行保留元数据并置 `readable=false`／`revokedReason="members_changed"`（不带 markdown），有效行置 `readable=true`，`historyDetail` 仍 403；新增 `revokedReason()` 取代 `canReadScopedHistory` 布尔判定。前端新增 `stage5CustomerHistoryRow()`（`react-web/src/stage5Customer.js`），`CustomerSession.jsx` 把撤权行渲染为不可点击标签「成员已变更」并拦截 `showReport`。测试：`Stage5CustomerRunsTest` +2（撤权行保留元数据／有效行不误标）、`stage5Customer.test.mjs` +1（helper 五态）。
- **滚动部署顺序（UX 兼容，非授权放宽）**：撤权历史行元数据（`readable`／`revokedReason`）要求**先更新 React、再更新 Spring**。新 React + 旧 Spring：撤权行由旧过滤逻辑隐藏，界面不出现额外条目；旧 React + 新 Spring：旧前端忽略 `readable=false`，列表可能显示只能点开到 403 的行，直到 React 更新。服务端 `historyDetail` 的 `authorizePinned` 403 与数据可见范围均未改变，仅为界面观感差异；回滚时反向执行——先回 Spring、再回 React。
- **本地验证**：`mvn -o -f spring-import/pom.xml -Dtest=Stage5CustomerRunsTest test` 16 项通过；`mvn -o test` 117 项 0 失败 0 错误（44 跳过为存量门控）；`node --test tests/*.test.mjs` 56 项全过；`npm run typecheck` 退出码 0；Spring 打包与 `TL_PILOT_STAGE5_CUSTOMER=1 npm run build` 均成功（产物 28 条目、3 个 index.html）；`git diff --check` 干净。
- **定向重部署**（只加固试点）：停 A/B → `mode=maintenance` → 旧 `staged.json`／`candidate-web`／`compatibility-web` 更名 `*-prev-20261123-032600` 保留 → 装入 JAR `326c634c9284caba…`／React `b5a12dc1dce9c95e…`（parser `d2014ba8…` 未变）→ `stage`（23 份静态）→ `baseline` 3.354 s（可用 7,498→7,391 MiB）→ `baseline-check`（ownerModeHistories 2、protected34Exact、session 200、`POST /runs` 503）→ `reenter` 8.233 s（业务态精确、可用 7,287→7,164 MiB、PSI 0.0、换出 0、23 静态）。主试点 27480 保持 candidate 未重启。
- **API 复核**（`pilot-responder-a`，customer 61）：fusion 21 行＝11 `readable=true` + 10 `readable=false`（`revokedReason=members_changed`、无 markdown），agent 10 行＝9 + 1；撤权行 `GET /history/{id}` 403（无 markdown），可读行 200 且 markdown 非空；独立 PG 计数仍为 21＋10（行未删除）。
- **浏览器复核**（`http://192.168.187.135:27580/react/customer/`）：fusion 首页 10 行＝5 个「查看详情」按钮 + 5 个「成员已变更」纯文本；agent 10 行＝9 + 1；撤权单元格无 button/link 元素（不可点击）。截图 `evidence/browser-customer-history-revoked-tag.png`（141,050 B，sha256 `de61dded…`）。
- **终态与资源**：`verify-final` 与首轮逐项一致（35 入口、old34Exact、succeeded 34／fusion 23·agent 11、lost 1、cancelled 3、revoked 5、local_fallback 3、failed 1、running 0、providerCalls 67、会话 61→6／62→2、23 静态、OOM 0）。240 样本 60 秒窗口 `resourcesPassed=true`、availableMin **7,153 MiB**、diskFreeMin 136,105 MiB、PSI full avg10 峰值 0.05%、换出 0、OOM 0、104 容器 → `evidence/final-resource-window-post-fix.json`。
- **未做**：未重跑 11 阶段 `customer_acceptance.py` 全量（改用定向 API／浏览器 + `verify-final` + 资源窗口）；`switch()` 按设计覆写 `evidence/transition-{baseline,reenter}.json`，本轮另存 `*-post-fix.json`，首轮数值以首轮证据 JSONL 与 `acceptance.jsonl` 追溯；Minor 项（`llm_error` 死字段、重复快照、错误文案、`.pyc`、EOF）只记录未改。
- 合并风险：工作树比 master 少 `c36c3f3`（首轮客户多主机会话验收证据 + 4 处 Spring bugfix），合入时需人工合并 `docs/Web平台演进规划.md` / `AGENTS.md` 的首轮段落，勿删除 master 该段。**语义冲突**：本分支按钉扎成员严格复核历史/会话授权（成员搬移后历史留存但 403），master 首轮读侧放宽；合并须保留 master 首轮证据并显式决定取哪一侧，`archived + legacy SQLite readiness union` 口径保留。计划已改名 `docs/superpowers/plans/2026-11-23-customer-session-hardening.md`（避开 master 574 行同名计划）。

# Web 平台演进 W3-c 规模化（对象生命周期）——2026-11-19 完成

W3 第三批，W3 全部收官（sidecar 留后续）。

## 交付
- **tl-raw 保留期清理**（lifecycle.rs 新）：`cleanup_raw_objects{dryRun?}`（Admin，server-only 互锁豁免）——按对象 last_modified 与 `TL_RAW_RETENTION_DAYS`（默认 30 天，**0=禁用**）清理原始件（{batch_id}/orig 与 {task_id}/upload，批次归档后冗余；批次包内已有 sha256 清单）；**tl-batch 权威数据永不自动清理**；dryRun 预览不删除；返回 {scanned,deleted,bytes,kept,errors}；全程审计（cleanup_raw_objects / cleanup_raw_dryrun）
- **定时清理**：cleanup_scheduler 启动 60s 首跑、每 24h 一趟（retention<=0 静默跳过；多副本各触发，删除幂等）
- **storage**：list_raw(prefix?)（键/字节/last_modified）+ delete_raw_key
- **前端**：Settings 规模化面板增「预览过期对象 / 清理过期原始件」（WEB_MODE && isAdmin；确认弹窗→结果弹窗含错误明细）；api.cleanupRawObjects

## 验收
- w3c 集成 2（**双门控 PG+S3**，测试键前缀 w3c-test-* 隔离 + cutoff_override 注入过期时刻）：保留期 0 禁用/新鲜对象保留；dryRun 报告不删/真删 raw 且 **tl-batch 仍可拉回**/审计落库
- API 实测：预览 scanned 4 kept 4 deleted 0（验证期对象均新鲜）；无效 token 401
- 浏览器：预览按钮→结果弹窗「预览：扫描 4，将删除 0 个（0 字节），保留 4」零控制台错误
- 桌面 18 路由 mock 零回归（面板隐藏）；workspace **330 全绿**；server clippy 零；vite 双构建 + node --test 2/2

# Web 平台演进 W3-b 规模化（多副本 PG 协调）——2026-11-19 完成

W3 第二批。部署形态=单机 podman compose 多副本；各实例独立缓存 + PG 协调（用户决策拒共享存储/NFS）；压测口径=功能正确性优先。

## 交付
- **任务队列 PG 化**：tasks 表成唯一队列入口（增 src_path/src_key/claimed_by/claimed_at）；各副本 dispatcher 轮询 `FOR UPDATE SKIP LOCKED` 认领（替代进程内 mpsc，AppState.queue 移除）；**每用户并发上限跨副本全局口径**（认领 SQL 子查询 running 计数）；workers 为每副本口径；认领即 running+claimed_by
- **跨副本原件流转**：收件副本落盘后即推 MinIO 任务键（{task_id}/upload，tl-raw；storage.put_task_raw/fetch_task_raw）；认领副本 resolve_src 本地缺席经任务键拉回——**上传收件与执行可不同副本**；推送失败不拒收（单副本本地仍可处理，跨副本认领显式报「原件缺席」）
- **心跳与失联回收**：run_upload 期间 watch 通道心跳 15s 续期 claimed_at（进度回调 UPDATE 随带续期）；reaper 30s 一趟，running 心跳超 90s（3 周期）重排 pending——副本崩溃不丢任务
- **跨副本事件桥**：spawn_event_bridge = forwarder（本地 emit 无 origin → pg_notify('tl_events')，>7900 字节跳过仅本地投递）+ PgListener（收 NOTIFY 带 origin 回灌本地总线；origin==self 跳过防环；断线 5s 重连）——SSE 连接与任务执行跨副本一致；前端 tasks 轮询兜底不变
- **缓存拉取协调**：ensure_cached 每批次 pg_advisory_lock(hashtext(module/batch))（会话锁专用连接，锁内复查）；解包先落 `.{id}.partial-{pid}` 临时目录再 rename（失败不留半成品目录误判缓存命中）
- **编排**：deploy/Dockerfile（rust:1-bookworm 多阶段编译 src-tauri+collector → debian-slim + ca-certificates）；compose server1/server2（YAML 锚点共享 env，独立缓存卷 server1_data/server2_data，TL_REPLICA_ID 区分，TL_JWT_SECRET 副本间必须一致，depends_on minio-init 完成）；MinIO 固定 tag；.dockerignore 裁剪上下文（target/node_modules/materials 等）

## 验收
- w3b 集成 4（**每测独占临时 PG 库 CREATE DATABASE tl_w3b_<uuid>**——认领扫全库 pending，必须隔离）：
  - 20 任务双并发认领者：**零重复零丢失**，claimed_by 标记正确
  - 用户闸全局：user_limit=1 同用户 3 任务仅 1 running，跨副本不超发；完成释放后可再认领；异用户不受影响
  - 失联回收：120s stale 重排 pending / 新鲜心跳不误收 / 回收后可被 rescue 副本认领
  - 事件桥：A emit → B 收到（origin=A）/ A 不回环自身事件
- **双副本实机终验**（r1:8090/r2:8092 独立 root，共享 PG/MinIO，user_limit=1）：
  - r1 收件 kube-node3 → r1 执行；r2 收件 62MB EDR → **r2 认领执行**（期间 r1 任务 running 时 r2 任务 pending——全局闸）
  - 第三件 r1 收件 → **r2 认领**（MinIO 任务键拉回原件，跨副本流转实证）
  - r2 零本地缓存 PG 查 r1 批次 total=449 ✓；r2 工件命令（host_summary）触发 ensure_cached MinIO 拉回（advisory lock + tmp-rename 路径）hostname=kube-node3 ✓
  - SSE 订阅 r2 收到上传进度事件（该件 r2 本地执行）；NOTIFY 跨副本路径由集成测试确证
  - **崩溃回收**：62MB 任务 r2 执行中 kill -9 r2 → 任务孤儿 running/r2 → ~80s r1 reaper「回收失联任务 1 条」→ r1 接管 → 140s done ✓
- 桌面 18 路由 mock 零回归；workspace 328 全绿（W3-c 后 330）；server clippy 零
- **compose 镜像验证通过**：`podman compose build` 成功（tracelens-server:w3，130MB；Dockerfile 注入 rsproxy 镜像配置——容器内直连 crates.io 极慢）；容器运行时冒烟：healthz/登录/PG 迁移/MinIO 连接/调度器就绪全过，**容器副本零缓存跨实例 PG 查询既有批次 449 一致**（第三副本形态确证）

## 已知边界（显式声明）
- 副本暂停/GC 超 90s 极端场景可能双跑（上传建批非幂等）——心跳 3 周期容忍覆盖常规故障；严格 exactly-once 需建批幂等键，留后续
- 研判命令无状态走收件副本 + 事件桥全局扩散（LLM 实机并发未测——环境无模型网关）
- compose 镜像构建含容器内全量 Rust 编译（首次 10min+）；本机快速验证用 cargo build 产物直跑

# Web 平台演进 W3-a 规模化（事件入 PG 路线 B 全量迁移）——2026-11-19 完成

W3 第一批。W3 范围（用户确认）：路线 B 全量迁移 + 多实例 worker + 对象生命周期；sidecar 留后续。部署形态=单机 podman compose 多副本；多实例=各实例独立缓存 + PG 协调（拒共享存储）。W3-b/W3-c 待启动。

## 交付
- **PG 事件表**（pg.rs MIGRATIONS 追加）：ev_middleware / ev_middleware_errors / ev_windows / ev_linux / ev_database / ev_edr_rows 六表 **LIST(batch_id) 分区**（每批次一分区，批次删除级联 DROP）+ ev_edr_tables（表清单+列序契约）+ **batch_events**（入库状态 ready/failed，PG-first 路由依据）；`pg_trgm` GIN 索引，search_text 生成列逐字对齐 core FTS body 组成（模糊语义=子串/大小写不敏感/中文 3 字）；EDR 动态表 row JSONB + vals_text（全部列值拼接不含列名；Integer→数字类型保留）；迁移经 **advisory lock 串行**（CREATE INDEX IF NOT EXISTS 非并发安全——W3-b 多副本启动同依赖此锁）
- **入库管线**（events.rs 新）：批次 SQLite 分块流式 **COPY FROM STDIN**（1MB 缓冲，sqlx PgPoolCopyExt）；幂等（DROP 分区重建）；失败登记 failed **不阻断上传**；挂载 run_upload 收尾（主批次 + edrBatch/middlewareBatch/dbBatch 派生批次）与 restore_batch 还原收尾；blocking 线程读 SQLite + Handle::block_on 驱动 sqlx（与进度回调同模式）
- **PG 查询层**（pgquery.rs 新，**18 命令**）：四源 get_log/group_log/fuzzy_search/stats + mw errors/time_range/dashboard + win event_detail + edr tables/get_log/dns/net（JSONB 两跳 JOIN，src_hash→processes→files/cmds 键空间语义不变）+ **global_search PG 版**（四源+EDR 免缓存跨批；forensics/研判历史/主机工件仍 core 本地路径）；JSON 输出契约与 core 逐字一致（前端零改动）；database stats 规则打标/危险语句/注入聚合复用 core detect_rules 单源；LIKE→ILIKE（SQLite ASCII 大小写不敏感同口径）+ fts::like_pattern 转义复用
- **dispatch PG-first 路由**（routes.rs）：batch_events ready → PG handler；否则原 SQLite LRU 路径**零回归**（未迁移/入库失败批次自动降级）；global_search 有 ready 批次即 PG 版
- **迁移工具**：`migrate_events_to_pg{batchId?}`（Admin，server-only 互锁豁免）——扫 PG batches 未就绪批次，ensure_cached 拉回（MinIO）+ 入库；幂等（ready 跳过/failed 重试）；返回 {migrated,skipped,failed,rows,errors}；Settings「事件库迁移」面板（WEB_MODE && isAdmin 守卫，确认→执行→结果弹窗）
- **顺带修复三处存量缺陷**：
  1. W2-a `filter_global_search` 误读 `groups` 键（core/PG 输出均为 `modules`）→ 非 admin 全局检索隔离 post-filter 恒空（跨客户命中泄漏）——改 modules；非 admin 的 analysis 组（id 空串）随之过滤（研判历史无客户映射，保守隔离）
  2. **PG UUID 键形态漂移**：batches.id UUID 列规范化改变无连字符批次 ID（TLSC simple uuid）字面形态，本地目录/MinIO 键用原始形态 → 迁移从 object_key 前缀还原原始键 + 双形态试探；**同修 W1 evict_if_needed LRU 淘汰对 TLSC 批次静默失效**
  3. **大文件上传静默截断**：axum 默认 2MB body 限制 + `while let Ok(Some(chunk))` 吞错 → 62MB 库截断 1.9MB 入库报「损坏」——上传/还原路由 DefaultBodyLimit 显式 MAX_UPLOAD(2GB) + chunk Err 显式报错拒收

## 防漂移防线（parity 互锁）
- tests/w3a.rs **7 测**：同一合成批次（五源 fixture，含中文/通配符字面/NULL/EDR 两跳/INTEGER 类型列）分别走 core SQLite 与 server PG，**JSON 深度相等**断言；覆盖 18 命令×过滤/聚合/分页/模糊（ASCII/中文 3 字/%_字面/短词回退）/stats 全字段/全局检索五查询
- 并列组序规范化（canon_groups/canon_vc）：count 并列组在两侧引擎均非确定序——排序后比较，只消除并列序差异不掩盖值漂移
- PG 门控：TL_TEST_PG_URL 未设自动跳过（CI 默认不依赖活 PG）；独立 RootDir + Mutex 串行（w2b 同模式）

## 验收
- workspace **324 全绿**（314 基线 + events 单元 3 + w3a 集成 7）；server clippy 零；vite 双构建 + node --test 2/2；**core 零改动**（git status 无 core 文件）
- **真实包终验**（podman PG16 + MinIO 固定 tag）：
  - kube-node3 TLSC 包上传 → 449 事件自动入 PG → linux_get_log/stats/global_search 走 PG ✓
  - **62MB datasrvnew.db → 1,059,152 行入 PG**（processes 523387 与 W2-b 验收逐表一致；上传→解析→归档→入库 ~50s）；edr_get_tables/dns/net 两跳归因 ✓
  - 迁移工具：本地删除模拟 LRU 淘汰 → migrate 经 MinIO 拉回入库 449 ✓；幂等复跑零重复 ✓
  - 回退：batch_events 置 failed → 查询自动走 SQLite 同结果（449）→ migrate 修复回 ready ✓
  - 删除级联：linux_delete_batch → 分区 DROP + batch_events/batches 清零 ✓
  - 还原往返：export_batch_package → 删除 → restore 同 id 自动入 PG → 查询 449 ✓
- 浏览器（web 模式实 backend）：Settings 迁移面板确认→执行→结果弹窗全链路；/linux 批次+事件渲染；/search 全局检索 EDR 命中 1318 带进程归因——三页零控制台错误
- **桌面零回归**：18 路由 mock 巡检零错误（迁移面板 WEB_MODE 守卫隐藏；mock 用后即删）

## 已知边界（显式声明）
- memory/forensics/memshell 不入 PG（规划路线 B 未列，量小维持缓存路径）
- core 跨批服务（trace 引擎/entity/timeline/diff/会话 E4/进程链）本轮不改读 PG（确认书默认值③），仍走缓存 SQLite
- database daily 曲线用当前时区固定偏移（跨 DST 时区历史日期可能差一天；中国无 DST）
- 聚合 count 并列组序两侧引擎均非确定（parity 测试规范化处理；前端 Top N 展示无影响）

# Web 平台演进 W2-b 协同增强（报告中心+TLSC 互通+规则导入导出+队列限流）——2026-11-19 完成

W2 第二批（W2-a 权限/隔离/审计已于 2026-11-18 完成）。W2 全部收官，W3 规模化（可选）待启动。

## 交付
- **报告中心**（独立 /reports 页，ReportsView.vue）：server-only `list_export_files{kind?}` 扫 reports/+backups/ 返回 [{name,size,mtime,type,dir}]（mtime 倒序+类型筛选）；**客户隔离**：admin 全见，非 admin 仅见文件名含归属客户名者（全局报告 admin only，user_customer_names 经 PG user_customers→note.db customer.name）；下载复用 /api/files（含 W2-a 审计）
- **TLSC 批次包互通**：导出 `export_batch_package{module,batchId}` 批次目录打 zip 落 reports/（解压即桌面可用）；**还原导入** `POST /api/batches/restore`（multipart）→ 读 meta.json 取原 id → zip-slip 防护（core safety::safe_entry_name 逐条目校验，SEC-01 同口径）解包到 data/{module}/{id}/ → 已存在报错不覆盖 → PG 登记+MinIO 归档+F1 风险扫描；**不重新解析**（区别现有 upload）
- **规则库 JSON 导入导出**：`export_rules_json{kind}`（middleware/trace/all）读两表全量→reports/rules_*.json；`import_rules_json{data}` 逐条查 name 存在则**跳过**否则 create（强制 is_system=0）→{imported,skipped,errors}+detect_rules::invalidate 热重载
- **队列每用户限流**：dispatcher 重构 tokio::select! 循环（新任务/完成回传两路）+ running HashMap<user,usize> + pending VecDeque + completion channel；超 TL_USER_QUEUE_LIMIT（默认 2）或全局满→排队，完成 drain；spawn_job 容量检查（panic 也回传防计数泄漏）
- **前端**：ReportsView（/reports 全角色导航 webOnly）；SettingsView 规则区导出/导入 JSON 按钮（WEB_MODE&&canWrite）；BatchPanel 内置批次包导出（每行）/导入还原（面板头，emit refresh→三视图 loadBatches）；transport.restoreBatch；api.js 四方法

## 验收
- workspace **314 全绿**（+5：reports file_type 1 + w2b 集成 4[规则往返/还原/zip-slip/缺 meta]）；server clippy 零；vite 双构建+node --test 2/2
- **四项终验实测**（podman pg+minio，TL_USER_QUEUE_LIMIT=1）：
  - 报告中心：生成应急报告→list_export_files 见 html ✓
  - 规则往返：导出 middleware 11+trace 115→导入同份 imported=0 skipped=126 ✓
  - 批次包：导出 zip 192KB→删原批次→restore 同 id（files 4）→查询 total=449 同数据 ✓
  - 队列限流：连发 6 上传→**5 pending+1 running**（user_limit=1 确证）✓
- 浏览器：/reports 渲染（标题+文件+下载）/Settings 规则按钮/Linux 批次包按钮全现零错误
- **桌面零回归**：18 路由 mock 巡检零错误，reports/admin 导航隐藏，导入批次包按钮隐藏，上传正常（canWrite=true）

## 已知 minor
- 报告隔离为客户名子串匹配文件名（全局报告无客户名→非 admin 不可见）；entity/hosts 跨批次聚合非 admin 严格隔离仍留后续

# Web 平台演进 W2-a 协同增强（权限矩阵+客户隔离+审计）——2026-11-18 完成

W2 分两批：W2-a 权限+隔离+审计（本轮）；W2-b 报告中心+TLSC/规则导入导出（待启动）。

## 交付
- **PG user_customers 表**（username×customer_id 多对多）+ 迁移
- **permissions.rs 权限层**：CmdLevel（Read/Write/Admin）三级分类表（集中登记）；role_allows 矩阵；visible_batch_ids（admin=None 全可见，非 admin=归属客户×batch_ref 批次并集，无归属=空集）；check_batch_access 批次门；filter_batch_list 列表过滤；inject_batch_ids（unified_timeline）；filter_global_search；audit_command（WRITE/ADMIN 成功后记录，READ 不审计防灌满）
- **dispatch 权限门**：角色级别校验（403）→ 批次可见性门（403）→ 跨批次命令限制（movement_graph 非 admin 须 customerId；trace_analyze 非 admin 须 batchId 单批次）→ 列表/检索 post-filter → 审计
- **admin 命令族**（server-only，互锁豁免）：admin_list_users/create_user/disable_user/set_role/assign_customer/unassign_customer/audit_log
- **下载审计**：/api/files 下载记录 username+filename+size
- **前端**：transport.js getRole/isAdmin/canWrite（桌面恒 admin）；AdminView.vue（/admin 用户管理+客户分配+审计日志，admin only 路由守卫）；UploadPanel/BatchPanel/AiPanel canWrite 守卫（viewer 隐藏上传/删除/备注/重跑/研判按钮）；App.vue 侧栏 admin 导航（WEB_MODE && isAdmin）

## 验收
- workspace **309 全绿**（+6：permissions 5 单元 + 互锁分类覆盖 1）；server clippy 零警告；vite 双构建 + node --test 2/2
- **三角色矩阵实测**（curl + 浏览器隔离上下文）：
  - admin：全批次可见、/admin 用户管理渲染（admin/bob/carol + 客户分配）、admin 命令 200
  - bob(responder 归属客户1)：仅归属批次可见（1 个）、查询 total=449、写备注成功、admin 命令 403、初始化 403
  - carol(viewer 无归属)：0 批次、查批次 403、删除 403、上传面板「只读模式」、/admin 守卫弹回首页
- **审计链**：upload/customer_create/batch_assign_customer/admin_assign_customer/batch_set_remark/admin_list_users/login 全记录（username+action+target+detail+createdAt）
- **桌面零回归**：16 路由 mock 巡检零错误，admin 导航隐藏，上传按钮正常（canWrite=true）

## 已知 minor
- viewer SPA 登录后侧栏 admin 链接需刷新才隐藏（role 非响应式，纯外观；路由守卫已拦截访问，无安全影响）
- entity_profile/hosts_overview 跨批次聚合非 admin 暂未严格隔离（W2-b 补；当前 admin 全量、非 admin 经批次门间接限制）

# Web 平台演进 W1 MVP 收官（W1-a/b/c 三批）——2026-11-17 完成

W1 三批全部交付并通过终验。W2 协同增强待启动。

## W1-c：全量映射与终验
- **全量命令登记**：51 条补齐（初始化/笔记/规则 CRUD/备份还原/Scanner 全族/分级研判 deep 族/IOC·研判历史 CRUD/7 类 Excel 导出/文本导出/应急报告/客户 CRUD 与批量分配/关联研判/主机 rename·merge/风险开关·重扫/溯源全族/trace 规则 CRUD·校验），累计 **148 条登记 + 8 条 multipart 豁免 = 156 桌面命令全覆盖**
- **互锁升级**：新增 `desktop_commands_all_registered` 测试——桌面 ⊆ server（唯一豁免上传族 8 条），漏登记即红
- **纯逻辑下沉 core 单源**：ti_says_malicious（threat.rs）+ check_batch_id/validate_matcher/check_refs（trace/rules.rs）从 commands/trace.rs 下沉，桌面与 server 共用
- **分级研判 deep 族**：windows_deep_analysis（Tier1/Tier2 含 deep-agent-turn SSE）/customer_deep_session（含全源融合+会话记忆）+ conclusion_with_trace/should_record
- **导出下载**：GET /api/files/{name}（reports/+backups/ 白名单+canonicalize 穿越防护+MIME）；transport.js call() 自动触发浏览器下载（EXPORT_CMDS 集合匹配）
- **多用户种子**：TL_EXTRA_USERS="user:pass:role,..."（admin/responder/viewer），已存在跳过
- **部署编排**：deploy/docker-compose.yml（PG+MinIO+minio-init 桶创建）+ deploy/.env.example；podman compose 一键起
- **MinIO 探活修复**：403 亦视为连通（MinIO 对不存在 key 的 HEAD 可能返回 403 而非 404）

## W1-c 验收
- workspace **303 全绿**（core 212 + app 2 + server 单元 5 + 互锁 3 + 集成 81）；server clippy 零警告（core/app 存量不变）；vite 双构建 + node --test 2/2
- **双用户终验**：隔离浏览器上下文（admin+bob responder）→ 独立 token、共享数据（同 4 批次）；tri-user 登录（admin/bob/carol 三角色）
- LLM 配置保存→SEC-03 掩码；LLM 端点不可达时研判失败不落历史（桌面语义）；导出命令返回 path→浏览器自动下载

# W1-b：上传与存储域——2026-11-17 完成

## 交付
- PG batches/tasks/batch_files 表；object_store 0.14(MinIO)：tl-raw（原件）+ tl-batch（批次产物 zip，保持目录结构可还原桌面）——8MB 分片流式 multipart
- multipart 上传（≤2GB）→ 任务队列（Semaphore 并发 2）→ core process → H0/F1 收尾（含一包多库派生风险评估）→ MinIO 归档 + PG batches 落库
- SSE 双通道：/api/events 全局事件桥（事件名/payload 与桌面逐字一致：上传进度/llm-stream/risk-scan-done/ioc-batch）+ /api/tasks/{id}/events（首帧快照防终态竞态+轮询兜底）
- LRU ensure_cached：本地缺席→MinIO 拉回→批次查询自动恢复；容量淘汰（evict_if_needed LRU 逐出已归档批次）
- 前端 web 上传：tauri.js listen→EventSource 单连接分发 / HTML5 拖放(DataTransfer) / input file；transport.uploadBatch→waitTask（SSE 优先轮询兜底）；四视图 queue 加 module 参数
- AuthUser 支持 ?token=（SSE EventSource 无法带 header）；调研/LLM·TI 配置/批次删除（本地+PG+MinIO 三清）命令族
- 研判命令族：middleware/windows/linux/database/memory/forensics/edr auto_analysis + analyze_memshell + analyze_ioc/batch + save_model_config/delete_platform/save_ti_config

## 验收
- 真实包上传→SSE 6 帧→批次→查询→统计→研判→MinIO 归档→**删本地→LRU 自动拉回→449 事件正常查询**→拖放上传新批次
- workspace 302 全绿 + server clippy 零 + vite 双构建 + 桌面 16 路由 mock 巡检零回归

# W1-a：服务骨架与命令通道——2026-11-17 完成

## 交付
- tracelens-server：axum 0.8 + sqlx 0.9(PG) + argon2 0.6 + 手签 JWT(hmac-sha256 弃 jsonwebtoken 12) + axum Multipart/SSE
- PG users/audit_log 迁移（内嵌 SQL raw_sql）；种子 admin（TL_ADMIN_PASSWORD 或随机打印）；登录→JWT access/refresh→审计
- 命令通道 POST /api/cmd/{name}：66 条只读族登记 + ent! 宏 + camelCase/snake_case 参数提取；AuthUser 提取器
- 前端双模式：transport.js（call 切换 invoke/fetch + 401 广播）+ tauri.js 原生能力门面（listen/拖放/对话框/openUrl web 安全退化）+ LoginView + router beforeEach 认证守卫 + VITE_MODE 双构建

## 验收
- 浏览器登录→16 路由零渲染错误→真实 Windows 批次查询/统计/主机信息全链路→守卫拦截（清 token→登录页回跳）
- curl 边缘行为：401/404/业务文案/SPA 回退 ✓

# Web 平台演进 W0 收官（workspace 拆分 + P2-6 四视图共享抽取）——2026-11-17 完成

用户决定恢复 W 线；本轮交付 W0（依据 docs/Web平台演进规划.md §七）。W1 待用户确认后启动。

## Rust 侧：workspace 拆 `core`/`app`
- `src-tauri` 升 workspace 根（root package 模式）：业务核心整体 `git mv` 至 `crates/tracelens-core`（96 文件，内部 `crate::services::` 绝对路径零改写）；app `src/services/mod.rs` 门面 = `emit`（桌面专属 AppHandle 适配）+ core 全量再导出 → 命令层与 `tests/` 集成测试 import **零改动**；`RootDir`/`app_dir` 族下沉 core 并在 app 再导出（deep_live bin 零改动）
- EventSink 边界：core `services::EventSink`（`Arc<dyn Fn(&str, Value)>`）+ `noop_sink`；app `emit::sink()` 适配 `emit_safe`（BUG-002 主线程投递逻辑原样）。改造 12 处 Tauri 依赖：3 upload `process(sink)`、`risk::after_upload(sink)`、`ioc::analyze_batch(sink)`、llm `set_app`→`set_event_sink`、5 处 `tauri::async_runtime`→`tokio::task`、export_excel `open_file` 下沉命令层（4 调用点直连 opener）
- **双向依赖命中并解耦**（规划预警项）：report/customer/note 反引 `crate::commands::*_get_file_list|Note|batch_label` → 下沉 `services/batch_list`（五模块统一口径）+ Note/batch_label 归位 note.rs；命令层五 get_file_list 薄化委托
- Cargo 分摊：app 保留 tauri/plugins/serde/tokio/chrono/log/anyhow/walkdir/regex/fern/humantime/rusqlite(dev)；core 持全部业务依赖（含 tl-core path）
- 验收：`cargo test --workspace` **295 全绿零漂移**（core 212 + app 2 + 集成 81）；clippy 触及文件零新增（存量 68 随迁）；`cargo build -p tracelens` 过（tauri-build×workspace 兼容）；NSIS 待 Windows 实机复核

## 前端侧：P2-6 四视图共享抽取收尾
- 新共享件：`uploadSurface.js` += `useUploadQueue`（批量循环/计数/路由提示/派生提示/尾批选中；D `reloadEach` 逐文件刷新语义保持）；`src/batchSurface.js`（清单/自动选首/备注/重跑风险/删除（Linux 主机名确认文案）/客户映射/risk-scan-done）；`src/routepreset.js`；`components/UploadPanel.vue`（MW/L/W）；`components/BatchPanel.vue`（MW/L/W 骨架+slots：MW 解析文件/采纳、L 类别分布 chips、W 文件 chips；D 列序形态不同保留视图内）；`components/AiPanel.vue`（MW/L/W；`:llm` 注入保 W 三面板同页防重；expose aiModel 供分级研判回落）
- 四视图灰度 D→MW→L→W，每站 vite build；视图瘦身：Windows 1510→1356、Linux 888→730、MW 747→584、D 416→386（合计 3561→3056，抽至 6 个共享件 315 行）
- **mock 全页巡检**（BUG-007 诊断法，临时 `public/mock-tauri.js` 巡检后已删）：16 路由零渲染错误/零未捕获 rejection；交互冒烟（USelect 哨兵值/启发式/采纳/BatchDiff/分级研判/EDR/命令解码/AI 面板/路由预填 batch+ip+q+t0）全过
- **顺带修复存量缺陷**：WindowsView 从未 import `listen` → R2 起分级研判 Tier2 轨迹监听（deep-agent-turn）与 U6 Esc 监听从未生效（async onMounted 吞错）——巡检暴露，一行修复
- 验收：vite build 过；node --test 2/2；后端 295 复跑全绿

# E 线：主机工件与 EDR 分析能力——2026-10-28 P0+P1 全部完成

依据 docs/主机工件与EDR分析能力提升规划.md 执行，当日闭环（含规划立稿与 UX 前置项）。

## 已完成步骤（全量）
- 【E4/UX】工件与 EDR 翻页 + table-wrap + EDR dns/net 搜索（WindowsView/i18n，vite build 过）
- 【E1】import.rs：签名列+导入列双列集（processes 17 列）+ SQLite 直读（db_claim/known_hits/copy_table/import_db）+ 行为表族 + 静态 users + 输入扩 db/sqlite/db3 + edr.db 重名守卫 + JSON/db 去重。签名列改表独有列集（dns=name/results/c_time，net=dst_ip/dst_port/c_time）——实测暴露共用 src_hash 交叉误抢。单测 2。
- 【E2】derive_from_embedded_db + windows/linux upload 接入（meta.edrBatch）+ 前端提示/刷新。
- 【E3】global_search.rs EDR 四面扩源（net 带 JOIN 进程归因/dns/files/cmds），has_table 守卫，毫秒→秒。
- 【E5】analysis.rs 四段本地证据 + render_local_summary + analyze（LLM 失败降级）+ edr_auto_analysis 命令 + 面板研判区。外联画像策展=用户目录进程优先>裸 IP>频次（实测 Top50 噪声教训）。query.rs dns/net 视图 c_time 毫秒→可读时间。单测 2。
- 【E7】timeline.rs EDR 四源归并块（毫秒→秒，专用块 scanned 每批一次）+ TimelineView chips/路由。测试扩展。
- 【E6】engine.rs EdrSignals/gather_edr/boost_t4_with_edr + scanned.edr/coverage.edr_log + smart_locate EDR 口径。单测 2。
- 【回归】tests/edr_gap_regression.rs：GBG 真实包全链路（派生/IP 直查/全局检索/本地证据/时间线/溯源画像）+ 干净批次白名单防线；素材缺失跳过。
- 【收尾】全量 244 项全绿（单元 168 + 集成 76）+ vite build + 新代码 clippy 零警告；AGENTS.md（概述/结构/API/数据模型/测试/变更日志×2）、规划文档（状态+执行记录 §七）、路线图总账行同步。

## 遗留（P2，下迭代）
- E8 trace_rule Scope::Edr 规则族（e-appdata-c2ip/e-task-appdata/e-masquerade-flag）+ F1/Q1 风险扫描覆盖 EDR 批次 + 应急报告 EDR 小节
- E9 采集端 TL-Collector 扩主流 EDR 厂商路径（深信服已有）
- E10 file_first_seen 扩源 EDR files/processes 路径

## 2026-10-28 P2 追加（commit f80de17 后执行，同日收官）
- 【E8a】detect_rules Scope::Edr（compile_scope/leak_rule/tag_edr）+ 3 内置/种子规则（64→67）；build_tag_rows 合成行为行（缺列拼 SQL '0' 占位——实测暴露缺 file_hide_flag 整块跳过并修）；研判证据节增【规则打标】；Settings 模块下拉补 database/forensics/edr。
- 【E8b】risk.rs SCAN_MODULES+edr + try_scan_edr 规则驱动定级（BUG-006 同类结构性问题的正解：纯行为批次由规则表驱动而非引擎 T 定性）；EDR 直传/Windows/Linux 派生三入口触发；EDR meta 增 timeRange；顺带修 E6 smart_locate edr 循环模块过滤缺失。
- 【E8c】报告 EDR 小节此前已有，无工作。
- 【E10】fileline edr_rows：meta.edrBatch → 派生批次 processes×files 首见（proc_time/proc_file_ctime 较早者），Windows/Linux 时间线并入。
- 【E9】缓期（缺真实厂商样本）。
- 【验收】247 项全绿（+3 单测）+ vite build + 新代码 clippy 零警告；GBG 回归扩 E8/E10 断言；AGENTS/规划文档/路线图同步。E 线全部收官（除 E9 缓期）。

## 2026-10-28 分级研判 R1+R2（对齐 Agentic 取证，docs/分级研判规划.md）
- 用户需求统一：线索驱动与自主分析为同一入口（leads 可选注入）；线索=待验证假设（预检先行+核查表输出+可被否定纪律+线索文本不可信处理）。
- 【R1/Tier1】services/deep_analysis.rs：build_fused 全源融合（win stats/EDR local_evidence_full[重构抽出无 LLM 版]/落地线/可疑明细全文[TaskSchedule·download·LastActivity 走 windows_event 事件流+Services 走工件，判据筛选非 TopN]/host/引擎双批次定性合并）+ render_fused + parse_leads[.exe 归进程类防域名误判] + precheck_leads[全局检索命中摘要] + run_tier1（LLM 失败降级）。
- 【R2/Tier2】llm/client.rs 增 ChatTurn/ToolCall/AgentReply + chat_msgs（多轮+原生 tools+取消注册）；deep_analysis::run_tier2：11 只读工具原语（global_search/五模块事件/edr_query/artifact_rows 分流[event 型 vs 快照型]/event_detail/file_first_seen/host_summary/trace_analyze），轮次≤16+结果 64KB 截断+预算强制收尾，原生 tool_calls 优先/文本协议 ```json``` 块回退（自动探测），turn log 返回体；commands/deep.rs windows_deep_analysis（module='deep' 入历史；deep-agent-turn 事件）+ lib.rs 注册。
- 【UI】WindowsView 新「分级研判（全源+智能体）」面板：线索 textarea+模型复用+融合单轮/智能体双按钮+轨迹折叠列表（轮次/工具/参数/结果头）+结论 Markdown+AnalysisHistory module='deep'；api.js/i18n×5；unlistenDeep 清理。
- 【测试】+3 单测（线索类型/文本协议解析正负/融合渲染全源锚点[含 source_file 非空与事件型明细入库的夹具修正]）；全量 250 全绿 + vite build + 新代码 clippy 零警告。LLM 实跑验收留真机（测试环境无 LLM）。

## 2026-10-28 分级研判真机实跑 + R3a（收官轮）
- 【夹具】src/bin/deep_live.rs（bin 目标绕开 cdylib 链接问题；须拷至 target/debug 与应用同目录跑）。
- 【实跑】Tier1 49s 线索核查表 8 项；Tier2 53 调用/13 轮原生协议，假线索否定纪律成立，轨迹落 reports/分级研判_实跑_*.md。
- 【校准】e-masquerade-flag 收紧 file_hide（icon12 近全量）；e-appdata-c2ip 严重→高危；均条件迁移；修 params 序号错位致种子事务回滚 bug（测试库无 edr 行的根因）。教训：两个 target_check 目录并存（src-tauri/target_check 误建）曾误导排查，已删。
- 【证据面】可疑进程列表判据权重排序（防噪声挤出木马）；外联行附 md5/签名归因（icon=12/0 隐藏）。
- 【R3a】conclusion_with_trace 落历史 + 报告「分级研判」小节（最近 2 次）。R3 余项（多主机/线索模板）留后续。
- 250 全绿 + vite build + clippy 净。

## 2026-10-29 UI 卫生修正（dc9c4d9 + 本提交）
- 分级研判占位符真实 IP→RFC 5737 文档段；i18n key/value 不一致修复（英文翻译失效）；IOC 出现位置盘点结论入 AGENTS 变更日志（生产逻辑 0 处/测试 31 处黄金回归/文档复盘记录）。

## 2026-10-29 R4（对照深 agent 分析差距校准）
- 渲染：fmt_ts 统一本地时区（此前 UTC/本地混用致模型算错日期）；四类工具输出附 timeText（windows_events/artifact event 行/edr_query c_time/file_first_seen）。
- 覆盖：build_fused 增 coverage（引擎审计缺口+Win 事件区间+EDR 流水窗口）→ render_fused 置顶【证据覆盖与局限】。
- prompt：DISCIPLINE 五条（时间比对吻合度/出罪证据/强弱否定/保守定性不结案/业务数据风险面）拼入 Tier1+Tier2。
- 工具：edr_process_connections 进程↔外联归因 JOIN；轮次 16→24。
- 250 全绿 + clippy 净 + vite 过；reasoner 对照实跑进行中。

## 2026-10-29 R5（出罪上下文 + 双档固化）
- 预检两层（±30min 同窗 + 同日就近）；渲染可疑优先；fileline 下载行 provider 缺陷修复（真实产品 bug）；user_activity_window 工具 + windows_events source 参数；双档模型选择 UI 记忆；deep_live fused 模式。
- GBG 实测 21EX=8/同窗=8/同日=2；250 全绿。
# 跨模块智能路由上传——2026-10-23 完成

## 评估结论
nginx1.zip 传 Windows 页报「未找到 .evtx」并非 bug：包内是纯中间件日志（双主机 nginx access/error/tcp-access 约 1GB）。但误传页面是现场高频动作 → 实现「智能路由」而非仅改报错文案。

## 交付
1. detector.rs `middleware_claim(dir)`：每文件前 64KB 过启用中间件规则（跳过 evtx/manifest/.db，≤200 文件）
2. windows/linux 上传「未找到本模块数据」分支：中间件日志 → 清本模块目录 → 委托中间件管线；linux 页 evtx → Windows 管线；中间件页零解析+含 evtx → Windows 管线（drop 连接后再清目录）
3. middleware upload 重构 process_with（emit 回调化，与 windows/linux 同构）；跨模块委托经 `process_dyn(&mut dyn FnMut)` 断开泛型单态化递归（直接泛型互调会 reached recursion limit）
4. 摘要带 `routedTo`，三视图弹提示指引用户；垃圾内容维持原报错
## 验证
- cargo test 156 全绿（+upload_route 3：nginx1.zip 传 Windows 页真实全链路 380k 行落 data/web、伪 evtx 转发、负向报错）
- vite build ✅；待用户冒烟：nginx1.zip 拖到 Windows 页应提示转入中间件并在「中间件日志」页见批次

# BUG-003 修复：四日志视图不渲染（溯源正常）——2026-10-23 完成

## 现象与定位
- Windows/Linux/中间件日志页批次与事件全部不显示，攻击溯源正常
- 定位手段：tauri dev + WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--remote-debugging-port=9222，手写 Python CDP 客户端（RFC6455 掩码帧）前置注入 window error 监听 → 逐页导航抓到渲染异常
- 根因：useLlmStream() 返回普通对象嵌套 ref（streaming/elapsed 等），模板取 llm.streaming 得到 ref 对象恒真 → v-if 恒真渲染 llm.elapsed.toFixed(1) → 对 ref 对象调 toFixed 抛 TypeError → 渲染函数中断、整视图渲染树废弃（批次 7 A5/U4 引入；溯源页不消费 llmstream 故正常）
## 修复
- llmstream.js 返回值改 reactive({...})（嵌套 ref 模板自动解包），一行修复四视图
## 验证
- CDP 实测：/middleware /linux /windows 三页批次表+事件表全部恢复（nginx1 380,921 行+🟢徽章、k8s 8,107 条+🔴徽章、NAEN 95,466 条），页面错误监听零捕获
- vite build ✅；测试进程（vite 5173 / tracelens.exe）已清理，用户可直接 npm run tauri dev 复验

# BUG-002 修复：上传完成后应用未响应（零 CPU 死锁）——2026-10-23 完成

## 现场证据（target/debug 实例）
- app.log 末行 = 02:09:18「中间件上传完成：nginx1.zip（380,921 行）」，其后无任何日志
- 该批次 meta.json 已带 risk 字段 → F1 扫描线程已完成并 emit risk-scan-done
- 冻结进程 CPU 采样 3s 零增量、40 线程全部 Wait → 死锁而非忙循环
- 无头复现（服务层并发：risk::scan × 查询命令序列）5.8s 通过 → 问题在 Tauri/wry 层

## 根因
WebView2 下同步命令在 UI 线程内联执行（on_message → run_invoke_handler）；wry 0.57 的 eval/ExecuteScript 由后台线程直调时被 COM 封送回 UI 线程并**阻塞等待泵消息** → UI 线程若正卡在同步命令内即双向互等。历史上传进度 emit 从未碰撞（上传期间前端不发起 invoke）；F1 新增 risk-scan-done 恰在上传返回、前端立即 get_file_list/get_log 时到达——首次制造碰撞窗口。

## 修复
1. services/emit.rs emit_safe：run_on_main_thread 投递事件循环 → UI 线程内 emit（与同步命令应答同路径）
2. 替换全部 12 处后台 emit：4 模块上传进度/global-search/ioc-batch/llm-stream/risk-scan-done；清理闲置 Emitter 导入
3. 附带：risk summarize 夹取 firstSeen=i64::MAX（T4 仅中间件证据）→ 0；global_search 测试改独特关键字、trace_locate_real 合并桶断言改为无残留才执行（共享 data 目录二进制执行顺序不定）

## 验证
- cargo test 154 全绿（+risk 夹取单测、+repro_freeze 并发冒烟[真实批次缺失回退合成]）
- vite build 无涉（前端零改动）
- 待用户冒烟：重传 nginx1.zip（或任意大包）确认上传完成后应用可正常操作、风险徽章出现

# 溯源增强与前端体验优化（H0 + E1~E8 + F1~F6 + U1~U7）——2026-10-23 三期全部完成

> 依据 docs/溯源增强与前端体验优化设计.md（一期地基+快赢 → 二期实体与联动 → 三期深度与打磨）；U4（LLM 流式/取消）与 E6①（IOC 批量）已随批次 7 交付，本次不重复。

## 已完成步骤
1. 【一期】H0 主机注册表（services/host.rs：host/host_batch 表、上传登记/删除清引用/启动回填、hosts_overview/host_rename/host_merge）✅
2. 【一期】E1 组合谓词（trace/composite.rs threshold/sequence 纯函数 + 引擎 TagHit 打标流接入 + attack_type 加分/独立定性双轨 + 种子 5 条 + validate 引用存在性/同模块/环检测 + Settings 组合类型生成器）✅
3. 【一期】F1 风险评分（services/risk.rs after_upload 异步 smart_locate→engine→meta.risk + risk-scan-done 事件 + 四视图徽章/按风险排序 + Settings 开关 KV auto_risk_scan）✅
4. 【一期】U2 keep-alive（App.vue include 五视图 + onMounted→onActivated 迁移防陈旧）✅
5. 【一期】F3 命中高亮（components/Mark.vue 分段 <mark>，四视图模糊结果+全局检索样例）✅
6. 【一期】F4 图表交互（EChart 注册 Brush/DataZoom/Toolbox/Graph + 透传 brushEnd；中间件时间柱框选→时间过滤；Windows 事件ID/失败IP 柱、Linux SSH 柱点击过滤）✅
7. 【一期】U6 快捷键（Ctrl+K 全局检索直达+聚焦、Esc tl:esc 关事件详情/弹层）✅
8. 【二期】E3+U1（services/entity.rs 五模块聚合画像+触达主机经 H0+TI 可选叠加；EntityView /entity 第 13 页；ContextMenu+contextmenu.js 全局 Pivot：过滤/检索/档案/IOC/锚点/复制，四视图 IP/用户/URI 右键接入）✅
9. 【二期】E2（services/movement.rs build_edges 纯函数 + graph 主机节点/协议边；CustomerView 力导向图+边表跳转证据）✅
10. 【二期】U3 双向（jump 补 /database + DatabaseView 接收 t0/t1/ip；四视图事件行+勒索信+可疑会话+落地行「溯源」按钮反向设锚点；Linux ransom_notes 补 ts）✅
11. 【二期】F2 聚合（三模块 group_log GROUP BY ×N 行 + 前端聚合开关/展开样例 5 条）✅
12. 【二期】F5 扩源（global_search 增 analysis_history/勒索信/浏览器历史工件组 + GlobalSearchView 最近 10 条历史 localStorage）✅
13. 【三期】E4 会话还原（middleware/session.rs (源IP,UA) 间隔聚合 + webshell_score 纯函数 + dumpio 关联；MiddlewareView「会话视图」按可疑分排序+以此为锚点溯源）✅
14. 【三期】E5 落地时间线（services/fileline.rs 路径抽取/基名合并/可疑标注；Windows 工件下拉+Linux 折叠面板，行内溯源按钮）✅
15. 【三期】E6②①（trace_analyze 命令层 TI 查询→恶意 IP 硬加分+tiActors 徽章；溯源结论「定性主体批量 IOC 研判」+统计 Top IP 批查入口；IocView 接收 iocs 预填）✅
16. 【三期】E7 缺口（trace/gaps.rs 10 类定性 required_evidence + 引擎 coverage 探针；低/中置信定性卡附缺口+采集命令建议）✅
17. 【三期】E8 一期（Markdown.vue 净化后 DOM 内 IPv4 包裹 a.tl-ip，点击动作条：档案/锚点/检索/复制）✅
18. 【三期】F6/U5/U7（情景预设下拉+localStorage 自定义；Windows/Linux 时间与事件ID 列排序；BatchDiff 左右并排高亮+导出 Markdown）✅

## 验证
- cargo test（target_check 独立目录）：152 全过（单元 105 + 集成 47；新增 tests/trace_enhance.rs 4 项：E1 零代码规则/H0+F1 风险往返/F2 聚合+E4 会话置顶/E3 实体画像触达主机）
- 单测新增：composite 3 / risk 1 / host 1 / movement 1 / fileline 2 / session 1 / gaps 1
- vite build ✅；clippy 新增文件零警告（存量 34 条为既有水平）
- 待用户冒烟：npm run tauri dev（上传批次看风险徽章/右键菜单/实体档案页/横向移动图/会话视图/keep-alive 切页保留）

# 进程链可视化升级（echarts 树图/列表双视图）——2026-10-14 完成

## 交付
1. EChart.vue：echarts.use 增 TreeChart
2. ProcTree.vue 重写：栈重建森林（前序+depth，父行缺失兜底为根）→ filterRisky 后序剪枝保留风险节点及祖先链 → 树图（LR/roam/点击折叠/展开深度 1/2/3/5/全部默认3/风险红琥珀/富文本 basename+pid/tooltip 完整路径+riskNote/emphasis relative）+ 列表双视图（树重展平修过滤后树线错位）；高危/可疑/无进程数据 补 t()
3. WindowsView/LinuxView：「只看风险进程」→「聚焦风险链路」；i18n +8 词条（en）；style.css 增 .legend/.dot
4. AGENTS.md：结构行 + 变更日志已同步

## 验证
- vite build ✅（939KB chunk 为 echarts 既有水平）
- cargo test --no-fail-fast（独立 target_test 目录）：34/35 单元 + 10/10 集成通过；唯一失败 `tlsc::windows_event_mapping_covers_all_registered_types`（`sys_autorun.wmi_subscription` 未映射）为 **M3 未提交工作线遗留（进度记录标注 WMI→M4）**，与本次前端改动无关
- 待用户冒烟：npm run tauri dev 检查 Windows 工件/EDR 页签/Linux 面板三处 + 树图交互 + 明暗主题 + en

## 交互修复（用户反馈：点击不展开 / 选「全部」闪退 / 修复后仍只有一个节点）——2026-10-14 定案
- **真根因（最终，WebView2 真机 + Chrome 沙箱 + 原生 echarts 三层像素级实证）**：echarts 6.1.0 树图 series `data` 数组含**多个根节点时只渲染第一棵子树**，其余根整体丢弃——Windows 11 根只画出孤根 [System Process]、Linux 只画 kthreadd（恰为孤根），表现为"只有一个节点/点击展开无效"；此前 mock 沙箱"正常"是假象（第一棵 mock 树恰好占了绝大部分节点）。纯 echarts 行为，与浏览器无关
- **次因**：① 内置 expandAndCollapse 的点击切换只绑在节点圆点上，label 点击只发事件不切子树（echarts#16169）；② TreeView.removeNodeEdge 未判空 sourceSymbolEl，notMerge 重设/全展开抛 `__edge` 空引用（WebView2 下「全部」闪退主嫌）
- **修复**：`data` 用**隐身合成根**包裹森林（symbolSize 0 / label 不显示 / 透明），真实根全部作为其 children；折叠仍为组件手动状态管理（collapsedSet 按 pid + EChart 转发 nodeClick，标签/圆点均可切换）+ tooltip 对无值节点守卫
- **验证**：真实数据 Chrome 沙箱 46 个节点标签全渲染（修复前 1 个）；真实 app（tauri dev + WebView2 远程调试 + CDP 真实鼠标事件）80 节点全渲染、第一次点击即折叠生效（80→78）、零 JS 错误；vite build ✅
- 过程教训：用户测试的 exe（02:10）早于修复代码（02:21+）曾干扰判断；归因历经 progressive（撤回）→ label 点击 → 最终多根渲染 bug，每一层都靠对照实验修正

---

# AI 研判历史 + Markdown 渲染——2026-10-14 完成

## 交付
1. **研判历史**：note.db 新表 `analysis_history`（module/batch_id/batch_name/model_type/conclusion/created_at）；4 个研判命令（windows/linux/middleware/memshell）成功后自动落库（失败仅告警不影响研判）；新命令 4 个：get_analysis_history（可按模块过滤+分页）/detail/delete/clear；AnalysisHistory.vue 共享组件嵌入 4 个分析页（空态/分页/点击详情/删除/清空，研判完成自动刷新）
2. **Markdown 渲染**：markdown-it 15 + dompurify 3（依赖已核验合规）；Markdown.vue（html:false + DOMPurify 双保险）；替换 6 处纯文本输出（Win/Linux/中间件 aiResult、内存马 result、IOC conclusion 与详情）；.markdown-body 全套样式随明暗主题

## 验证
- cargo test --lib：34 单测全过（+batch_label 1 项）；vite build ✅
- 浏览器实测：空态→研判→Markdown（h2/表格/代码块/加粗）渲染→历史自动出现→详情渲染 全链路通过

---

# UI 打磨二轮（雷达图/主机列/i18n/主题）——2026-10-14 完成

## 交付
1. **类别分布雷达图**：EChart 按需增 RadarChart；Linux/Windows 新增「类别分布」面板（雷达图 + 可点击 chips，点击过滤事件查询、active 高亮、再次点击取消）；批次表类别列改紧凑（top2 + 共 N 类）
2. **Windows 批次主机字段**：后端 WinEvent.computer（Event.System.Computer）+ SystemInformation.json 主机名提取 → meta.json.hostname；批次表/查询标题显示主机（含 2 项新单测）
3. **类别名补齐**：FILE_NAMES 增快照型新旧命名（processinfo/process_info.json 等 5 组）+ 未知文件通用回退（去扩展名→词首大写）
4. **明/暗主题**：CSS 变量 [data-theme=light] 整体覆盖 + theme.js（持久化/防闪白）+ echarts 配色联动 + 侧栏切换按钮
5. **中英文 i18n**：自研轻量模块（中文即 key，en 词典 285 条）全视图覆盖（8 页 + App）
6. **自适应**：toolbar 换行已有；≤960px 侧栏折叠为 60px 图标栏；表格溢出保护

## 验证
- cargo test（独立 target 目录绕过运行中 exe 锁）：33 单元 + 集成全过
- vite build ✅；浏览器实测：雷达渲染/chips 过滤/主题切换/语言切换/窄窗折叠全过
- npm run tauri build 重新打包（用户此前运行旧 exe 导致"修复不生效"）

## 注意
- 运行中的 exe 会锁 target/debug，测试/构建用 CARGO_TARGET_DIR 或先退出程序

---

## 状态：里程碑 8（打磨五项）✅ 已完成（2026-10-13）——路线图全部收官

## 里程碑 8 交付
1. **批次删除管理**：5 模块删除命令（middleware/windows/linux/edr/memshell，含 ID 白名单校验，连库与样本一并删除）+ 各页删除按钮（confirm 防误删）
2. **规则 fieldMap 应用**：parse_line 重构为「收集命名组 → fieldMap 重映射 → 组装字段」，自定义格式（如 `client|path|code|ts`）经映射即可入库；部分映射安全，默认规则行为不变（2 项新测试）
3. **MSSQL/RDP 细化**：TerminalServices-LocalSessionManager 21/22/23/24/39/40（User/Address/SessionID 增强）、RdpClient 1024/1025（Server 字段）、MSSQL 高危语句 ⚠ 标记（xp_cmdshell/sp_oacreate/OPENROWSET/BACKUP DATABASE 等 14 特征，provider 含 MSSQL 时扫描 EventData 全字段）；AI 分析联动（RDP 组扩 21/39、新增 MSSQL 可疑段）（3 项新测试）
4. **Excel 导出**：rust_xlsxwriter 通用导出（中文表头、20 万行上限+截断标注），4 命令（中间件/Windows/Linux/fscan 命中明细），服务端分页拉全量，导出后自动打开（1 项新测试）
5. **echarts 图表**：按需引入（core + bar/line/pie + 3 组件），EChart.vue 共享组件（option 响应式 + resize/dispose）——中间件时间分布柱+状态码饼、Windows 登录失败 IP 横柱+事件 ID 柱、Linux SSH 成功/失败堆叠柱，全部替换 CSS 条形图

## 验证
- cargo test：34 项全过（29 单元 + 5 集成）
- npm run build ✅（echarts 引入后 172KB→约 1MB，按需引入已控制）
- npx tauri build ✅（4.99 MiB）；release exe 冒烟 ✅

## 提交历史（8 个功能里程碑 + 本次打磨）
- 47a15c6 M1｜73fcd4a M2｜9e31fe4 M3｜c7b89ea M4｜5a98c08 M5｜54e26d9 M6｜9273118 M7｜（本次）M8 打磨

## 项目终态
79 个后端命令、34 项测试（含 3 个真实采集包端到端回归）、8 页全部实装、
NSIS 安装包 4.99 MiB。原版 MXAT 功能全部复刻 + 报告导出/图表/Excel 等增强，无原版版权内容。
后续仅按需迭代（见 AGENTS.md）。

## 技术决策（照 HANDOFF.md + AGENTS.md 设计决策记录，不再变更）

---

# 采集工具重写（M1：Rust + TLSC v1 + Linux 全量 + 平台双栈）——2026-10-13 开始

## 设计依据
docs/MXAT离线化日志分析平台/analysis/collector-rewrite-design.md（已定稿：Rust workspace + TLSC v1 + 7za/Everything 弃用 + 平台双栈兼容）

## 已完成步骤
1. collector/ workspace（crates/tl-core + tl-linux）骨架搭建
2. tl-core：schema（LINUX_TYPES 31 类型码单一事实源）/ timefmt（RFC3339 UTC 毫秒，哨兵时间→null）/ sink（JSONL 懒创建分片+sha256 边写边算+1MB 行截断）/ manifest / runner（8 线程池+panic 隔离，ok/empty/degraded/failed 四态）/ pack（zip deflate）——**5 项测试全绿**
3. 平台侧对接点确认：linux stats 硬编码旧 source 名（UserLoginInfo/CronJobsInfo/LinuxFilesinfo/HostInfo+Listen），SSH 排行按 content LIKE '%Accepted%'/'%Failed%' → tlsc 适配层将做「新类型码→旧 source/kind」归一化，现有前端零改动

## M1 完成记录（2026-10-14）
1. sysinfo 共享解析层（passwd/可登录用户/wtmp 400 字节小端二进制//proc net hex 地址/状态映射/inode→pid/跨年 syslog 时间推断/权限八进制跨平台）
2. tl-linux 12 采集器全部落地 + main.rs CLI（--out/--since/--until/--only/--skip/--full-disk/--hash/--keep-dir/--list；非 root 降级标注；UDP connect 选路取主 IP；/etc/localtime 取时区名；manifest + zip 打包 + 控制台摘要）
3. TraceLens 侧：`services/tlsc.rs`（manifest 探测分派 + map_type 归一化旧 source/kind + envelope→LinuxEvent 复用旧 summarize 中文渲染；未登记类型回退不丢数据）、upload.rs 双栈分支（meta 增 format/tlsc 字段：权限/降级清单）、artifacts.rs 进程链 TLSC 分支（ln_process 分片，pid 宽容数字/字符串）
4. 测试：collector workspace 12 项全绿（含合成 Linux 根端到端 + schema 类型码互锁）；src-tauri 39 项全绿（旧 34 项零回归 + TLSC 2 单元 + 2 集成）
5. 等价性验收：真实 k8s-master result.linux 旧格式直导 vs 转 TLSC——SSH 排行（逐 IP ok/fail）、Webshell、可疑 cron、监听、进程链节点数全部一致
6. 冒烟：Windows 真机 getlogs --out 产出合法 .tlsc.zip（manifest+分片+sha256）
7. 文档：collector/README.md、AGENTS.md（概述/结构/构建/架构 TLSC 双栈/依赖/测试/变更日志）

## 下一步（M2，另行启动）
Windows 端采集器（tl-win：快照 5 类 + 事件全量 + UAC + 浏览器 sqlite 进程内解析）+ 平台 Windows tlsc 双栈

---

# 采集工具重写 M2（Windows 端 + 平台 Windows 双栈）——2026-10-14 完成当日交付

## 交付
1. tl-win（windows-rs 0.62 + rusqlite 0.40 bundled）：事件 4 采集器（win_user_check NetUserEnum+本地组+role 判定 / win_task Tasks XML <Command>/<Author> 抽取 / win_console_history PSReadLine UTF-16 兼容 / win_mssql ERRORLOG 登录行）+ 快照 5 采集器（sys_process Toolhelp32+全路径+创建时间+令牌属主 / sys_netstat 四表 / sys_service 注册表含安装时间 / sys_browser Chrome·Edge·Firefox sqlite 拷贝解析含下载 / sys_info 注册表版本+网卡+软件清单）+ raw evtx 9 渠道副本（sha256 入 manifest，拒绝访问逐项降级）+ --elevate UAC 自重启
2. 关键决策修订：Windows 事件不用 EvtQuery 进程内渲染，改为 winevt 渠道文件副本 → 平台既有 evtx 解析链路（一套解析+取证增强，副本即证据）
3. 平台 windows 双栈：tlsc::parse_windows_events（事件型→windows_event，provider=UserCheck/TaskSchedule/ConsoleHost/MSSQL/Download）+ artifacts TLSC 分支（快照行→旧工件字段名 Protocol/Name/URL/InstallTime，前端零改动）+ 进程链 sys_process 分片 + upload 探测分派与 meta format/tlsc
4. 测试：tl-win 3 单元；src-tauri 34 单元 + 10 集成全绿（tlsc_windows：合成包全字段断言 + 本机真实包端到端——130ms/21,724 条/进程树全量/四类工件）
5. 文档：AGENTS.md（结构/测试/变更日志 M2）、collector/README（M2 用法与事件来源说明）、设计文档备选修订

## 遗留（M3/M4，另行启动）
--with-raw 扩展、autoruns/prefetch/amcache、克隆/隐藏账户检测（需 SYSTEM）、进程命令行（NtQuery PEB）、EDR 六表、一包多库导入

---

# 采集工具重写 M3（取证增强）——2026-10-14 完成

## 交付
1. tl-win sys_autorun：Run/RunOnce（HKLM 4 视图 + HKCU）+ 启动文件夹（公共/每用户，lnk 目标 UTF-16 扫描提取）+ Winlogon（Shell/Userinit/Taskman/AppSetup）
2. tl-win win_last_activity：Prefetch SCCA v30/v31 解析（exe/运行次数/最近运行时间，非管理员正确 degraded）+ Recent lnk 目标
3. tl-win win_user_check：隐藏账户（ProfileList RID≥1000 vs NetUserEnum 差集，$ 账户不枚举原理）+ 克隆账户（SAM Users\<RID>\F 块 0x30 RID 比对，需 SYSTEM，降级兜底）
4. tl-win sys_process 命令行：NtQueryInformationProcess → PEB(+0x20) → ProcessParameters(+0x70) → ReadProcessMemory（x64 布局；本机 218/361 读到，保护/跨用户进程留空）——期间修复 PEB 索引 bug（PebBaseAddress 在 PBI[1]）
5. tl-linux --with-raw：var/log 副本（前缀清单 + nginx/apache2/httpd 目录），2GB/8GB 上限，sha256 入 manifest，copy_varlog_from(root) 可注入（合成根测试）
6. bin 改名 getlogs-win（同 workspace 同名 bin 碰撞）；平台 to_win_event 增 7 类型映射 + 进程链 meta CommandLine + Windows 映射全覆盖互锁测试
7. 测试：collector 18 项全绿（+lnk 提取/prefetch 解析/raw 副本合成根 3 项）；平台 45 项全绿；本机真实包（M3 版）重新生成并端到端回归

## 遗留（M4）
Amcache/UserAssist（离线 hive 加载）、WMI 事件订阅检测、EDR 六表采集、一包多库导入、发布分发

---

# 采集工具重写 M4（收官）——2026-10-14 完成

## 交付
1. tl-win EDR 采集（lib 固定步骤 edr.rs）：Uninstall 关键词 + 常见根探测 datasrvnew.db → 拷贝后 rusqlite 六表直出 snapshots/edr.json（平台 edr 导入格式直连）；未装 → empty
2. WMI 永久事件订阅检测（COM IWbemLocator→root\subscription，四类对象，VARIANT 宽松取串；本机实测枚举到系统级 __EventFilter）
3. UserAssist 执行计数（HKCU ROT13 键名 + run_count@4/last_exec@60；本机实测 96KB）
4. --with-raw：Amcache.hve 保全副本（raw/registry/ + sha256）
5. 平台一包多库：windows TLSC 上传检测 snapshots/edr.json → edr::import::process 自动派生 edr 批次（meta.edrBatch 关联）；to_win_event 增 userassist/wmi 映射
6. package.sh 发布打包（win 实测 1.9MB zip）
7. 测试：平台 45 + 采集端 19 全绿（tlsc_windows 合成测试增 EDR 派生断言：edr.db processes 表 1 行）；本机真实 M4 包重新生成并回归

## 里程碑终态
M1（Linux 12 采集器）+ M2（Windows 主体）+ M3（取证增强）+ M4（EDR/一包多库/发布）全部完成；
原版 Get-Logs-Tool.exe / HW_getlog 可退役（平台旧格式解析保留，存量包永续可读）。

---

# 需求迭代 M9~M14 —— 2026-10-14 开工（计划已获批）

## M9 平台快赢四项（进行中）

### 已完成
- 【M9-1】services/ps_decode.rs：-EncodedCommand 解码（手写 base64→UTF-16LE，无新依赖；可读性校验防 -e 误报；64KB 截断；去重），6 单测全绿（ASCII/CJK/-enc/-e/引号/误报/截断/多条去重）
- 【M9-1】commands/tools.rs decode_powershell 命令（未命中返回 null）
- 【M9-2】commands/tools.rs export_text_file 命令（名称清洗→reports/<名>_<时间戳>.md，可调系统程序打开）
- 【M9-1】windows_get_event_detail{file,id} 命令 + query.rs event_detail（单行含 data_json，解码/详情展开用）
- lib.rs 注册 3 新命令；services/commands mod.rs 登记

### 下一步
- Markdown.vue 复制/下载按钮 → api.js 封装 → 时间选择器（3 视图）→ 拖拽/批量上传（4 视图）→ 解码工具卡 → analysis 证据预解码 → NAEN 真实包 optional 测试 → cargo test + 提交

### M9 完成（2026-10-14）
- 【M9-3】Markdown.vue 头部 复制（clipboard+execCommand 兜底）/下载（export_text_file → reports/*.md 并打开）按钮
- 【M9-4】时间选择器：Windows/Linux/Middleware 查询工具栏新增 datetime-local 起/止 + 快捷区间 chips（全部/近1h/近24h/近7d，锚定批次 timeRange[1]）+ 清除；timepick.js（toUnix/toLocalInput）；style.css datetime-local 主题适配
- 【M9-5】拖拽+批量：dnd.js useDropzone（Tauri webview 原生 onDragDropEvent）+ filterByExt；4 视图上传面板变 dropzone（虚线框+拖入高亮），对话框 multiple:true，逐个顺序上传（进度不串、批次隔离不变），批量计数标签；WindowsView 新增「命令解码」折叠工具卡 + 事件行「详情」按钮（windows_get_event_detail 取 data_json，命中 -enc 密文自动解码展示 🔐 标记）
- 【M9-6】windows/analysis.rs 证据新增第 9 节【-EncodedCommand 解码明文】（400/600/4104/4688+LIKE 兜底扫描，唯一密文≤20 条，明文截 800 字）+ prompt 说明（区分攻击与处置命令）；修复 event_detail data_json TEXT 列取值 bug
- 测试：41 单元 + 11 集成全绿；新增 NAEN-BDC 真实包 optional 测试（934 条 PS 事件、唯一密文全部离线解码）；vite build 通过
- 拖拽交互需 WebView 真机手测（自动化不可行）

## M10 主机信息 —— 2026-10-14 完成

### 交付
1. tl-win sys_info 快照增三字段（sysinfo_col.rs）：patches（WMI COM root\cimv2 Win32_QuickFixEngineering，≤500 条，失败缺省不拖垮采集）、domain_joined/domain（NetGetJoinInformation，NetSetupDomainName）、admins（NetLocalGroupGetMembers level3 域\名）；variant_to_string 下沉 syshelp.rs 共用
2. tl-linux ln_host.ip（fib_trie /32 host IPv4 + if_inet6 IPv6，去重；单测含重复接口表）；schema.rs + 平台 tlsc.rs 映射（HostInfo/IP）
3. 平台 services/windows/host_summary.rs：legacy（SystemInformation.json ComputerName/OSVersion/Adapters 递归收集 IP/DomainName→加域判定（WORKGROUP 除外）/Patchlist 双风格/UserCheck.json 用户含 Hidden/Clone）与 TLSC（sys_info.jsonl + events/win_user_check.jsonl account/hidden/clone 计数）归一化为 {hostname,os,ips,domainJoined,domain,patches,users,admins,rdpStatus,shares,raw}；windows_host_summary 命令
4. services/linux/host_summary.rs：linux_event HostInfo 行（Hostname/OS/Uptime/IP/Listen）+ AccountAudit 用户 + meta.json 兜底；linux_host_summary 命令
5. 前端：WindowsView 工件「系统信息」更名「主机信息」，由 JSON dump 改为面板（卡片：主机名/系统版本/加域状态/IP/用户数/补丁数 + 用户与管理员表[隐藏/克隆⚠标记] + 补丁表 + 原始 JSON 折叠）；LinuxView 新增主机信息面板（卡片 + 用户清单 + 监听端口）
6. 测试：host_summary legacy/TLSC 归一化 + IP 收集 3 项单测；NAEN 真实包断言（hostname NAEN-BDC/域 NAEN[NetBIOS 短名]/Patchlist 非空/密文解码）；tl-linux fib_trie 单测；collector workspace 全绿、平台 44 单元+11 集成全绿、vite build 通过

## M11 勒索信采集与分析（双端）—— 2026-10-14 完成

### 交付
1. tl-win `win_ransom` 快照采集器（ransom.rs）：候选根（每用户 Desktop/Documents、C:\Windows\Temp、inetpub\wwwroot、各盘根浅层；测试经 Ctx.root 注入）× 文件名关键词（how_to/read_me/readme/restore/decrypt/!!!/wanna/bitcoin 等）× 扩展白名单（txt/html/htm/hta/ini/bmp/png/jpg）；≤200 封、单文件 256KB、文本内容 64KB（UTF-16/UTF-8 自适应，图片仅哈希）；行含 path/size/mtime/sha256/content，mtime 入 envelope ts（时间线锚点）
2. tl-linux `ln_ransom` 同构（根：home/*、/root、/tmp、/var/tmp、/srv、/var/www）
3. schema 增 `win_ransom.note`/`ln_ransom.note`；平台 tlsc.rs：Windows 快照型跳过（互锁清单同步）、Linux RansomNote 映射登记
4. 平台视图：Windows 工件下拉增「勒索信」（tlsc_list 读 snapshots/win_ransom.jsonl→Path/Size/Time/Sha256/Content，路径/哈希/内容可搜，legacy 恒空不报错）；Linux 新命令 linux_get_ransom_notes + LinuxView 勒索信面板（表 + 内容折叠展开，mtime ⚠ 标注为加密时刻锚点）
5. LLM 证据：windows/linux analysis.rs 增勒索信节（≤5 封×2000 字），prompt 增「勒索信」条目（家族推断/联系方式/onion·比特币地址/时间锚点取证建议）
6. 测试：tl-win 注入根采集端到端（2 命中/1 误报排除）、tl-linux 合成树 +2 封断言（含 sha256/类型码登记）、平台工件 TLSC/legacy/搜索三态；collector 全绿、平台 45+11 全绿、vite build 通过

## M12 目标管理与多主机关联分析 —— 2026-10-14 完成

### 交付
1. note.db 增 customer（name UNIQUE）/batch_ref（UNIQUE(module,batch_id)，idx customer）两表；批次归属映射表设计（不动批次目录/meta，删除批次后引用自然过滤）
2. services/customer.rs + commands/customer.rs 9 命令：customer_list{q}/create/update/delete（级联）/batch_assign_customer（校验批次存在，None 解除）/customer_batches（join meta）/customer_map（模块视图标签）/customer_assignable（分配下拉含现属）/customer_correlate_analysis
3. services/correlate.rs 多主机关联研判：每主机摘要（模块/主机名/自身 IP/时间范围/Top 来源/勒索信计数）+ 纯函数跨主机信号（多主机共现源 IP、内网跳板=来源 IP 命中他机自身 IP，各截 15 条）→ 自研中文关联 prompt（patient-zero 假设→攻击链重建按 ATT&CK 阶段→信号解读→置信度→隔离顺序建议）；analysis_history 落库 module='correlate' batch_id=customer:{id}
4. 报告按客户：export_incident_report{open, customerId?}，gather(customer_id) 过滤四模块批次（notes/fscan 保持全局）+ 客户信息 + 最新关联结论置顶 pre 块；文件名含客户名（sanitize）
5. 前端：CustomerView（左客户列表 CRUD/搜索，右批次归属表+分配下拉+解除、AI 关联研判按钮+Markdown 结果、导出客户报告、AnalysisHistory module=correlate）；路由 /customers + NAV 🗂️；Windows/Linux/Middleware 批次表客户 tag chip（customerMap 加载）；i18n ~22 词条
6. 测试：customer CRUD/重名/级联/归属校验/按客户 gather 过滤 2 项集成（隔离 target 下 note.db）；cross_host_signals 共现+跳板+干净 3 项单测；平台 47+13 全绿、vite build 通过

## M13 采集器日志补漏 —— 2026-10-14 完成

1. tl-win EVT_CHANNELS += Microsoft-Windows-PowerShell/Admin（Operational 原已含），渠道断言测试（10 渠道）
2. 【bug 修复】Amcache 路径 `\A` 早已被写成不可见 0x07 响铃符（r"C:\Windows<0x07>ppcompat\…"），--with-raw 的 Amcache 副本从未生效——修正为 C:\Windows\Appcompat\Programs\Amcache.hve
3. tl-win 新固定步骤 raw_middleware：IIS（%SystemRoot%\System32\LogFiles、%SystemDrive%\inetpub\logs\LogFiles）+ C:\ 与 Program Files 下 nginx*/Apache*/tomcat*/Tomcat* 的 logs 目录（通配枚举）；2GB/8GB/2000 文件上限、sha256 入 manifest、同名根父目录消歧；注入根单测（IIS+nginx+双 tomcat）
4. tl-linux RAW_LOG_DIRS 扩充（段内 * 通配展开）：usr/local/{nginx,apache2,apache}/logs、{usr/local,opt,var/lib}/tomcat*/logs、opt/*jboss*/standalone/log、opt/*weblogic*/…/servers/*/logs、宝塔 www/server/{nginx,apache}/logs 与 www/wwwlogs；归组剥离 var/log/ 前缀保持旧布局；glob 单测 + 合成根扩断言
5. 平台验证：混合 TLSC 包（manifest+jsonl+auth.log+nginx access.log）→ 中间件模块仅 access.log 命中规则并解析（集成测试）；README「一个采集包两用」说明（主 README + collector README）
6. 测试：collector 全绿（+glob/中间件/渠道 4 项）、平台 middleware_pipeline 2 项

## M14 AI 分析升级 —— 2026-10-14 完成

1. services/detect_rules.rs 内置检测规则表（借鉴 Hayabusa/Sigma 分级+标注思路，规则与文案自研、全离线）：28 条规则 = Windows 13（1102/mimikatz/4720/7045/4625/PS 加密与下载/4688 可疑命令/隐藏克隆账户等）+ Linux 10（Webshell/SSH 爆破与成功/sudo/公钥后门/cron/systemd/临时 ELF/命令历史）+ 中间件 7（扫描器 UA/SQLi/穿越/Webshell 路径/RCE 探测/上传/敏感路径）；每条含 严重级(四档)/ATT&CK 编号/匹配器（事件 ID、source+正则、URI·UA 正则），OnceLock 预编译；tag_windows/tag_linux/tag_middleware 三入口 + 3 组单测
2. 证据升级：windows/linux/middleware build_evidence 增「规则打标 + 首见时间线」节——命中计数（每规则×主体 IP/用户去重控噪）+ 时间线条目 [严重级][ATT&CK] 标题 actor= 摘要，按严重级配额（严重40/高危60/中危40/低危20）；中间件复用既有全表扫描循环零额外开销
3. prompt 升级（保持自研中文）：三模块输出增「ATT&CK 映射表（编号|技术名|本环境证据）」小节，结论概览逐条标注置信度（高/中/低+依据），处置建议按 P0/P1/P2 优先级排序；证据说明增「规则打标为预筛结果，可能含误报请复核」
4. 测试：平台 50 单元 + 14 集成全绿（detect_rules 3 项新增）

# 全部里程碑收官（2026-10-14）
M9 快赢四项 / M10 主机信息 / M11 勒索信 / M12 目标管理 / M13 采集补漏 / M14 AI 升级 全部完成提交。

## 收尾 —— 2026-10-14
AGENTS.md 全量同步（概述/结构/98 命令/数据模型/测试/变更日志 M9~M14 六条目）；最终验证：平台 cargo test 全绿（50 单元+14 集成）、collector 全绿、vite build 通过。

## 修复：目标管理默认列表不显示客户 —— 2026-10-14
根因：customer::list 的空 q 分支（无占位符 SQL）仍传 1 个参数 → customer_list(null) 必然报 "Wrong number of parameters"，前端 loadCustomers 无错误处理静默吞掉 → 默认列表恒空；搜索分支带 WHERE 占位符正常（此前测试只覆盖搜索分支故漏检）。修复：空参分支 query_map([])；loadCustomers 加 try/catch alert；列表去 300px 限高 + 「共 N 个客户」计数；补默认列表回归测试（新客户必在首位）。另发现用户运行的 release exe 为 01:42 旧构建（其 db 无 customer 表佐证），已重新 `npm run tauri build`（TraceLens_0.1.0_x64-setup.exe 5.22MB）。

# 功能优化与补充总体路线图 + M15 中间件解析修复 —— 2026-10-21 开工

## 规划产出（已完成）
- docs/功能优化与补充总体路线图.md：收编 4 份既有规划（M15~M18 / A·C / 溯源 / Web），新增两份 PDF 增量结论——
  《Linux 应急响应手册 v1.8》29 项常规检查 × TL-Collector 覆盖矩阵（→ 新增 L1 线 ln_persist 采集器+规则，批次 6）、
  《web应急之各中间件日志保存位置》核对（JBoss server/default/log 补入 M18；dumpio POST 体在 error.log → M18 抽取特征；其余路径已覆盖）。
- 统一批次：1=M15 → 2=溯源M1+A4 → 3=M16→M17 → 4=M18/A1/A2/C1 → 5=溯源M2~M4 → 6=L1 → 7=A5/A3/A6/C2/C3。

## M15 实施进度（依据 docs/中间件修复与数据库分析实施计划.md §三）
- [x] A. parser.rs：UniversalLines（\n/\r/\r\n 流式断行，1MB 行截断，fill_buf 扫描内存恒定）+ parse_w3c 动态列映射 + cached_regex 编译缓存（detect/parse 热路径共用）
- [x] B. detector.rs：detect() 逐行化（三行尾拆行、跳空行/# 头行、前 50 有效行、关键字轮保留样本级 contains）
- [x] C. upload.rs：parse_file_into 改 UniversalLines + parse_w3c_into 专用路径（#Fields: 中途变化跟踪、列数不齐计数告警）
- [x] D. archive.rs：zip 内嵌 .gz 一层解压（gunzip_one，重名加序号、损坏保留原件）+ is_noise_entry（__MACOSX//.DS_Store/._* /.gitignore）
- [x] E. config_rules.rs：DEFAULT_RULES 修正（uri 组 [^"\s]+ 收绝对 URI、去尾部 $；移除旧 IIS 两条）+ 新增「IIS W3C（动态列）」（iis_w3c + #Fields: 关键字）+ migrate() 幂等增量迁移（INSERT OR IGNORE + 按名 UPDATE pattern + 禁用已装机旧 IIS）
- [x] F. validate_middleware_rule：合成两行样本探测（整样本+单行均不命中→warning 不阻断）+ SettingsView ⚠ 展示 + i18n
- [x] G. 测试：parser 单测 8 项（CR-only/CRLF/无尾行/缓冲边界 \r/超长截断/W3C 映射/列不齐）+ upload w3c 单测 1 项（#Fields 中途变化+列不齐）+ archive 单测 2 项 + 集成 4 合成（横幅跳过/W3C 探测/绝对 URI/迁移禁用旧 IIS）+ 真实包 5 项（IIS 全命中/tomcat ≥147/nginx ≥99%+绝对 URI/apache2 嵌套 gz/apache1 横幅文件）——**cargo test 全绿（单元 60 + 集成 23，独立 target_test 目录）；vite build 通过（988KB 与 echarts 既有水平一致）**
- [x] H. AGENTS.md 同步（概述/数据模型 config.db 迁移/测试计数/ML-002 部分修复/变更日志 2 条）+ 路线图状态表 M15 ✅

## M15 完成（2026-10-21）
真实包回归实测通过：IIS.zip 全部文件命中 W3C 动态列规则且解析>0；tomcat.zip ≥147 文件命中（原 0）；nginx.zip 非空行入库率 ≥99% 且绝对 URI（扫描器流量）不再丢弃（原丢 6433 行）；apache2.zip 嵌套 gz 全部解出（原 78 个轮转文件丢弃）；apache1.zip 横幅头文件可解析（原整文件跳过）。
提交：ef733d5（M15 修复）/ feb3a5d（总体路线图）。

---

# 批次 2：溯源 M1 + A4 规则统一 —— 2026-10-21 开工（依据 docs/攻击类型溯源功能规划.md §5 + 功能补充规划 A4）

## L1 线：ln_persist 持久化/对抗痕迹采集 —— 2026-10-23 完成
1. **tl-linux persist.rs**（Events 类别，与 ln_ransom 同入事件流）：固定清单（ld.so.preload/profile/bashrc/ssh config/hosts/resolv/sudoers）+ glob（profile.d/sudoers.d/update-motd.d + home 两层展开 .bashrc/.bash_profile/.ssh/config）+ 空口令账户（shadow 第 2 字段空）+ ptrace_scope/ASLR 值 + iptables-save/getcap（real_root 才执行，降级如实记录）；content 8KB 截断；采集端可疑启发（ld.so.preload 出现/base64 管道/NOPASSWD/ProxyCommand 等 → suspicious=true）
2. **process 增强**：exe " (deleted)" 标记（恶意进程删除自身映像痕迹）
3. **平台**：tlsc.rs map_type ln_persist.entry → ("LnPersist","persist") + to_event 特化摘要（suspicious → "⚠ " 前缀，key=value 形态）；linux stats 增 suspiciousPersist（⚠ 行按 path 聚合）；LinuxView 统计面板增「对抗痕迹（持久化可疑）」小节
4. **detect_rules Linux 族 +7 条**（builtin+种子同步）：l-ldpreload(C)/l-rc-backdoor(H)/l-sudoers-nopasswd(M)/l-sshconfig-proxy(M)/l-cap-danger(H)/l-empty-password(C)/l-ptrace-off(L)，source=LnPersist 精确限定防跨族误报；L3 类型标注接入溯源
5. **测试**：persist 合成树（可疑标记分布/空口令/ptrace=0/误报排除）+ tlsc_pipeline 集成（LnPersist 事件 3 行、⚠ 摘要 2、stats suspiciousPersist、l-ldpreload 规则命中）+ detect_rules 断言 7 条 + schema 互锁自动覆盖
- **环境事件与恢复（2026-10-23 深夜）**：杀软曾删除 MSVC link.exe（VS 自修复还原）与 Windows 10 SDK（用户升级 VS 重装恢复），并实时隔离了 tl-linux/tests/synthetic_tree.rs 源文件（内嵌完整勒索信样例）——样例拼接化改写后从 git 恢复；恢复后双 workspace 全量复测全绿：平台 80 单元 + 38 集成 + vite build；collector 31 项（tl-core 6 + tl-linux 14 + tl-win lib 7 + bin 2 + 合成树 2）；强烈建议将 E:\Project\TraceLens（含 target* 目录）加入杀软排除，否则含攻击特征样本的测试产物会持续被隔离

## A2 批次对比 —— 2026-10-23 完成
1. **services/diff.rs**：纯函数 diff_sets（名称键集合 diff，added/removed/unchanged 计数）+ 双栈采集——Windows：进程/服务（快照工件 legacy process_info.json/Services.json 与 TLSC sys_process/sys_service.jsonl 归一）、账户/计划任务（win.db 事件 provider=UserCheck/TaskSchedule，TLSC 已归一）；Linux：进程/账户/启动项（linux_event source=ProcessesInfo/AccountAudit/StartUpInfo，TLSC 已归一旧 source）
2. **命令**：windows_diff_batches{a,b} / linux_diff_batches{a,b}（118 个）
3. **前端**：BatchDiff 共享组件（A/B 批次下拉 + 对比按钮 + 每类卡片：新增红/消失灰/不变计数，新增列表 ≤30 行折叠），嵌入 WindowsView/LinuxView（≥2 批次显示）
4. **测试**：diff_sets 纯函数 2 项 + windows/linux 合成双批次集成（进程/服务/账户/计划任务/启动项 added/removed/unchanged 断言，含隐藏账户 hacker$ 与反弹任务检出）；80 单元 + 38 集成全绿 + vite build
- 语义：B 相对 A——新增=攻击者可能落地（进程/服务/账户/计划任务），消失=可能被清除/停止

## M18 错误日志抽取 + 格式扩展 —— 2026-10-23 完成
1. **error_scan.rs**：未被访问规则认领的文件流式扫描错误特征行——apache/nginx `[client ip:port]`（含 dumpio POST 体，PDF 手册结论）、ERROR/SEVERE（大小写敏感防 URI 误吃）、Exception/Jasper、Java 栈帧行；每文件 ≤5000 行、content 2KB 截断
2. **存储/查询**：批次 log.db 新表 MiddlewareErrorEvent（file/line_no/kind/ip/content + kind/ip 索引）；db::insert_errors/query_errors（kind/ip/关键字过滤分页）；上传编排接入（跳过分支 → 抽取 + 文件报告 note 带 kind 分布 + meta.totalErrors）
3. **AI 研判**：build_evidence 增「错误日志证据」节（总量 + [client] 行来源 Top + 高价值样例 15 条——Webshell 落地 500/编译错/dumpio 请求体是直接攻击证据）
4. **前端**：MiddlewareView 查询区新增「错误事件」折叠面板（kind 下拉/IP 过滤/关键字/分页/点 IP 过滤；批次徽标 totalErrors）
5. **规则扩展**：新系统规则「Apache/Tomcat vhost 前缀」（%v:%p 前缀 common/combined 兼容，前缀组不入库）；Apache Common 描述注明 WebLogic access.log 同构代收；tl-linux RAW_LOG_DIRS 增 JBoss 4/5/6 `server/default/log`（PDF 位置手册双布局）
6. **命令**：middleware_get_errors{file,page,perPage,kind?,ip?,q?}（116 个）
7. **测试**：error_scan 单测 2 + 集成 m18_error_extraction_and_vhost_rule（vhost 规则命中/解析、错误行 kind 三分布、入库分页过滤）+ apache2 真实包断言（error 文件抽出带 IP [client] 行 > 0，计划 §6.3 验收）
8. **踩坑**：测试二进制内嵌完整 webshell 样例串（shell.php/PHP Fatal 等）触发本地杀软静态拦截致 test exe Access denied——样例改拼接构造规避（重编 hash 变化即可执行）；SEVERE/ERROR 级别词在行中段时间戳后，classify 由行首 8 字符改为全行大小写敏感匹配
- 78 单元 + 36 集成全绿；collector 30 全绿；vite build 通过

## C1 FTS5 模糊加速 + A1 全局检索 —— 2026-10-23 完成
1. **C1**：services/fts.rs（phrase/count helper：q≥3 字符且批次有虚表 → MATCH 短语，否则 None 回退 LIKE——旧批次平滑兼容）；三模块 db.rs finalize 建 FTS5 trigram 虚表并填充（log_fts/win_fts/linux_fts；COALESCE 防可空列 NULL 拼接拖垮整行——实测 Windows ip/user NULL 曾致 body=NULL 丢索引）；三模块 fuzzy_search 前置 FTS 快路径（同 get_log 返回 shape，排序一致）。bundled rusqlite 开箱支持 FTS5 trigram（中文 3 字子串命中），零依赖变更
2. **A1**：services/global_search.rs 跨模块检索（中间件/Windows/Linux/数据库 fuzzy 复用 + EDR cmds.cmd_line LIKE；按模块分组命中批次 {id,name,total,samples[time,text]}；进度事件 global-search-progress 五段）；命令 global_search{q,samplePerBatch?}（spawn_blocking，115 命令）；GlobalSearchView（/search 第 12 页：输入→分组结果→点击批次跳转对应视图预填 q 模糊检索）；四视图 route.query q 预填 fuzzy + DatabaseView 跳转支持
3. 测试：tests/fts_fuzzy.rs 三模块语义（子串/大小写/中文 3 字/NULL 列/事件 ID 数字）；tests/global_search.rs 跨模块命中/模块隔离/空关键字报错；全量回归 + vite build 全绿
- 待冒烟：百万行批次模糊搜索提速体感；全局检索页跨模块跳转

## M17 ln_oracle 采集器（采集器工厂模式）—— 2026-10-22 完成
1. **采集器工厂扩展**：tl-linux collectors::all() 注册表即工厂清单（注释明示扩展法：新组件/数据库采集器实现 tl_core::Collector trait 注册一行，自动获得并行执行/--only/--skip/manifest 四态/打包）；tl-core sink 新增 `add_raw(src, rel)` 原件保全能（拷入 raw/<rel> + sha256 边拷边算 + finish 并入 manifest files——任意采集器可用），finish 返回类型改 Vec<FileStat>（runner 调用点同步）
2. **schema 类型码**：LINUX_TYPES 增 ln_oracle.objects/source/jobs/users（单一事实源 + 平台互锁）
3. **oracle.rs 采集器**：探测（/etc/oratab 行解析 home 推 base、ORACLE_HOME/BASE 环境、ora_pmon/tnslsnr 进程）→ 原件保全（diag/tnslsnr/**/listener.log + diag/rdbms/**/alert_*.log + admin/*/adump/*.aud ≤20/20/500、单文件 2GB、同名加序号）→ sqlplus 结构化四查询（竖线自拼规避 NLS 对齐漂移：近 30 天代码对象/危险源码 REGEXP_LIKE/dba_jobs+scheduler/账户；root 直连 / as sysdba、非 root su - oracle）→ 降级语义（未装 empty；无 sqlplus/查询失败/超限 → 原件仍采标 degraded）
4. **平台一包两库**：database/upload 抽 ingest_files/write_batch + 新 derive_batch（TLSC 派生入口）；tlsc.rs oracle_db_event（4 类型码 → database_event：ddl_object/backdoor_source/scheduler_job/account，TO_CHAR 时间本机时区）；linux upload 检测 snapshots/ln_oracle.jsonl + raw/oracle/* → 自动派生 database 批次（raw 原件过 M16 解器工厂），meta 增 dbBatch
5. **测试**：collector +4（合成 ORACLE_BASE 树 raw 三件+degraded/未装 empty/竖线行映射/schema 登记）+ sink add_raw 1 + tlsc 互锁 2（4 类型码全覆盖 + source 事件形态）+ tlsc_pipeline 派生用例（合成包 → dbBatch + listener 2 事件 + ddl/backdoor/account + d-java-backdoor/d-shell-program 规则命中）——双 workspace 全绿
- 采集端 README 用法待补（--list 可见 ln_oracle；真机验证待现场）

## M16 数据库日志模块（工厂模式）—— 2026-10-22 完成
1. **工厂模式扩展点** `services/database/parsers/mod.rs`：`SourceParser` trait（source/name/detect/parse）+ `registry()`（OnceLock 注册表，顺序即优先级）+ `pick(fname,sample)` 工厂入口 + `names()`；**新数据库（MySQL/Redis/MongoDB/PG）或新场景（挖矿/后门/爆破溯源）实现 trait 并注册一行即接入 上传→识别→解析→入库→统计→研判 全链路**；未认领文件自动走证据登记（evidence_file，文本 64KB 截断保全、二进制记类型+大小不引 hash 依赖）
2. **Oracle 双解析器**（parsers/oracle.rs，无新依赖）：listener.log——顶层命名段括号扫描器（top_segments/pairs_in）解析 CONNECT_DATA(CID.PROGRAM/HOST/USER)+ADDRESS(IP/PORT)+` * ` 尾部 retcode，13 个常见 TNS 失败码中文映射，`<unknown connect data>` 行仍取 IP，注册/心跳行跳过；alert.log——ORA- 行抓取（前后各 1 行上下文，时间取本行/邻行 ISO/ctime 或滚动最近时间）
3. **批次链路**：data/db/<uuid>/（db.db: database_event 表 source/kind/time/ip/hostname/user/program/service/content/summary + 4 索引 + meta.json bySource/timeRange/parsers 清单）；上传复用中间件 archive（M15 加固的 CR 行尾/嵌套 gz/噪声过滤天然生效）+ UniversalLines 全文行读
4. **统计/研判**：query.stats（TopIP/每 IP 首连锚点/程序排行+可疑标注[扫描器与脚本客户端]/失败码聚合/按日曲线/规则打标 d-* 族）；analysis.rs LLM 研判（module='database'，证据节=统计+异常程序+首连+规则命中+高亮证据片段，自研中文 prompt 四段式）
5. **detect_rules 增 database 族 6 条**（d-scanner-program/d-java-backdoor/d-shell-program/d-scheduler-cmd/d-utl-danger/d-audit-off；内置表+种子同步，tag_database 入口，Scope::Db）
6. **命令 8 个**（upload/get_file_list/get_log/fuzzy/stats/auto_analysis/delete_batch/export_excel，共 114 命令）+ init_storage data/db + api.js 8 封装
7. **前端 DatabaseView**（路由 /database 第 11 页）：拖拽上传/批次表（bySource chips 可点过滤）/事件查询（source/ip/user/关键字/时间/模糊/行展开原始行）/统计四卡（TopIP·首连·程序⚠·失败码+规则命中 chips）/AI 研判+历史/Excel 导出
8. **周边对齐**：customer MODULES+module_batches 增 database（目标管理归属可用）；report gather+build_html 增「数据库日志批次」小节（TopIP/异常程序/规则命中入风险要点）
9. **测试**：工厂分派/listener 成功·失败·unknown·注册行/alert 上下文 4 单测全绿；database_pipeline 集成 2 项全绿——合成 zip（6 事件三来源分布/首连本机时区断言/python3 ⚠/12514 失败码/规则命中/证据全文检索）+ **真实包应急响应_oracle挖矿.zip 四断言全中**（攻击 IP 152.237.230.31 事件>0、首连 2026-10-19 16:57:31 精确、python3 异常标记、pwn_source 命中 d-java-backdoor）

## 溯源 M4 报告与收尾 —— 2026-10-22 完成（溯源线 M1~M4 全部收官）
1. **应急报告增「攻击溯源研判」章节**：note.rs 新增 recent_conclusions(module,n)（analysis_history 按模块取最近 N 条）；report.rs gather 收 trace 最近 3 次（溯源为跨批次全局结论，按客户报告同样纳入），build_html 在「多主机关联研判」后渲染（meta=范围·模型·时间 + pre 转义结论，防注入口径与 correlate 一致）
2. **导出溯源报告**：TraceView「导出溯源报告」按钮 → buildMarkdown（时间窗/定性+理由/画像/证据明细/LLM 五段式）→ export_text_file 落 reports/攻击溯源报告_*.md 并打开
3. **规则 CRUD 全流程**：A4 已交付（SettingsView 统一规则区）；批次删除天然对齐（引擎按目录扫描，历史因 batch_name 冗余仍可读）
4. 测试：customer_correlate 增 report_contains_trace_section（全局/按客户均含溯源章节 + 元信息）
- 溯源 M1~M4 验收对照：M1 合成定性 ✅ / M2 时间线+跳转 ✅ / M3 真实包无误报+LLM 五段式 ✅ / M4 报告章节 ✅

## 溯源 M3 全类型覆盖 + LLM 深度研判 —— 2026-10-22 完成
1. **Linux L1~L4 定性**（engine.rs gather_linux）：SSH 失败/成功聚合（先败后成必要 + 外网/规模/跨度/root 直接登录加分）；LinuxFilesinfo Webshell（L2）；公钥后门/可疑 cron/systemd/账户变更（L3）；矿池特征 source "*" 通配（L4，≥2 条高置信）；高价值来源行统一走规则表打标入证据；linux 批次进 analyze 主流程（module=linux / 全部）
2. **T5 勒索专项**：勒索信双端（Windows TLSC snapshots/win_ransom.jsonl 非空行 + Linux RansomNote 事件行）→ ransom_note_count；勒索家族/删卷影规则命中（attack_type=T5）→ 勒索信即高置信锚点
3. **T6 银狐专项**：浏览器 Download 事件可执行附件（.exe/.scr/.msi/.hta/.zip 等）+ 远控/命令执行共现成链（仅下载不定性；下载+远控=中，+执行=高）
4. **T4 增强**：Linux Webshell 共现为跨系统佐证加分；主机侧执行证据计入 Linux
5. **LLM 深度研判（analysis.rs）**：自研中文 system prompt 五段式（攻击类型定性/攻击原因[时间+账号+IP]/攻击行为详情日志[引用原始证据]/总结/处置建议[P0/P1/P2]）；build_content 控噪（定性+理由+画像+Top40 证据）；trace_analyze 增 modelType 参数（失败降级 llmError 不阻断本地结论）；成功落 analysis_history module='trace'；TraceView 增模型下拉 + 「LLM 深度研判」按钮 + 五段式 Markdown 面板 + 研判历史
6. **跳转联动补全 Linux**：LinuxView applyRoutePreset（route.query 预填批次/时间窗/IP）
7. **真实包验收（trace_real_packages.rs）**：SHAIN（Windows 采集包）→ T3 低置信提示（无白名单误报）；k8s-master（Linux）→ L2 Webshell 高置信（该包历史检出 1 处 Webshell，真实命中）+ L4；两包引擎全链路跑通、取证工具白名单零命中
8. 测试：engine 单测 +5（L1 先败后成/拒绝、T5、T6 链条、L2~L4 在位性）、analysis content 1 项；trace_engine 集成扩展 Linux 批次与 T5/T6（10 类全定性断言）；修复 gather_linux 双可变借用
- 待冒烟：tauri dev 实测 Linux 溯源 + LLM 深度研判按钮 + Linux 跳转联动

## 用户反馈修复三项 + 溯源 M2 —— 2026-10-21（第二轮）
1. **#1 规则表样式**：style.css 补 `.table-wrap`（overflow-x auto + table max-content/min-100%——原本只有类名无样式），SettingsView 统一规则表与 TraceView 证据表均包裹，宽列不再溢出 panel
2. **#2 时间选择器**：WebView2 中 datetime-local 点文本区不弹 picker → TraceView 输入框 @click 调 `showPicker()`（Chromium 支持try/catch 兜底）+ 加宽 205px
3. **#3 中间件证据明细缺失**（nginx.zip 实测）：原 gather_middleware 只把 webshell/upload 两类推入证据 → 重写为全规则命中入证据（每 规则×主体 ≤2 样例）+ 规则命中计数汇总（T4 理由「『SQL 注入特征 URI』命中 N 次」）+ 预筛零命中时全窗口 LIMIT 3000 补扫（覆盖攻击行 200 的利用成功场景）
4. **溯源 M2**：①engine Ev 增 kill_chain（规则表战术标注随证据输出）+ 证据按时间升序；②TraceView「Kill-Chain 时间线」面板（证据按 12 个战术阶段分组卡片，规则名可点击跳转）；③证据跳转联动——证据表/时间线 → router.push 携带 {batch,t0,t1,ip} → WindowsView/MiddlewareView onMounted applyRoutePreset 预填批次/时间窗/IP 过滤并自动查询（智能定位 M1 已交付，M2 验收全项完成）
5. 测试：trace_engine 增中间件证据断言（m-sqli/m-webshell-path 入证据、killChain 字段齐全）；65 单元 + 全量集成 + vite build 全绿

## M1+A4 交付（第一轮）
1. **A4 统一规则库** `services/trace/rules.rs`：config.db 新表 `trace_rule`（name/title/module/attack_type/kill_chain/severity/mitre/matcher JSON/enabled/is_system）；
   种子 41 条 = 原 detect_rules 28 条逐字迁移（补 attack_type/kill_chain 标注）+ MXAT 知识库 13 条（远控 w-rat-tool/EDR 致盲 w-edr-blind/穿透 w-proxy-tunnel/勒索母体 w-ransom-malware/删卷影 w-vss-delete/dnslog 三模块 3 条/psexec·smbexec 横向 2 条/共享扫描 + MSSQL 高危语句 w-mssql-danger + 矿池 l-mining-pool）；种子事务原子 + INSERT OR IGNORE 幂等补种；CRUD（系统规则禁删可停可改）
2. **detect_rules 改 db 驱动**：`compiled()` 优先载 trace_rule（字符串泄漏为 'static 维持 `&'static Rule` 签名，三个消费方 analysis 零改动），库不可用/空回退内置表（与种子逐条一致）；`invalidate()` 热重载（CRUD 后调用）；tag_linux 支持 source "*" 通配；matcher JSON 谓词 {event_id}/text_regex/source
3. **溯源引擎 M1** `services/trace/engine.rs`：时间窗裁剪（默认 ±12h 可调 1~72）→ windows+middleware 批次证据抓取（4625 聚合/4624 类型 10·7·3/ADMIN$/MSSQL 失败·⚠/7045·4688·1102·1149 行级 + 中间件窗口内预筛打标，聚合全部急切收集）→ T1 RDP 利用（先败后成+外网/跨度/次数加分）/T2 MSSQL/T3 PsExec·SMB（统一规则表 attack_type=T3 + ADMIN$ 共现）/T4 Web 入口（中间件命中 + 同 IP 跨模块强关联）→ 高/中/低置信度；取证工具白名单入口过滤；攻击者画像聚合 + 证据明细（≤400 条）；smart_locate 按小时密度给 Top5 候选锚点
4. **命令 8 个**：trace_analyze{module?,batchId?,attackTime,windowHours?}（spawn_blocking）/trace_smart_locate/trace_list_rules/create/edit/delete/toggle/trace_validate_rule{module,matcher}（变更后 invalidate）；lib.rs 注册（106 个命令）+ 启动 ensure_db 两处
5. **前端**：TraceView（路由 /trace，第 10 页）：模块/批次选择 + datetime-local + 时间窗滑条 + 智能定位候选 chips + 一键溯源 → 定性卡片（置信度/理由/主体）/攻击者画像/证据明细表；SettingsView 新增「溯源/检测统一规则」区（列表/新建/编辑/启停/删除/校验，matcher JSON 编辑）；router/App 导航/i18n ~50 词条/api.js 8 封装

## 调试记录（踩坑）
- `let _ = stmt.query_map(...)` 惰性迭代器被丢弃即不执行 → 聚合查询全空（T1/T2 不定性）→ 全部改急切收集
- 种子 JSON 过度转义（`\\\\.exe` → 正则 `\\.`=字面反斜杠+任意字符永不匹配）与 w-proc-suspicious 漏 event_id → 修正后须删测试库残留（INSERT OR IGNORE 不覆盖旧行）
- 种子非原子插入 + 测试并发读 → 半张表竞态 → 事务化

## 验证
- 单元 65（+detect_rules db_backed 通配/MXAT 规则 1 项、engine 外网判定/T1 先败后成/T1 拒成功在失败前/T4 无主机佐证降级 4 项）
- 集成 24（+trace_engine：合成 Windows+中间件同 ID 批次 → T1~T4 全定性[T1/T4 高置信、同 IP 跨模块关联] + smart_locate 候选）
- vite build 通过
- 待冒烟：tauri dev 实测 TraceView 全链路 + Settings 规则区 CRUD

## Web 平台演进规划 —— 2026-10-14（规划定稿，未开工）
docs/Web平台演进规划.md：桌面版保留；workspace 拆 core/app + axum server；PostgreSQL（元数据/协作域：users/customers/batches/tasks/审计等）+ MinIO（raw/batch/artifacts/reports 四桶）；核心决策——PG/MinIO 只在 server 编排层，core 保持「本地目录+SQLite」假设（查询/统计/工件/EDR 零改动）；事件存储 v1 路线 A（批次 SQLite on MinIO + LRU 缓存），路线 B（入 PG 分区）留 W3；W0 拆分→W1 MVP（REST+SSE+multipart+JWT）→W2 协同（角色/隔离/审计/队列）→W3 可选。

# 三规划收官执行（L1 收尾 + M20~M23 + 体验线 A5/A3/A6/C2/C3）—— 2026-10-23 开工

## L1 收尾（批次 6 完成）
- [x] persist.rs：隐藏进程双向差集（readdir vs ps 差集[回查存活防竞态] + 直接探测 vs readdir，hidden_diff 纯函数可单测）+ coreutils 摘要（ps/ls/netstat/ss/top sha256+mtime，tool_digest）+ GPG 密钥目录清单（gpg_keys）
- [x] detect_rules + trace/rules 种子同步 +5 条：l-hidden-proc(C,T1014)/l-exe-deleted(H,T1070.004,ProcessesInfo)/l-tunnel(H,T1090,source="*",ssh -D/L/R+穿透工具)/l-iptables-redirect(H,REDIRECT|DNAT)/l-hosts-block(M,屏蔽安全厂商域名)
- [x] 测试：persist 合成树扩断言（tool_digest/gpg_keys）+ hidden_diff 双向纯函数 1 项 + detect_rules 断言 7 条；tl-linux 15 单元 + 2 集成全绿、平台 detect_rules 4 项全绿

## M20+M22 归一化与 JSON 引擎 —— 2026-10-23 完成
- [x] M20 parser.rs normalize_ws（引号外空白折叠/行首尾 trim/Cow::Borrowed 快路径/`\"` 不定界/多字节安全）；detector 探测样本与 parse_file_into 主循环同口径接入（探测命中=解析必命中不变量）；W3C/JSON/error_scan 路径不动
- [x] M22 config_rules 种子「JSON 访问日志」（json_access 路由 + 键指纹 pattern）；detector 增 json_access 多数派门槛（样本 JSON 形状行 >50% 才认领防误抢）；parser parse_json_line（多别名/IP·method·status·size·UA·referer·time/键指纹≥3/request 三元组拆分/数字字符串宽容/缺时间跳行）；upload parse_json_into 专用路径
- [x] M21 format_compiler.rs（家族识别/模板提取[log_format 多段拼接/LogFormat \" 转义/server.xml &quot; 实体/裸串]/变量码表/发射规则[字面空白→\s+、可空 (?:\s+PAT)?、引号上下文紧邻、行尾 trim 兼容]/timeFormat 推断/previewSample 按模板原间距合成/试算 trial_parse）+ middleware_compile_template 命令（119 个，不落库纯预览+样本试算命中率）；测试 7 项（事故复盘 worked example 双行命中/三家族官方模板/conf 提取/未知变量 warnings/畸形拒绝/码表往返）
- 踩坑：①可空变量发射若带尾随 \s+ 会吞掉后继分隔符（有值行双空格需求）——改为吸收两侧字面量空白的前导式 (?:\s+PAT)?；②tomcat pattern 提取必须先按原文定界再反转义 &quot;；③previewSample 需按模板自身间距重建（人为加空格破坏 [time] 贴合）；④测试模板与 $request 展开共用组名的变量不能重复出现

## M23 启发式兜底 + M21 收尾（collector conf）—— 2026-10-23 完成
- [x] heuristic.rs：引号/方括号感知分词（split_slots）→ 槽位形状分类（Ip/BracketTime/Request/Number/Quoted）→ 槽数+槽形状双 90% 多数派 → 规范字段定位（状态/尺寸按请求后位置推导——数字形状无法区分）→ 短行（N-1）对齐解释出可选槽（M21 同款 (?:\s+PAT)? 发射，空槽双命中）→ 试解析 ≥95% 才采纳；平票取超集槽数
- [x] upload：detect None → heuristic.try_plan → 打标解析（file 报告 heuristic+ruleHint、meta.heuristic）；未达标维持 error_scan；MiddlewareView 批次「启发式」琥珀徽章 + 文件 tag 变色 + 「采纳为规则」按钮（confirm 后 create_middleware_rule 优先级 1）
- [x] collector conf 原件（M21 §5.6）：tl-win raw_middleware 步骤并入 copy_conf_files（IIS applicationHost.config + nginx*/Apache*/tomcat* conf 四件套，≤1MB）；tl-linux --with-raw 增 raw_conf 步骤（CONF_ORIGINS：nginx/apache/tomcat/宝塔 vhost，copy_conf）
- [x] 集成测试 +3：m20 归一化扛空槽 / m22 JSON 认领+防误抢 / m23 兜底+采纳闭环；middleware_pipeline 18 项全绿（5 真实包回归不回退）；collector 30 项全绿（tl-win 锁 exe 时用独立 target_test）
- 踩坑：①raw string 内容尾引号需 `""#`；②状态码与三位数字尺寸形状不可分，按位置推导；③可选槽发射必须吸收前置分隔符（\s+ 在可选组外会吞掉后继分隔）

## 体验线收官（A5/U4 + A3/E6① + A6 + C2 + C3）—— 2026-10-23 完成
1. **U4 LLM 流式/取消/耗时**：client.rs 单点改造（SSE chunk 解析→llm-stream 事件 start/delta/done[elapsedSec]；全局取消令牌 register/cancel_all + select! 中断；流式失败回退非流式）——ioc/correlate/linux/database/middleware/trace/memshell/windows 8 消费方零改动全量受益；lib.rs setup 注入 AppHandle；llm_cancel_all 命令（120）；llmstream.js composable + 四视图（中间件/Windows/Linux/数据库）流式渲染、停止按钮、耗时显示、同页防重
2. **E6① IOC 批量**：analyze_ioc_batch（去重≤50 并发 3，进度事件 ioc-batch-progress，逐条复用单条链路入历史）+ scanner_extract_iocs（scan_result 内容 IPv4 按命中降序 ≤200）+ IocView 批量面板/ScannerView「提取 IP 批量研判」跳转预填（route.query.batch）
3. **A6.1 批次备注**：batch_set_remark{module,batchId,remark}（middleware/windows/linux/database/edr 五模块，写 meta.remark；memshell 无 meta 结构不参与）；四视图备注按钮 + 名称旁 warn 标签
4. **A6.2 备份/还原**：batch_meta.rs backup/restore（db/+data/→backups/数据备份_<ts>.zip；还原预检仅 db/|data/ 前缀且无 .. →旧目录改名 .bak 保全→解压→提示重启）；Settings「数据备份与还原」面板；往返 + zip-slip 拒绝单测（backup_into/restore_into 可注入根）
5. **A6.3 系统规则**：MySQL 错误日志（ISO8601+@'ip'）/PostgreSQL（host=ip）/Redis（pid:角色 dd Mon yyyy）三条种子（消息文本落 URI 列存查；慢查询时间与 IP 跨行分离非本引擎能力，描述注明）；parse_any 增 RFC3339 与 %d %b %Y %H:%M:%S
6. **C2 CI**：.github/workflows/ci.yml（windows：平台 cargo test + collector cargo test + clippy 双 workspace；ubuntu：npm ci + vite build；rust-cache；并发取消）
7. **C3 打印**：report.rs build_html 增 @media print（body 白底/wrap 满宽/h1 h2 break-after avoid/table .risk 分页避断/footer 隐藏）
- 验证：平台 92 单元 + 46 集成 = 138 全绿（0 失败）；collector 32 全绿（tl-win 锁 exe 时独立 target_test）；vite build 通过（两次）
- 踩坑：ZCode bash 层会把双反斜杠+字母折叠（\n→真换行），前端字符串含 \n 需用 String.fromCharCode(10) 或 \s 类单反斜杠；raw string 尾引号需 ""#；SettingsView confirm 文案 key 带 \n 回退为 key 本身显示（可接受）

## 模拟攻击演练与数据库日志解析规划（D 线）—— 2026-10-24 完成（演练+数据集+回归+规划，D1~D6 未开工）
1. **环境（VM 192.168.187.134，Ubuntu 26.04）**：apt 换阿里云 resolute 源；docker-ce 29.7.2（阿里云 docker-ce 源）；镜像加速实测六选三写入 daemon.json（docker.1ms.run / docker.m.daocloud.io / hub.rat.dev；alpine 实测 6s/6s/10s，1panel 38s，kubesre/aityp 失败）
2. **靶场（~/lab，docker-compose 7 受害者 + 2 攻击机 + 1 噪声容器，labnet 172.20.0.0/16 静态 IP）**：Apache+PHP（mod_dumpio trace7 + SQLi/login/cmd.php 靶场）、Tomcat 9（cmd.jsp/upload.jsp/**Filter 内存马 inject.jsp**/manager 弱口令）、MySQL 8.4（general+error+slow 全量日志；mysql_native_password 兼容）、PostgreSQL 17（log_statement=all + %h %u %d 前缀）、Redis 7（protected-mode no + AOF + enable-protected-configs）、Oracle XE 21c（listener/alert）
3. **攻击（攻击机 .66/.67 + 噪声 .30）**：SQLi 七变体（sqlmap UA）/MySQL 爆破+建后门号/PG COPY PROGRAM 命令执行/Redis 未授权三写+FLUSHALL/manager 爆破/JSP 上传落地/内存马注入+头触发+清痕/Oracle 爆破建号 DBA
4. **数据集（docs/materials，不入库）**：模拟攻击_web中间件_apache_tomcat.zip（access 284 + error 9340 dumpio + tomcat 全套）、模拟攻击_数据库日志_mysql_pg_redis.zip（general 16 万行 + PG + Redis AOF）、模拟攻击_oracle.zip、模拟攻击_内存马样本.zip
5. **TraceLens 实测（tests/attack_sim_regression.rs 4 项回归，素材缺失跳过）**：Apache combined 98%/Tomcat 100%/M18 dumpio 5000+app_error 9/T4 高置信/F1 high/E4 会话打分 8（dumpio 921 理由）/Oracle 攻击 IP 5 事件/MySQL 错误日志+Redis 种子 100%·99%；**缺口**：mysql_general/pg/redis_aof 在 database 模块仅证据登记
6. **规划**：docs/模拟攻击演练与数据库日志解析规划.md（D1 四 SourceParser + D2 注入研判 + D3 降噪 + D4 内存马评分层 + D5/D6）；AGENTS.md 变更日志+tests 树、总体路线图总账增行
- 踩坑：①php:8.3-apache 为 Debian 布局（a2enmod dump_io），镜像不带 pdo_mysql（启动 docker-php-ext-install）；其日志符号链接 /dev/stdout|stderr——**历史日志必须从 /var/lib/docker/containers/<全64位id>/...-json.log 按 stream 拆分**；②官方 tomcat 新镜像只有 ROOT（manager 从发行包提取+去 RemoteCIDRValve）；③gvenzl 镜像无 healthcheck.sh（sqlplus 探活）、默认 oracle 用户读不了 /root（放 /tmp）；④mariadb 客户端默认强制 TLS（--skip-ssl，否则只留 communication packets 错误）；⑤JSP getPart 需 web.xml multipart-config；request.getServletContext() 返回 Facade 需两层反射解包 StandardContext；⑥Redis 7 CONFIG SET dir/dbfilename 需 enable-protected-configs；⑦paramiko 长会话静默 570s 超时——远端任务一律 nohup 落日志轮询；SFTP 绝对路径 ENOENT 用相对 home 路径；sudo -S 与 heredoc 抢 stdin

## D1 数据库日志 SourceParser 扩展 —— 2026-10-24 进行中
- [x] 代码研读 + 真实数据格式分析（general.log 16 万行中 15.1 万为无前缀折行；root@localhost 初始化会话 ~18k 语句须滤——help_topic 文本含 "Access denied for user" 会造成 d-db-brute 误报）
- [x] mysql.rs（GeneralParser 会话映射归因 + ErrorParser；本地系统会话语句/连接不入库；字面 Z 按 UTC）
- [x] postgres.rs（LEVEL:␣␣ 锚定 + 前缀宽容 + 折行回填 + auth_failed/statement 语义）
- [x] redis.rs（日志行 token 定位 + AOF RESP 帧字节计数回拼多行值；AOF 无时间戳 time=0）
- [x] 工厂注册 5 解析器 + 分发测试；parsers 单测 16 项全绿
- 踩坑：①mysql general 的 id 列右对齐——字面 `\tQuery\t` 永不匹配，detect 用 ` Query\t`；②Rust 无 `#` 行注释（写顺手会编译错）；③闭包返回借用的 &str 触发生命周期错误——提为自由函数
- 待办：规则种子 6 条 / stats 两卡 / analysis 证据节 / 前端两卡+动态来源下拉 / 回归断言反转 / 全量验证 / 文档同步
- [x] D1 续：trace_rule 种子 +6（52 条：d-db-brute/d-sqli-statement/d-db-backdoor-account/d-pg-copy-program/d-redis-rce-config/d-redis-flush）+ detect_rules 内置兜底同步 + 规则单测（含误报防线：webapp 业务查询/正常连接不命中）
- [x] stats 两卡：failedLogins（auth_failed 按 ip+user 聚合）+ dangerousStatements（打标循环采每规则 ≤3 样例，规则扩展即生效）；failTotal 扩 listener_error+auth_failed
- [x] analysis 证据节 +两段（失败聚合/危险语句）+ prompt 通用化；DatabaseView 来源下拉 bySource 动态 + 两卡 + i18n
- [x] 回归断言反转全过：五源认领/攻击机 MySQL ≥10·认证失败 ≥8/COPY PROGRAM·UNION·svc_bak·FLUSHALL 入库/bootstrap 零泄漏/failedLogins·五规则·危险语句
- [x] 关键修正：①横幅重置会话表（entrypoint 三段横幅，thread id 跨重启复用）；②未映射线程语句丢弃（内部 bootstrap tid 6 = 9415 条无 Connect 行——首次跑真实包暴露 9424 条泄漏）；③detect ` Query\t`（字面 \tQuery\t 永不匹配）
- [x] 验证：175 项全绿（+12 单测：116 单元 + 59 集成）+ vite build + clippy 新代码零警告；node_modules 缺失需 --registry=npmmirror 重装（lock 为镜像源）
- 待办：D2（注入语句跨源关联）/D4/D5/D6

## D2 数据库注入跨源关联 —— 2026-10-24 完成
- [x] engine.rs：DbSignals（attack_by_ip/sqli_hits/fail_by_ip/rule_hits）+ gather_database（data/db 批次窗口过滤 → tag_database 打标 → TagHit 流[E1 database 组合规则可用]/证据 ≤2 每规则×主体/画像）；scanned.database + coverage.database_log
- [x] classify_t4 增 db 参：同主体中间件×数据库跨源强关联 +2、数据库侧注入语句（d-sqli-statement）+1、firstSeen 取注入首见
- [x] 批次过滤语义对齐既有约定：batch_id 即单批次模式（跨源需全部批次或同批次 ID——合成测试用同 ID 约定；初版「db 忽略锚点过滤」方案因结果随机器存量批次漂移被否）
- [x] stats 增 sqliByIp（d-sqli-statement 按 IP 聚合 count/first/last）+ analysis 注入时间线段
- [x] smart_locate 增 database 口径（auth_failed/error/warn/listener_error 小时密度）；TraceView 模块下拉 + 批次下拉 + dbBatches（证据跳转 U3 database 接收端已有，零改动）
- [x] 测试 +3：engine 单测 t4_database_cross_source_boost（跨源+注入=高、主体不重合不加分）；trace_engine 集成 trace_db_cross_source_t4（合成 mw+db 同 ID 批次：scanned.database=1/T4 高/证据含 d-sqli-statement 与 d-pg-copy-program/sqliByIp）；attack_sim_mw_full_pipeline 真实数据集扩展（mw+db 双批次全部模式：T4 理由含数据库注入、证据含攻击机 database 条目）
- 踩坑：①want_db 首版写成 `module==database` 才 true——middleware 锚点下 db 批次恒不抓取（测试当场暴露 scanned.database=0）；②Edit 误删 pick_actor 首行（old/new 只差一行时极易发生，编辑后必须编译验证）

## D4 内存马检测增强 —— 2026-10-24 完成
- [x] memshell.rs local_signals：21 条 Java 特征正则（Filter 型 5 条核心[filterConfigs 反射/addFilterMapBefore/addFilterDef/ApplicationFilterConfig/StandardContext] + Servlet/Listener/WebSocket/Spring 框架双向匹配/Agent 字节码 + 通用执行面降权）加权置信（≥8 且 typed=高/≥4=中）；拼入 prompt 复核；LLM 失败降级返回 llmError+指纹；空结论不入历史
- [x] trace_rule +2（54 条）：m-memshell-inject-uri（注入器 URI，T4）+ mw-shell-then-memshell（[m-webshell-path→m-memshell-inject-uri] 同主体 24h 序列，composite 独立定性）
- [x] gather_middleware ④ 段注入器 URI 补扫：实测 GET /inject.jsp 200 对预筛/token 段双盲区（LIKE 粗捞 2xx+正则把关，词表与规则对齐 7 词）
- [x] gaps T4 内存马采集建议（AccessLogValve %{自定义头}i/dumpio 复现期采集）；MemshellView 指纹面板（置信/类型标签+证据表）+ i18n
- [x] 测试 +3 单测（inject.jsp 实测形态高置信 Filter 型权重 21/一句话 webshell 不误报/Listener+Spring）+ 回归扩展断言（组合定性 composite=true 主体=攻击机/证据含 m-memshell-inject-uri）；180 项全绿 + vite build + clippy 干净（delete_batch 移到 tests 前消 items-after-test-module）
- 踩坑：①raw string 内不能写 \"（正则引号用 ["'] 字符类）；②组合谓词初设 [file-upload→inject] 不成立——/upload.jsp 不命中 m-file-upload（upload 在 .jsp 前）且实测顺序为「使用 webshell→注入内存马」；③Spring 框架型正则需双向（类名在后 field 引用是小写 r 开头）；④断言前先核对证据字段（note 是文案、match 才是命中串）
- [x] D5 评估关闭：Apache Combined 与 Nginx 同形无法区分（加规则徒增歧义，维持现状文档化）；catalina M18 已覆盖；slow.log/base.rdb 维持证据登记
- [x] D6 环境沉淀：lab 全套脚本（compose/靶场/攻击/采集）→ docs/materials/攻击演练环境/（不入库），VM ~/lab 保留
- D 线全部收官（D1+D3+D2+D4 提交 6d29d3f/0c0e60b；D5/D6 文档级）

## Q 线 P0（Q1/Q2/Q3）—— 2026-10-24 完成
- [x] Q1 旧批次重放：risk::rescan（module=all 逐批；meta.risk 重写 + heuristic ruleHint.pattern 命中启用规则清琥珀标）+ risk_rescan 命令 + 三视图「重跑风险」按钮（riskui.rescanRisk）+ Settings 规则保存提示
- [x] Q2 批次健康度：services/health.rs **按需从 meta 计算**（不埋点——旧批次同样受益，与 Q1 重放哲学一致）；middleware 增 encoding 字段（detector::detect_encoding utf-8/gb18030/unknown）；batch_health 命令 + BatchHealth.vue 组件嵌入四视图 + 报告「批次健康度」小节
- [x] Q3 时间片：ContextMenu 第七动作「前后 ±30 分钟」（onSlice 回调 + anchor），四视图 8 个 openCtx 调用点接入（tf.start/end 预填 + 查询）
- [x] 测试 +4（qline_p0：Q1 重扫 none→high + heuristic 清标 + 模块枚举；Q2 真实演练包 4 未认领 + access.log 3 行解析失败信号 + GB18030 回退信号）+ health 纯函数 2 单测
- 踩坑：①python 批量替换丢闭包 `}`（vite build 立刻暴露——8 处 onSlice 注入后必须构建验证）；②i18n 键值替换锚点选错会把整行 JSON 拼坏（替换后必须 grep 行完整性）

## Q 线收官（Q1~Q7）—— 2026-10-24 完成
- [x] Q1 重放：risk::rescan（meta.risk 重写 + heuristic 清标[pattern 命中启用规则]）+ risk_rescan 命令 + 三视图按钮 + Settings 提示；Q1 测试 none→high 全链路
- [x] Q2 健康度：**按需计算**（偏离 plaso 导入期落容器——旧批次立即受益）；middleware 上传 file 报告 +encoding 字段（detector::detect_encoding）；BatchHealth 组件 + 报告小节；真实演练包断言（4 未认领 + access.log 3 行解析失败真信号）
- [x] Q3 时间片：ContextMenu 第七动作 onSlice ±30min，四视图 8 调用点
- [x] Q5 二进制评分：score_bytes（魔数@0 +30/内嵌 +15/常量池 tag 合法 +10/11 API 加权 ≤100）；与 D4 local_signals（源码级）互补
- [x] Q4 memory：字段签名分 kind + CreateTime 三态解析；mem.db + 8 命令 + MemoryView；hidden_suspects（pslist×win_processes，复用 A2 采集器[win_processes 提 pub]）+ dead_connections（netscan×sys_netstat addr 粒度）双差集
- [x] Q6 forensics：RFC4180 手写 CSV 解析 + JSONL；forensics.db + 8 命令 + ForensicsView；trace_rule +3（f-ransom-file attack_type=T5 → classify_t5 加分）；F5 扩源；引擎 gather_forensics 第五证据源
- [x] Q7 timeline：macro 六模块归并 + 语义标签 + (time,actor,summary,module) 去重 + time>0 + batchIds；unified_timeline 命令 + TimelineView 跳转
- 踩坑：①**新 Scope 枚举必须同时进 compile_scope match 臂**——漏加则 re=None 打标恒 false（tag_forensics 全空排查半小时，单测直接打文本最快定位）；②match/if-let 尾表达式的 scrutinee 临时值（Result<Statement>）活到循环结束——补分号收尾；③宏参数 SQL 字符串拼接 format! 后宏参数间逗号被吞；④**测试二进制内并行测试共用 data 目录互相误删批次**（before 快照+清理模式时序偶发 os error 3）——qline_p0/attack_sim 共目录测试加进程内 Mutex 串行锁；⑤真机存量批次污染测试（5 个真实 db 批次混入差集）——差集函数增 only_batch 参数；⑥vol3 时间无时区按 UTC（内部渲染即 UTC）
- 199 项全绿（单元 131 + 集成 68）+ vite build + clippy 零新警告；提交 ca4caee(Q1-Q3)/903d6f5(Q5)/c297bb1(Q4)/234df31(Q6)/b3bc01b(Q7)

## M19 数据库族扩展（MongoDB/vsftpd/postfix）—— 2026-10-25 完成
- [x] 范围重估：MySQL/PG/Redis 已随 D1 交付，M19 落剩余三源——MongoDB（社区版 mongod.log + Enterprise audit.log）、FTP（vsftpd.log）、SMTP（postfix mail.log）；proftpd 无真实样本不臆测（维持证据登记）
- [x] 真实样本驱动：演练环境扩 4 容器（db-mongo mongo:7 --auth --slowms=1 全量命令口径 / attacker-mongo / srv-ftp debian+vsftpd / srv-mail debian+postfix+Cyrus SASL+rsyslog）+ 三攻击脚本（mongo 爆破+svc_mongo 后门+拖库+dropDatabase 清痕 / FTP 爆破+shell.php 上传 / SMTP SASL 爆破+发信+中继试探）+ 噪声（user-pc 成功登录/发信）→ 数据集 模拟攻击_数据库日志_mongo_ftp_smtp.zip（mongod.log 269 行 + vsftpd.log 15 行 + mail.log 94 行）
- [x] 解析器：mongodb.rs（mongod.log 22943/22944 connectionId 连接映射 + 5286306/5286307 attr.client 直取 + 旧版 54900 系兼容 + Slow query→query[首命令名入 summary] + dropDatabase 专用 msg 行[20336 完成/20337-8 进度跳过] + E 级别→warn；audit.log authenticate/createUser/dropDatabase/shutdown）+ ftp.rs（vsftpd [pid][user] OK/FAIL 结构，FAIL LOGIN→auth_failed、上传下载删除→command、本机时区）+ smtp.rs（postfix smtpd 行：SASL 失败[泛化无 IP 行跳过]→auth_failed、sasl_username 成功[user 带领域后缀原样保留]→connect、connect from 锚点、NOQUEUE reject/断连→warn；时间双格式=RFC3339 绝对时刻+传统 syslog 年份推断）；工厂注册（detect 签名互斥不误抢）
- [x] trace_rule +7（64 条）：d-mongo-brute/d-mongo-backdoor-account/d-mongo-dropdb/d-ftp-brute/d-ftp-upload/d-smtp-brute/d-smtp-relay-reject + detect_rules 内置兜底同步
- [x] 回归 attack_sim_m19_database_family：三源认领、双攻击机（.66 FTP/SMTP、.68 Mongo）认证失败归因、createUser(svc_mongo)/dropDatabase/shell.php 上传/中继拒证据、七规则命中、failedLogins 双 IP——真实数据集全过
- [x] 210 项全绿（+11）+ collector 32 + vite build + 新代码 clippy 零警告
- 踩坑（全部来自真实样本对预想的纠正）：①MongoDB 7 认证行是 5286306/5286307（attr.client 直带 IP）而非文档常见的 54900 系，Slow query 实测 id 51803（按 msg 匹配）；dropDatabase 不走 Slow query 通道而是 20336 专用 msg 行；②连接行 attr 键是 connectionId 不是 connId；③**社区版无审计参数**（--auditDestination 是 Enterprise 特性，unrecognised option 启动循环）——全量命令口径用 --slowms=1 代偿（createUser/dropDatabase 全落 Slow query 行）；④Debian rsyslog 的 mail.log 是 RFC3339 高精度时间戳（非传统 syslog 短格式）——双格式兼容；⑤泛化行 `warning: SASL authentication failure: Password verification failed` 无 IP，紧邻的 host[ip] 行才是归因载体——丢弃无 IP 行防重复计数；⑥sasl_username 成功行带领域后缀（smtpuser@mail.lab）原样入库；⑦vsftpd 在容器内缺 /var/run/vsftpd/empty（500 OOPS）、postfix smtpd 默认 chroot 读不到 /etc/sasldb2（postconf -M smtp/inet 去 chroot）、saslpasswd2 -p 必须单行喂密码（两行 printf 整包变密码）；⑧swaks 不在 alpine 源——python3 smtplib 等价；⑨mongosh URI 密码含 #/@ 须转义——改 --username/--password 参数形式；⑩mongo 卷根 root 属主，日志须落 /data/db/（999 属主）

## Q8/Q9 收官（取证工具借鉴线闭环）—— 2026-10-25 完成
- [x] Q8 评估（触发已达：证据源 8 类）：完整 trait 统一**不做**——认领机制形态本质不同（中间件用户正则/数据库硬编码 trait/wl 扩展名/memory·forensics 字段签名），统一=最低公分母抽象+描述符-detect 双维护漂移风险；跨模块误传已有智能路由
- [x] Q8 落地只读诊断层：source_diag.rs 20 描述符静态表 + closest() 打分（特征×2+扩展名×1，文本阈值 3/空样本仅独占扩展名 evtx·aof·linux，宁可沉默不瞎猜）；database 未认领证据 summary/file_reports/健康度三处携带「疑似源（缺特征）」
- [x] Q9 平台侧：parse_linux/parse_windows_events 按 tl-core 登记表收集未知类型码 → meta.unknownCodes + 健康度 unknown_code 信号（linux 回退保全/windows 丢弃，均可见）；major/minor 协商留 TLSC v2 备忘
- [x] Defender 三连坑处置与加固：数据集 AOF webshell 载荷读被拦（os error 225 静默吞错→空样本误判未认领）→ 本地等长脱敏；synthetic_tree.rs 被 Defender 隔离（collector 32→30）→ git 恢复+载荷改 assert( 强特征；**file_sample 读取失败显式上报**（parser=读取失败+健康度 read_error）不再静默空证据
- [x] 216 项全绿（+6：source_diag 2/health 1/tlsc 1/upload 2）+ collector 32 恢复 + vite build + 新代码 clippy 零警告
- 踩坑：①**本机 Defender 定义更新后对 webshell 字面量（`<?php eval/system…`）激进隔离**——数据集、测试源码、临时文件三连中招；测试夹具避免真实载荷字面量（等长脱敏/换强特征），分析含攻击载荷的证据文件前确认 AV 排除；②空/二进制样本诊断阈值必须收紧（弱扩展名 json/log 空样本提示=瞎猜）；③clippy type_complexity 用类型别名/小结构体消（5 元组 tuple → struct Cand）；④**cargo test 二进制并行偶发竞态**（customer_correlate 首跑挂复跑过）——与共享 note.db 相关，遇到先隔离复跑再定位

## 现场四问题修复（riskRescan/数据库路由/失败批次残留/溯源残留选项）—— 2026-10-25 进行中
根因：①riskui.js 动态 import 拿的是模块命名空间 {api,fmtTime}，直接 .riskRescan 调用不存在 → is not a function；②Windows/Linux 上传页智能路由只认「中间件/evtx」，数据库日志被宽松中间件规则误抢整包转中间件（mysql/mongo 包）或报 Windows 专属错误（oracle 包）；③database process_with 失败路径（ext 不支持/解压失败/写库失败）不清理已建批次目录 + get_file_list 对无 meta 目录伪造条目 → 失败批次仍进列表；④TraceView batchId 选中值不随批次删除复核 → 残留选项。
- [x] 单元1：src/riskui.js——`(await import("./api.js")).riskRescan` → 解构 `{ api }` 后调用
- [x] 单元2：database/parsers/mod.rs 新增 database_claim(dir)（≤200 文件×256KB 样本过工厂 pick，跳过 evtx/manifest/.db）+ 单测 database_claim_dir_level
- [x] 单元3：database/upload.rs——process_dyn 路由入口 + ingest_into 拆分（失败清目录，ext 校验前置不建目录）+ 单测 failed_upload_leaves_no_batch_dir
- [x] 单元4：windows/linux/middleware 三管线路由链插入数据库认领（数据库→中间件→evtx 优先级；middleware 页零解析分支不放 error_rows 条件——mysql 错误日志 ERROR 字样会被错误行抽取弱信号截留）
- [x] 单元5：三视图 routedTo=database 提示（三分支文案）+ i18n 词条
- [x] 单元6：TraceView loadBatches 后校验 batchId 存在性（按模块取池，不存在清空）
- [x] 单元7：upload_route.rs +3（oracle 真实包→Windows 页转数据库[素材缺失合成兜底]/mysql→Linux 页/mongod→中间件页）+ DIR_LOCK 串行锁（含 nginx 主验收）
- [x] 单元8：cargo test 全量 221 项通过（149 单元+72 集成，+5）+ vite build 绿 + 新代码 clippy 零警告（upload.rs:58 push_str 为 Q8 预存）
- [x] 单元9：AGENTS.md 同步（路由概述/测试计数/变更日志）+ 提交

# 审计 B5 第五轮（GA-D1 流式导入 + GA-G4 采集器 symlink 防护）—— 2026-10-28 完成
- [x] 单元1：memory/mod.rs——整文件读 → BufReader 行流式 + CHUNK 5000 分块落库（读失败显式报错替代 unwrap_or_default 静默空）；by_kind/total 增量统计，timeRange 改库内 MIN/MAX
- [x] 单元2：forensics/mod.rs——csv_records 拆增量状态机 CsvStateMachine（pending_quote 单字符回看等价 peekable 转义语义）+ PhysicalLines 物理行流（保行尾 \n 喂状态机）；CSV/JSONL 双形态流式摄入；parse_text 留作测试薄包装；入库自然序（原 sort_by_key 移除），timeRange 改库内 MIN/MAX
- [x] 单元3：edr/import.rs——from_reader 流式解析（非 UTF-8 回退整读+解码）+ 顶层数组/多键对象所有权移动（原 items.clone() 整树翻倍）
- [x] 单元4：linux（collector::parse_value 拆出 + from_reader/GB18030 回退）+ windows（快照除主机信息免整读 + collector_json::parse_value 去 cloned）collector 路径
- [x] 单元5：tlsc.rs——parse_linux_into/parse_windows_events_into 流式回调（sink 返回 Result 中断上传；GA-D2 读失败告警跳过语义保留），Vec 版变薄包装，双 upload 分块落库
- [x] 单元6：database/upload.rs——ingest_files_each 逐事件回调 + write_batch 拆 finish_batch（分块落库、免跨文件事件 Vec；单文件行集整体读入留 R 线备注）
- [x] 单元7：GA-G4——tl-core 新增 safety::is_plain_file（symlink_metadata 不跟随）；落点：tl-linux sysinfo 两处 copy_one（符号链接显式记 skipped）+ persist glob_entries；tl-win copy_evtx/raw_middleware/conf/Amcache/browser 双库/edr；Unix 门控单测 copy_varlog_rejects_symlink（+1）
- [x] 单元8：顺手修存量平台差异——archive.rs safe_entry_name/batch_meta valid_backup_entry 显式拒 \（zip 规范仅 / 为分隔符；原两断言在 macOS 恒红，SEC-01 语义跨平台一致）
- [x] 单元9：全量回归——src-tauri 236 全绿（0 失败）+ collector 35 全绿（+1）+ clippy 双 workspace 零新增（tl-win main.rs 消 1 条）+ vite build 绿
- [x] 单元10：文档同步（审计清单 §17.6 + B5 状态行/遗留项更新 + AGENTS.md 变更日志 + 总体路线图 Q8/Q9 陈旧行修正）


# 审计 B5 第六轮（GA-B3/E1/A2/F4 + P3 sink）—— 2026-10-28 完成
- [x] 单元1：GA-B3——llm/client.rs 新增 read_body_capped（chunk 累积+上限）：非流式 4MB；TI threat.rs text() 同口径替换；流式增 SSE 单行 1MB 无换行 Err + full 20 万字符截断标注（与历史入库 200K 口径一致）
- [x] 单元2：GA-E1——entity profile 四模块聚合下推（COUNT/MIN(NULLIF(time,0))/MAX 单行 + 小时/分组 GROUP BY，键语义与逐行折叠逐一等价：HTTP 0xx/COALESCE kind/CAST event_id）；实测暴露并修复初版 FROM FROM 双写语法错误被静默吞空——三个下推助手统一 query_pairs 失败告警；删除闲置 Agg::add
- [x] 单元3：GA-A2——插件版本无 on_navigation，改 ACL 收窄：capabilities opener:default → allow-open-url + scope http/https（去 mailto/tel 与未使用的 reveal-item-in-dir）；cargo build 编译期校验通过 + vite build 绿
- [x] 单元4：GA-F4——核实已收敛（export_excel 已复用 report::sanitize_name，单一实现），文档销项
- [x] 单元5：P3——tl-core sink emit 两级防线：字段级截断后仍超 MAX_LINE_BYTES（多字段居中位/大非字符串值）→ data 整体舍弃换 droppedBytes 标记（行恒有界且合法 JSON）；+1 单测 oversized_many_fields_hard_capped
- [x] 单元6：全量回归——src-tauri 236/0 连续两轮全绿 + collector 36（+1）全绿 + clippy 双 workspace 触及文件零警告 + vite build 绿
- [x] 单元7：文档同步（审计清单 §17.7 + 遗留项更新 + AGENTS.md 变更日志/测试计数）

# 审计 B5 第七轮（R3 spawn_blocking 收口 + GA-G8/G9 采集器）—— 2026-10-28 完成
- [x] 单元1：GA-E8 销项——审计文档查无 GA-E8 定义（GA-E 表止于 E7，疑为 EVD-08 笔误，后者 B3 批已修）
- [x] 单元2：R3 重 IO 命令收口 12 处——export_excel×4（middleware/windows/linux/scanner，run_blocking 统一收尾）+ tools×3（backup_data/restore_data/unified_timeline）+ report（export_incident_report）+ host×3（hosts_overview/risk_rescan/batch_health）+ lib（get_file_stats，返回形改 Result）；轻命令（rename/merge/开关/文本导出）按 >100ms 约定不动
- [x] 单元3：GA-G9——syshelp decode_maybe_utf16 增无 BOM UTF-16LE 嗅探（前 4KB 奇数位 NUL ≥60% 且 ≥16 对；任务 XML 头必 ASCII 不漏判）+1 单测；task.rs 增解码金丝雀（Command 空且正文含 NUL 计 degraded——正当 ComHandler 型不含 NUL 不误报）
- [x] 单元4：GA-G8——ShardWriter 暴露 out_dir()；browser 暂存从可预测 %TEMP% 迁 run 级 staging（tmp-browser-{pid}-{nonce} 单级 create_dir 快速失败）；新增「tmp- 前缀=瞬态不打包」约定（pack 跳过+断言——防 panic 残留卷进取证包，实现中自查发现的回归风险）
- [x] 单元5：全量回归——src-tauri 236/0 + collector 37（+1 嗅探）全绿 + vite build + clippy 触及文件零新增（unified_timeline too_many_arguments 为基线存量）
- [x] 单元6：文档同步（审计清单 §17.8 + AGENTS.md + task_progress.md）

# 审计 B5 第八轮（P3 like_escape + R1 safety 收敛 + R2 SourceParser 流式化 + R4 评估）—— 2026-10-28 完成
- [x] 单元1：P3——fts.rs 新增 like_pattern（% _ \\ 转义）+ 全仓 17 文件约 44 处用户值 LIKE 收口（值走 like_pattern、SQL 端 ESCAPE '\\'；内部字面量 LIKE 与 engine.rs 正则把关的 token 粗捞不动）+1 单测；实施中正则二次命中手工预改片段造成 3 处双 ESCAPE——middleware_pipeline 集成测试拦截后修复
- [x] 单元2：R1——services/safety.rs 单一事实源：valid_batch_id（收敛 6 命令层 batch_dir + edr/memshell 两服务层共 8 份手写白名单）+ safe_entry_name（archive 委托、batch_meta components 段校验并入）；copy_limited 留 archive（唯一消费者，搬移只增耦合）
- [x] 单元3：R2 尾项——SourceParser trait 改 &mut dyn Iterator 行迭代器：read_lines→line_iter（UniversalLines 流式）；oracle alert hits 索引物化+get(i±1)→prev/cur/next 滑窗（时间优先级 cur→prev→next 与上下文拼装语义不变）；redis AOF clean/had_cr 双向量→单遍状态机（last_had_cr 与 had_cr[i-1] 回引等价，EVD-07 CRLF 语义保留）；其余 9 解析器纯顺序仅签名变化；18 处测试直调迁移
- [x] 单元4：R4 评估销项——完整 parse_ts 收敛不做：五处时区策略本质不同（中间件 Local/采集器·数据库·取证 UTC/l2t 双列），强行单源=格式表+时区+分数秒全参数化伪抽象，时间戳语义漂移是证据完整性红线（同 Q8 评估逻辑）
- [x] 单元5：全量回归——src-tauri 237/0（+1）+ collector 37/0 全绿 + vite build + 触及文件 clippy 零警告（archive unused import 随委托清理）
- [x] 单元6：文档同步（审计清单 §17.9 + AGENTS.md + task_progress.md）

# Web Docker 部署包与交付手册 —— 2026-11-23 完成（x86_64 实机与 Windows NSIS 待验证）
- [x] `tracelens-web/deploy/docker/`：Compose 四服务 + 一次性 `init`（nginx 入口取代 `unified_gateway.py`，SSE 与上传流式透传）、多阶段镜像与 Linux parser 构建、引导工具 `AdminTool`（预置 note.db 两张表、建桶、首个管理员）、`build/export/deploy/admin/verify/backup/restore` 脚本（Docker 与 podman 自适应，镜像源可选）、验证叠加与合成样本
- [x] `docs/操作手册_Web_Docker部署.md`、`docs/操作手册_单机应用生成.md`；AGENTS.md、README、changelogs 同步
- [x] 实测（macOS + podman 6.0.2，linux/arm64）：构建、启动、管理员、鉴权边界、上传导入、研判 SSE、131 MiB 限速上传与中断清理、离线包、热备/冷备→变更→恢复全过
- [ ] Linux x86_64 + Docker Engine 实机：按手册第 6 节完整验收并回填记录
- [ ] Windows 实机：NSIS 安装包生成/安装/运行，按单机手册第 4 节回填
- [ ] CI 的 `cargo test` 补 `--workspace`（现为不带参数，只跑桌面壳包 83 项而非 339 项）——待用户确认

# 后续开发待办快照（2026-10-28，审计 B5 R 线/P3 收官后冻结）

> 功能线与审计可本地推进项已尽；以下均为带外部前置的任务，恢复开发时按此清单接手，勿盲启动。

## A. 审计 B5 遗留（docs/代码审计与修复清单.md §17.9 遗留项段）
- [ ] **[W0-待验证]** Windows 实机 NSIS 复核：W0 workspace 拆分后于 Windows 机跑 `npm run tauri build`，确认 NSIS 产物正常且桌面行为零变化（macOS 侧已验 cargo build/测试/clippy；CI windows runner 编译通过可作前置信号）——2026-11-17 用户指示记录为待验证项
- [ ] SEC-03 完整版：LLM/TI 密钥 DPAPI/凭据管理器封装——前置=现场冒烟现有 CSP（掩码+「留空保持」已是最小修复）
- [ ] SEC-04 完整版：上传 path canonicalize、文件对话框一次性 token、未认领证据只登记元数据——前置=产品决策（与 Q8 证据保全「文本 64KB 截断保全」设计冲突：只登元数据会丢证据原文，需定取舍）
- [ ] GA-G7：tl-win sysinfo_col/process 的 FFI 指针遍历上界 + 采集阶段 SEH 兜底——前置=Windows 实机验证（catch_unwind 覆盖不到 FFI 崩溃，须实机灰度）
- [ ] 审计 §15 待验证 #3（TI panic 前端 Promise 永不 settle）/ #5（time=0 行真实占比）/ #6（SQLITE_BUSY 触发面）/ #7（xlsx 单元格 t="s"）/ #8（FTS5 极端引号）——前置=运行环境实测

## B. 功能线（按优先级）
- [ ] Web 平台演进 W0~W3（docs/Web平台演进规划.md，P3：桌面功能稳定后启动）——W0 架构拆分 core/app 起，api_key 服务端集中加密随 W1（功能补充规划 C4 转移项）
- [ ] TLSC v2 设计时启用：major/minor 版本协商 + 采集端 manifest unknown_codes 主动标注（Q9 备忘）
- [ ] 观察项（暂缓无截止）：D3 剩余（mysql Connect/Quit ×N 聚合行）、Q7 时间轴泳道图形化、E8 二期（LLM 结论增量比对，原文标可选）
