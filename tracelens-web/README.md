# TraceLens Web（tracelens-web）

应急响应场景离线日志分析平台的 Web 版：**Spring Boot 统一实例 + Ant Design Pro（React）**，全部分析本地完成。

统一实例的唯一 Web 后端为 `spring-import/`（`TL_UNIFIED=true`，单进程服务身份、五模块上传/查询/统计/工件、治理与导出、跨模块、五类研判与客户多主机会话）；Axum（tracelens-server）已于 2026-11-23 移除。

## 设置页面

统一入口的管理员页面为 `/settings/`，包含：

- 用户创建、角色与启停、客户授权和审计日志。
- 中间件解析规则的模板编译、直接编辑、删除、启停与样例试解析。
- 溯源/检测统一规则 CRUD、组合谓词校验及规则包导入导出。
- OpenAI 兼容模型平台的新增、编辑、删除、默认平台和密钥管理。
- TI 威胁情报配置及上传自动风险评估开关。

所有设置接口均由服务端强制管理员校验。模型与 TI 密钥使用 `TL_SETTINGS_KEY` 做 AES-GCM 服务端加密，接口只返回 `hasKey`，不返回明文或密文；编辑时留空保持，显式选择清除才删除密钥。部署和副本间必须共用该密钥，轮换前需先重新保存全部密钥配置。

中间件规则沿用 `snapshot-v1` 的 `id/pattern/timeFormat/middlewareType/enabled` 字段，任务按受理时快照执行。统一规则首次初始化使用 Web 版本化的 115 条系统种子，既有 `config.db` 与用户规则不被覆盖。自动风险默认开启，仅影响新上传；失败只记录告警，不改变导入终态。整目录备份还原、vol3/plaso、内存马检测和 Scanner 仍只保留在单机端。

## 调查路径与保存视图

- 调查路径连续：右键与行内 Pivot、目标页链接预填、在批次中定位、sessionStorage 轻量现场恢复与可分享链接（详见根目录 `AGENTS.md`）。
- 保存视图：各调查页页头「调查视图」下拉可保存当前现场、打开已保存视图、复制短链；「调查与协作」页有「调查视图」管理页签（重命名/改归属/删除）。视图即「路径 + 查询串」分享链接，存 `note.db` 的 `investigation_view` 表，归属沿用应急笔记模型（仅本人或归属客户；写需 responder/admin，改归属仅创建者与管理员）。`?view=<编号>` 短链落地后取回目标再跳转。
- 视图命令 `view_list / view_get / view_save / view_update / view_delete` 经 `/api/cmd/*` 暴露并在网关白名单内；服务端校验路由与参数白名单、批次可见性，写入沿用笔记的请求指纹防重放与审计。视图只存导航意图，不存事件结果、证据正文或研判结论；打开时权限仍由服务端逐次校验。
- 主机注册表 `host`/`host_batch` 由后端启动幂等补建，全新部署实体档案命中不再因缺表报错。

## 构建

```bash
# 后端（JDK 17+，离线依赖可用 -o）
cd spring-import && mvn package

# 前端（统一入口构建，产物 .cache/unified）
cd react-web && TL_UNIFIED=1 npm ci && TL_UNIFIED=1 npm run build
```

## 本地运行（macOS 直跑形态）

- 依赖：podman 起 PostgreSQL 16 与 MinIO；`deploy/local_provider.py` 为受控研判 provider。
- 入口：`deploy/unified_gateway.py`（React 静态 + 全量 `/api` 代理 + SSE 中继 + 上传分块透传）。
- 运维脚本：`deploy/unified_vm.py`（统一 flag 集单一事实源）、`deploy/data_transition.py`（note.db/Scanner/密钥过渡清单）。
- 规模护栏（默认为试点口径，真实大库需放宽）：`TL_WORKBENCH_TIMEOUT_SECONDS`、`TL_WORKBENCH_RESPONSE_MB`、网关 `MAX_REPLY`。

## Docker 部署

`deploy/docker/` 为容器部署形态：Docker Compose 四服务（nginx 入口 `web` + Spring 统一实例 `app` + PostgreSQL 16 + MinIO）与一次性 `init`（预置 note.db 的 customer/batch_ref 两张表、创建存储桶）。入口以 nginx 取代 `unified_gateway.py`，保留 SSE 与上传的流式透传和旧 `/react/*` 的 302；应用镜像内含 Linux 版 `tracelens-parser` 与引导工具 `AdminTool`。

```bash
cd deploy/docker
./build.sh --tag <版本>            # 联网构建；crates.io / npm / Maven 缓慢时加 --cargo-mirror / --npm-registry / --maven-mirror
./deploy.sh up                     # 启动（首次自动生成 .env 与随机密钥）
./admin.sh create admin            # 首个管理员
./verify.sh --user admin --upload <日志包> --module <模块>
./export.sh --tag <版本>           # 离线包，隔离环境解压后同样执行 ./deploy.sh up
./backup.sh / ./restore.sh         # 备份与恢复
```

脚本兼容 Docker 与 podman。完整步骤、配置项、升级回退与验证状态见 [docs/操作手册_Web_Docker部署.md](../docs/操作手册_Web_Docker部署.md)。

## 命名与数据迁移

- 现役配置使用 `TL_UPLOAD_ENABLED`、`TL_WORKBENCH_ENABLED`、`TL_ANALYSIS_ENABLED`、`TL_CUSTOMER_ANALYSIS_ENABLED`、`TL_UNIFIED`、`TL_UNIFIED_MODULES` 等业务键；旧 `TL_STAGE*` 键不再作为运行输入。
- 首次启动会在事务中把旧 PostgreSQL 表、索引、约束和 retained schema 迁为业务名称，并迁移 `note.db` 协作表、缓存标记和报告目录。重复启动保持幂等；新旧同名对象同时存在时会中止，避免覆盖数据。
- 升级前必须备份 PostgreSQL 与 `note.db`，停止上传和研判写入并确认无 running 任务。前后端、网关和配置需使用同一版本，不做新旧混合滚动发布；回退使用备份和上一版产物。
- Web 入口为 `/`（默认跳转 `/windows/`）。旧 `/react/*` 深链以 302 跳转到去掉该前缀的地址，并保留查询参数。

详细验收历史见根目录 `docs/changelogs.md`，开发进度见 `task_progress.md`。
