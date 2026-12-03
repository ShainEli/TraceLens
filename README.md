# TraceLens 溯镜

应急响应场景下的**离线日志分析平台**。全部分析在本地完成，适合隔离环境取证。
取名「溯镜」——以放大镜追溯攻击者的每一步足迹。

仓库包含两个**互不引用、可独立构建与发布**的应用：

| 应用 | 目录 | 形态 | 技术栈 |
|---|---|---|---|
| **单机版** | [`tracelens-single/`](tracelens-single/) | Windows / macOS 桌面应用 | Tauri 2 · Rust · React 19 / Ant Design Pro · TL-Collector 采集工具 |
| **Web 版** | [`tracelens-web/`](tracelens-web/) | 浏览器多用户平台 | Spring Boot 统一实例 · React / Ant Design Pro · PostgreSQL · MinIO |

## 功能概览

五模块日志全链路（上传 → 解析 → 入库 → 查询 → 统计 → LLM 研判）：

- **中间件日志**：nginx / Apache / Tomcat / IIS 等规则自适应解析，格式模板编译，JSON 访问日志，启发式兜底，错误行抽取，会话还原。
- **Windows 日志**：evtx 解析取证增强 + 采集器 JSON，主机工件与进程链还原，PowerShell 解码，勒索信研判。
- **Linux 日志**：TLSC / 旧采集包解析，SSH 爆破 / 账户审计 / 计划任务 / Webshell 检出，进程链与主机信息。
- **数据库日志**：Oracle / MySQL / PostgreSQL / Redis / MongoDB / vsftpd / postfix 解析器工厂，认证失败聚合与危险语句清单。
- **EDR 数据**：JSON / SQLite 原库直读，派生 DNS / 网络连接视图，hash 关联进程链还原。

跨模块能力：分级研判（融合单轮 / 智能体工具循环）、攻击溯源（Kill-Chain 定性 + 证据缺口）、IOC 威胁情报、目标管理与多主机关联、超级时间线、实体档案、全局检索、应急报告导出。

> **仅单机端保留**：Scanner（fscan 报告过滤）、内存取证（vol3）、主机取证（plaso）、内存马检测、整目录备份还原。

## 快速开始

### 单机版

```bash
cd tracelens-single
npm install && npm --prefix frontend-react install
npm run tauri dev      # 开发调试
npm run tauri build    # 打包（Windows NSIS；macOS 用 npx tauri build -b app,dmg）
```

要求：Node 22 LTS、Rust stable；Windows 10+（WebView2）或 macOS（Xcode Command Line Tools）。
详见 [tracelens-single/README.md](tracelens-single/README.md)，打包与交付见 [docs/操作手册_单机应用生成.md](docs/操作手册_单机应用生成.md)。

### Web 版

```bash
cd tracelens-web/spring-import && mvn package                    # 后端（JDK 17+）
cd tracelens-web/react-web && TL_UNIFIED=1 npm ci && TL_UNIFIED=1 npm run build   # 前端
```

本地直跑需 podman 起 PostgreSQL 16 与 MinIO，入口 `deploy/unified_gateway.py`。
详见 [tracelens-web/README.md](tracelens-web/README.md)。

容器部署（Docker Compose：nginx + Spring 统一实例 + PostgreSQL + MinIO，支持联网构建与离线交付）：

```bash
cd tracelens-web/deploy/docker
./build.sh --tag <版本> && ./deploy.sh up && ./admin.sh create admin
```

完整步骤见 [docs/操作手册_Web_Docker部署.md](docs/操作手册_Web_Docker部署.md)。

### 采集工具

```bash
cd tracelens-single/collector && cargo test    # TL-Collector（双端 getlogs）
```

详见 [tracelens-single/collector/README.md](tracelens-single/collector/README.md)。

## 文档

- [AGENTS.md](AGENTS.md)：项目唯一权威说明（架构 / 结构 / 数据模型 / 约定与红线）。
- [docs/changelogs.md](docs/changelogs.md)：完整历史变更日志。
- [docs/api.md](docs/api.md)：单机端 Tauri 命令完整清单。
- [docs/操作手册_Web_Docker部署.md](docs/操作手册_Web_Docker部署.md)：Web 版 Docker 部署、离线交付、备份恢复与升级。
- [docs/操作手册_单机应用生成.md](docs/操作手册_单机应用生成.md)：单机版与采集器的构建、打包与交付。

## 离线与安全

- 全部分析本地完成，图标 / 组件构建期内置，无运行时外联。
- LLM 研判 prompt 为自研中文 prompt；客户端严格校验证书。
- 批次 ID 白名单 + zip-slip 防护（含反斜杠 / 盘符 / ADS）；密钥掩码回传，Web 端 AES-GCM 服务端加密。

## License

MIT，见 [LICENSE](LICENSE)。
