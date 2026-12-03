# TraceLens Web Docker 部署操作手册

> 适用对象：负责在服务器上部署、验证、升级、备份 TraceLens Web 版（Spring 统一实例 + React 前端）的运维与交付人员。
> 部署形态：Docker Compose 四服务 + 一次性初始化，支持「联网机构建镜像 → 离线导入隔离环境」。
> 验证状态见第 13 节：全部流程于 2026-11-23 在 macOS + podman 6.0.2（linux/arm64）环境实跑通过；Linux x86_64 + Docker Engine 使用同一套文件，**本轮未在目标实机验证**，首次现场部署请按第 6.4 节完整验收一遍并回填记录。

## 1. 架构与数据

```
浏览器 ──► web（nginx，对外端口 8080→80）
              │  静态文件（React 统一入口构建产物）
              │  /api/ 反向代理（SSE 与上传均流式透传）
              ▼
           app（Spring 统一实例 :8081，仅容器网络内可达）
              ├──► postgres:5432   卷 pgdata
              ├──► minio:9000      卷 minio-data
              └──► 卷 app-data      /data/{pilot,work,work-cache,exports}

           init（一次性任务）：预置 note.db 的 customer/batch_ref 两张表 + 创建两个存储桶，
                               成功退出后 app 才启动；每次 deploy.sh up 都会幂等地重跑
```

| 服务 | 镜像 | 作用 | 对外端口 |
|---|---|---|---|
| `web` | `tracelens-web-web:<tag>` | nginx：React 静态文件、`/api/` 反向代理、旧 `/react/*` 深链 302 | `${TL_WEB_PORT}`（默认 8080） |
| `app` | `tracelens-web-app:<tag>` | 统一实例：身份与权限、五模块上传/查询/统计/工件、治理与导出、跨模块协作、五类研判；内含 `tracelens-parser` CLI 与引导工具 | 无 |
| `postgres` | `postgres:16` | 用户、批次、事件、研判历史 | 无 |
| `minio` | `quay.io/minio/minio:RELEASE.2025-09-07T16-13-09Z` | 上传原件与保全证据（`tl-batch`、`tl-raw` 两桶） | 无 |
| `init` | 同 `app` | 一次性引导，退出即结束 | 无 |

**三个数据卷（项目名 `tracelens`）：**

| 卷 | 内容 | 丢失后果 |
|---|---|---|
| `tracelens_pgdata` | 账号、批次登记、事件数据、研判历史、规则 | 全部业务数据丢失，不可恢复 |
| `tracelens_minio-data` | 上传原件、保全证据 | 证据原件丢失，页面证据跳转失效 |
| `tracelens_app-data` | `pilot/`（note.db、报告）、`work/`（证据与缓存）、`work-cache/`（接收中上传、工作台缓存）、`exports/`（导出文件） | 客户归属、笔记、IOC 历史、报告丢失 |

**`.env` 文件包含全部凭据，与数据卷同等重要，必须随备份一起保管。**

## 2. 环境要求

### 2.1 目标服务器（部署端）

| 项目 | 要求 |
|---|---|
| 操作系统 | Linux x86_64（交付默认）或 arm64，内核支持容器运行时 |
| 容器运行时 | Docker Engine（BuildKit 默认开启的较新版本）带 compose v2 插件；或 podman 配 compose 提供方。本轮实测环境为 podman 6.0.2 + docker-compose 5.8.0 |
| 硬件（试点口径） | 4 vCPU / 8 GB 内存 / 系统盘 ≥ 50 GB；真实大库分析需另行评估内存与数据盘 |
| 数据盘 | 按证据体量规划，建议独立挂载数据目录（见 8.4） |
| 网络 | **无需访问互联网**；仅需对使用方开放一个入口端口（默认 8080） |
| 时间 | 必须启用 NTP 时间同步：会话有效期、证据时间线、任务租约均依赖系统时间 |
| 操作机工具 | 执行脚本的机器需要 bash 3.2 及以上（macOS 自带版本即可）、python3、tar、od；Windows 操作机请使用 WSL2 |

### 2.2 构建机（联网端）

- 与部署端相同架构的容器运行时（交叉架构构建需模拟，编译极慢，不建议）。
- 可用内存 ≥ 8 GB、可用磁盘 ≥ 20 GB（前端构建、Maven、Rust 三条构建链同时缓存依赖）。
- 可访问 Docker Hub / quay.io（基础镜像）与 npm、crates.io、Maven Central（依赖）；访问缓慢的地区请配置镜像源，见 4.3。

## 3. 文件清单

部署资产位于 `tracelens-web/deploy/docker/`：

| 文件 | 用途 | 离线包是否携带 |
|---|---|---|
| `docker-compose.yml` | 服务编排与统一实例 flag 集（唯一事实源，对应 `deploy/unified_vm.py`） | 是 |
| `nginx.conf.template` | 入口配置模板，`${TL_DNS_RESOLVER}` 启动时注入 | 是（镜像内已含，便于查阅） |
| `.env.example` | 配置模板，`__GENERATE__` 占位在首次启动时替换为随机密钥 | 是 |
| `deploy.sh` | 启动 / 停止 / 状态 / 日志 / 配置校验 | 是 |
| `admin.sh` | 创建首个管理员、重置密码、列出账号 | 是 |
| `verify.sh` + `tools/verify_flow.py` | 部署验证（健康、鉴权、上传、研判流） | 是 |
| `backup.sh` / `restore.sh` | 备份与恢复 | 是 |
| `docker-compose.test.yml` + `tools/mock_llm.py` | 受控模型夹具，仅用于验证研判流 | 是（仅验证用） |
| `tools/make_sample.py` | 生成合成中间件日志包，供上传冒烟 | 是 |
| `build.sh` / `export.sh` / `lib.sh` | 构建与离线打包 | 打包脚本在构建机；`lib.sh` 随包 |
| `Dockerfile` / `Dockerfile.parser` / `parser/Cargo.toml` / `tools/AdminTool.java` / `web-entrypoint.sh` | 镜像构建定义 | 否（产物已在镜像内） |

## 4. 联网构建

以下命令在构建机的 `tracelens-web/deploy/docker/` 目录执行。

### 4.1 前置

1. 取得仓库完整源码：`tracelens-web/` 与 `tracelens-single/` 须为同级目录。Web 运行所需的 `tracelens-parser` 二进制源码目前位于单机侧的 `tracelens-single/src-tauri/crates/tracelens-parser`，构建脚本默认从同级目录取用；分发的源码包若只含 `tracelens-web/`，须另行提供 parser 二进制并使用 `--parser`。
2. 确认引擎可用：`docker compose version`（或 `podman compose version`）。

### 4.2 构建

```bash
./build.sh --tag 1.0.0
```

脚本依次完成：暂存 parser 源码 → 构建 Linux 版 `tracelens-parser`（Rust，首次需编译全部依赖）→ 暂存应用源码 → 多阶段构建 React 静态产物、Spring Boot jar、引导工具 → 产出两个运行镜像：

- `tracelens-web-app:<tag>`（实测约 460 MB，含 JRE 与 parser）
- `tracelens-web-web:<tag>`（实测约 55 MB）

首次构建需下载全部依赖并完整编译，实测在 6 vCPU 的 arm64 虚机上约 15 分钟（依赖镜像源配置，见 4.3）；之后走层缓存与依赖缓存，改动后重建约 1–2 分钟。只向构建发送源码（不含 `node_modules`、`target` 等产物）；首次构建会生成 `.env`（随机密钥），并把 `TL_IMAGE_TAG` 同步为本次标签。

常用选项：

| 选项 | 说明 |
|---|---|
| `--platform linux/amd64\|linux/arm64` | 目标平台，默认取构建机自身架构。离线包只能在同架构机器上运行 |
| `--single DIR` | 指定 `tracelens-single` 所在目录（默认同级目录） |
| `--parser FILE` | 使用现成的 Linux parser 二进制，跳过 Rust 编译 |
| `--skip-parser` | 沿用上一次构建的 `release/tracelens-parser` |
| `--no-cache` | 不复用层缓存 |

### 4.3 依赖镜像源（访问官方源缓慢时必配）

首次构建会下载全部依赖。直连 crates.io 在部分地区吞吐极低（本机实测约 45 KB/s，索引阶段长时间停在 `Updating crates.io index`，形似卡死），必须配置镜像源；npm 与 Maven 同理，按需配置：

```bash
./build.sh --tag 1.0.0 \
  --cargo-mirror https://rsproxy.cn/index/ \
  --npm-registry https://registry.npmmirror.com \
  --maven-mirror https://maven.aliyun.com/repository/public
```

也可通过环境变量 `TL_CARGO_MIRROR`、`TL_NPM_REGISTRY`、`TL_MAVEN_MIRROR` 固定配置。不指定时使用官方源。cargo 镜像只替换下载位置，版本与校验和仍由仓库内 `Cargo.lock` 锁定。

### 4.4 构建结果检查

```bash
docker image ls 'tracelens-web-*'        # 两个镜像、标签正确
docker image inspect tracelens-web-app:1.0.0 --format '{{.Os}}/{{.Architecture}}'
```

`app` 镜像内含 `/opt/tracelens/bin/tracelens-parser`（与目标平台一致的 Linux 可执行文件）和 `/opt/tracelens/tools/`（引导工具）。

## 5. 离线交付

### 5.1 导出离线包（构建机）

```bash
./export.sh --tag 1.0.0
```

产物：`dist/tracelens-web-1.0.0-amd64.tar.gz`（arm64 构建则为 `-arm64`），同时打印整个包的 SHA-256。包内结构：

```
docker/
├── docker-compose.yml  docker-compose.test.yml  .env.example  nginx.conf.template
├── deploy.sh  admin.sh  backup.sh  restore.sh  verify.sh  lib.sh
├── tools/              verify_flow.py  mock_llm.py  make_sample.py
├── images.tar          应用镜像 + 栈内全部基础镜像（postgres、minio、验证夹具）
├── SHA256SUMS          images.tar 的完整性
└── BUNDLE              tag、platform、构建时间
```

导出要求 `.env` 存在（首次会自动生成，仅用于解析镜像清单）。

### 5.2 传输与校验

把 tar.gz 与导出时打印的 SHA-256 一并带到隔离环境，校验后解压：

```bash
sha256sum tracelens-web-1.0.0-amd64.tar.gz
tar -xzf tracelens-web-1.0.0-amd64.tar.gz
cd docker
sha256sum -c SHA256SUMS
```

### 5.3 导入并启动（目标服务器）

```bash
./deploy.sh up
```

首次执行会：生成 `.env`（随机密钥，权限 600，镜像标签取自 `BUNDLE`）→ 导入 `images.tar` → 启动 `postgres`、`minio` → 运行 `init` → 启动 `app` → 启动 `web`，并等待全部健康检查通过。重复执行是幂等的。

确认无误后可删除 `images.tar` 释放磁盘（删除后 `deploy.sh up` 直接使用已导入的镜像）。

## 6. 首次初始化与验收

### 6.1 创建首个管理员

```bash
./admin.sh create admin            # 默认角色 admin；也可 admin.sh create 张三 responder
```

按提示输入两遍口令（12–1024 个可打印字符）。口令经标准输入传入容器，不出现在命令行参数与日志中。其他子命令：`./admin.sh passwd 用户名`（重置口令）、`./admin.sh list`（列出账号）。后续账号建议在页面的「设置 → 用户管理」中创建。

角色：`admin`（全部功能含设置）、`responder`（响应员）、`viewer`（只读）。

### 6.2 登录与基础配置

1. 浏览器打开 `http://<服务器>:8080/`（默认跳转到 `/windows/`）。
2. 以管理员登录，进入「设置」：
   - **模型平台**：新增 OpenAI 兼容平台（地址须以 `/v1/chat/completions` 结尾，或只填到 `/v1` 自动补全），填入密钥并设为默认。密钥使用 `TL_SETTINGS_KEY` 加密存储，接口只返回是否存在。
   - **TI 威胁情报**：按需配置。
   - 其余开关按需调整。
3. 在「目标管理」中登记客户，供批次归属与多主机会话使用。

### 6.3 验证

生成一份合成日志包并执行验证：

```bash
python3 tools/make_sample.py /tmp/sample.zip
./verify.sh --user admin --upload /tmp/sample.zip --module middleware
```

验证项：健康检查返回统一实例且含五个分析模块、入口页面可访问、旧 `/react/*` 深链 302、内部导入接口不可达、未登录命令返回 401、登录成功、批次清单可读、上传任务成功完成。任一项失败脚本以非零退出。

### 6.4 研判流验证（受控模型，不调用真实大模型）

研判与任务进度依赖 SSE 流式输出。用验证叠加启动一个容器内的受控模型夹具（回放固定报告，逐段输出约两秒）：

```bash
docker compose -f docker-compose.yml -f docker-compose.test.yml up -d --wait
./verify.sh --user admin --upload /tmp/sample.zip --module middleware --analysis
docker compose -f docker-compose.yml -f docker-compose.test.yml up -d --remove-orphans   # 验证完撤掉夹具
```

`--analysis` 会在设置中登记一个名为「部署验证夹具」的模型平台（id `verify-mock`，使用进程内置默认传输），发起一次研判并检查事件是否**逐段到达**（首尾时间差 ≥ 1 秒）。若入口前方还有一层代理，缓冲会在此被检出。

**验证夹具仅供部署验证，生产实例验证后必须移除，并在设置中删除 `verify-mock` 平台。**

### 6.5 调整入口（可选）

编辑 `.env`：`TL_WEB_BIND`（绑定地址，如只对内网开放可填内网网卡地址）、`TL_WEB_PORT`，然后 `./deploy.sh up`。

## 7. 配置项（`.env`）

| 键 | 默认值 | 说明 |
|---|---|---|
| `TL_WEB_BIND` / `TL_WEB_PORT` | `0.0.0.0` / `8080` | 入口绑定地址与端口 |
| `TL_IMAGE_TAG` | `latest` | 使用的镜像标签；离线包自动写为包内标签 |
| `POSTGRES_USER` / `POSTGRES_DB` / `POSTGRES_PASSWORD` | `tracelens` / `tracelens` / 随机 | 数据库账号。**初始化后修改密码不会自动改库**，须同步在库内 `ALTER USER`，不建议改动 |
| `MINIO_ROOT_USER` / `MINIO_ROOT_PASSWORD` | `tracelens` / 随机 | 对象存储根账号。初始化后修改需同步修改 MinIO 内凭据，不建议改动 |
| `TL_IMPORT_TOKEN` | 随机 64 位十六进制 | 内部导入调用签名与登录会话签名（`TL_PILOT_JWT_SECRET` 与其同值）。**更换后所有已登录会话失效** |
| `TL_SETTINGS_KEY` | 随机 64 位十六进制 | 模型与 TI 密钥的加密密钥。**更换前须先在设置页重新保存全部密钥**，否则已存密钥无法解密 |
| `TL_UNIFIED_MODULES` | `windows,linux,middleware,database,edr` | 启用的日志模块 |
| `TL_IMPORT_MODULE` | `windows` | 导入 worker 的默认模块 |
| `TL_IMPORT_WORKERS` / `TL_IMPORT_USER_LIMIT` | `2` / `2` | 并行导入 worker 数 / 单用户并发上传上限 |
| `TL_GOVERNANCE_DELETE_ENABLED` | `true` | 是否允许在治理页面删除批次 |
| `TL_ACCESS_TTL_MIN` / `TL_REFRESH_TTL_DAYS` | `120` / `14` | 访问令牌（分钟）与刷新令牌（天）有效期 |
| `TL_WORKBENCH_TIMEOUT_SECONDS` / `TL_WORKBENCH_RESPONSE_MB` | `25` / `32` | 工作台查询护栏（试点口径）。真实大库出现超时或截断时调大，例如 `120` / `256` |
| `TL_PARSER_TIMEOUT_SECONDS` | `3600` | 单次导入的解析超时 |
| `TL_JAVA_OPTS` | `-XX:MaxRAMPercentage=60.0` | JVM 参数；配合容器内存上限使用（见 8.4） |
| `TL_ANALYSIS_MODEL_URL` / `TL_ANALYSIS_MODEL_SECRET` | 本机占位地址 / 空 | 进程启动时校验用的内置默认传输；常规部署无需修改，模型在设置页配置 |

修改后执行 `./deploy.sh up` 生效；`.env` 权限保持 600，不要提交到版本库。

## 8. 日常运维

### 8.1 状态、日志与启停

```bash
./deploy.sh status            # 容器状态与健康
./deploy.sh logs app          # 跟随日志（默认 app；可指定 web / postgres / minio / init）
./deploy.sh down              # 停止全部服务（保留数据卷）
./deploy.sh up                # 启动并等待健康
./deploy.sh check             # 校验 compose 配置
```

容器日志按 20 MB × 5 轮转。应用日志中的导入、研判、鉴权审计也在页面「设置 → 审计日志」可查。

### 8.2 HTTPS

镜像内 nginx 只提供 HTTP。生产使用请在入口前放置 TLS 终结层（企业负载均衡或反向代理），并把 `TL_WEB_BIND` 收紧为仅本机或内网地址。该层必须对 SSE 与大上传友好，否则研判流会被缓冲、大包上传会被拒绝。参考配置（nginx）：

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_http_version 1.1;
    proxy_buffering off;
    proxy_request_buffering off;
    proxy_read_timeout 3600s;
    proxy_send_timeout 600s;
    client_max_body_size 2g;
}
```

### 8.3 入口高可用与扩容

本打包形态为单实例。统一实例的导入队列与研判租约基于 PostgreSQL，支持多副本，但本手册的 compose 文件按单副本编写，多副本部署须另行设计（共享 `TL_SETTINGS_KEY`、`TL_IMPORT_TOKEN` 与对象存储，独立 `app-data`）。

### 8.4 资源与存储

- 容器内存上限通过 compose 覆盖文件设置（`docker-compose.override.yml`，compose 自动加载）：

  ```yaml
  services:
    app:
      mem_limit: 6g
    postgres:
      mem_limit: 2g
    minio:
      mem_limit: 1g
  ```

  JVM 按 `TL_JAVA_OPTS` 的 `MaxRAMPercentage=60` 取容器上限的 60% 作为堆上限。
- 数据卷默认位于引擎数据根目录（Docker 为 `/var/lib/docker/volumes/`）。生产建议把引擎数据根目录或三个卷迁移到独立数据盘，并监控其使用率：事件数据随导入线性增长，`work/` 中的证据缓存与 `minio-data` 中的原件各保留一份上传内容。
- 上传体在应用侧先暂存到 `app-data` 卷的 `work-cache/tmp/`（JVM 临时目录已指向数据卷，不占容器可写层），再转存为批次原件；单包上限 2 GiB，导入期间按此为该卷预留空间，任务结束后暂存文件即被清理。

## 9. 备份与恢复

### 9.1 备份

```bash
./backup.sh                     # 热备份：PostgreSQL 逻辑转储 + pilot/、exports/ + .env
./backup.sh --full              # 另含 work/、work-cache/（体量大，按需）
./backup.sh --stop-app --full   # 停止 web 与 app 后备份，保证 note.db 一致，完成后自动重启
```

产物位于 `backups/<时间戳>/`：`postgres.dump`、`app-data.tgz`、`env.bak`（含全部凭据）、`MANIFEST`、`SHA256SUMS`。**备份目录等同于凭据文件，须加密或存放于受控位置。**

建议：每日热备份（备份过程无交互，可用 cron 调度）；升级前执行 `--stop-app --full`。

对象存储中的上传原件（`minio-data`）不在本备份内：原件可通过页面「批次包导出」按批次导出，或对 `minio-data` 卷做存储级快照。

### 9.2 恢复

```bash
./restore.sh backups/20261123-180000            # 交互确认：输入 RESTORE
./restore.sh /path/to/backup --yes              # 无交互
```

恢复是**整库替换**：校验备份完整性 → 若 `.env` 与备份的 `TL_SETTINGS_KEY` / `TL_IMPORT_TOKEN` 不一致先给出警告 → 停止 `web`、`app` → **删除并重建整个数据库**，以遇错即停的方式把备份灌入空库（失败则中止，`web`、`app` 保持停止，修复后可重跑）→ 用备份内容替换 `app-data` 中对应的目录 → 重新启动。

之所以整库重建而不是逐对象覆盖：平台的事件表采用表继承（每个批次一张 `ev_<模块>_<批次>` 子表），`pg_restore --clean` 无法逐个拆除继承约束，实测会报错。因此恢复后数据库中**备份之后新增的数据全部消失**，操作前务必确认。

密钥一致性：备份里的模型/TI 密钥只能用备份当时的 `TL_SETTINGS_KEY` 解密；如需沿用备份的密钥，把 `env.bak` 中对应的值复制到 `.env`，执行 `./deploy.sh up` 使容器按新环境重建后再使用研判功能。

**恢复到全新服务器：** 解压部署包后，先把备份中的 `env.bak` 复制为 `.env`（核对 `TL_IMAGE_TAG` 与包内标签一致，其他端口类配置按新机器调整），执行 `./deploy.sh up`——此时数据卷按原凭据初始化——再执行 `./restore.sh <备份目录>`。

## 10. 升级与回退

**原则（与 `tracelens-web/README.md` 一致）：** 前端、后端、网关与配置使用同一版本，不做新旧混合滚动发布；新版本首次启动会在事务内迁移数据库表名与结构，**因此升级前的备份是回退的唯一依据**。

升级步骤：

1. 在构建机按第 4 节构建新版本并按第 5 节导出（或直接取得新镜像）。
2. 通知使用方进入维护窗口，在部署目录执行 `docker compose stop web` 关闭入口（podman 用 `podman compose stop web`）。
3. 确认没有进行中的上传与研判：等待正在运行的任务自然结束。停止 `app` 时在途导入有 30 秒收尾时间，未完成的任务在下次启动后由队列按租约重新接管。
4. 备份：`./backup.sh --stop-app --full`。
5. `./deploy.sh down`。
6. 替换部署目录中的 `docker-compose.yml`、脚本与模板（**保留 `.env` 与 `backups/`**），并 `docker load -i images.tar` 导入新镜像（在线构建机可直接使用已构建镜像）。
7. 把 `.env` 中的 `TL_IMAGE_TAG` 改为新标签，执行 `./deploy.sh up`。
8. 执行第 6.3 节验证，确认版本与数据正常后重新开放入口（如前面有 TLS 层，恢复其转发）。

回退：换回上一版镜像标签与部署文件，并**必须**用升级前的备份执行 `./restore.sh`（数据库结构已被新版本迁移）。回退后同样执行验证。

## 11. 故障排查

| 现象 | 排查与处理 |
|---|---|
| `deploy.sh up` 在 `init` 处失败 | `./deploy.sh logs init`。常见为对象存储未就绪（脚本内会重试约一分钟）或 `.env` 凭据与卷内既有数据不一致（曾改过 `MINIO_ROOT_PASSWORD` 或 `POSTGRES_PASSWORD`） |
| `app` 起不来或反复重启 | `./deploy.sh logs app`。关注数据库连接失败、`note.db` 相关错误、parser 无法执行（`exec format error` 表示镜像与 CPU 架构不匹配） |
| 浏览器访问 502 | `app` 未健康或正在重启；`./deploy.sh status` 看 `app` 健康状态，恢复后 nginx 自动重新解析到新容器 |
| 上传返回 413 | 文件超过 2 GiB 上限；拆分采集包 |
| 上传到一半断开 | 检查入口前方是否另有一层代理缓冲请求体或限制了超时（见 8.2） |
| 研判内容一次性出现而非逐段 | 入口前方代理缓冲了 SSE；按 8.2 关闭该层缓冲，并用 6.4 的 `--analysis` 复验 |
| 所有用户突然掉线 | `TL_IMPORT_TOKEN` 被修改（同时是会话签名密钥）；属预期，重新登录 |
| 设置页模型密钥显示丢失 / 研判报鉴权失败 | `TL_SETTINGS_KEY` 与加密时不一致；恢复原密钥，或在设置页重新保存密钥 |
| 工作台查询超时、响应被截断 | 调大 `TL_WORKBENCH_TIMEOUT_SECONDS` / `TL_WORKBENCH_RESPONSE_MB` 后 `./deploy.sh up` |
| 大包导入内存不足被杀 | 增加容器内存上限，或降低 `TL_IMPORT_WORKERS` |
| 构建阶段 `cargo` 长时间停在 `Updating crates.io index` | 直连 crates.io 过慢，按 4.3 配置 `--cargo-mirror` |
| `restore.sh` 中止并提示数据库不完整 | 恢复是遇错即停的整库重建；按上方输出修复原因后重跑 `./restore.sh`（可重复执行），期间 `web`、`app` 保持停止 |
| 改过 `.env` 里的数据库或对象存储密码后应用起不来 | 凭据不会自动同步到库或桶内部，且 `.env` 与容器创建时不一致会触发容器重建。把 `.env` 改回原值，或先在库内 `ALTER USER` / 对象存储侧改密，再同步 `.env` |
| 手工执行 `docker compose …` 提示找不到命令 | 只安装了 podman 时把 `docker compose` 换成 `podman compose`；脚本自动识别两种引擎以及 docker→podman 垫片 |
| 需要在同一台机器上并行运行第二个实例 | 用不同项目名与端口：`COMPOSE_PROJECT_NAME=tracelens2 TL_WEB_PORT=8090 ./deploy.sh up`（数据卷按项目名隔离）；之后对该实例执行的每个脚本都带上同样两个环境变量 |
| 输出里出现 `Found orphan containers ([…] mock-llm-1)` | 用过验证叠加后切回了主文件；按 6.4 用 `--remove-orphans` 撤掉夹具 |
| podman 环境端口映射不生效 | rootless podman 默认无法绑定 1024 以下端口，使用 ≥ 1024 的 `TL_WEB_PORT`；SELinux 系统需为卷设置标签或启用 `:z` |

日志要点：`./deploy.sh logs web` 看入口访问与上游错误；`./deploy.sh logs app` 看 Spring 启动与导入/研判过程；`init` 的输出只有 `note.db ready` 与 `bucket ready` 两类属正常。

## 12. 与既有直跑形态的差异、安全要点

- 本形态以 nginx 取代 `deploy/unified_gateway.py`。试点网关的**命令白名单与 mode 文件失效保护未复刻**：统一实例本身对外提供全部已迁移面，且每个请求由服务端强制鉴权，入口只负责转发。`/internal/*` 导入内部接口只在容器网络内可达，入口一律返回 404。
- 等价保留：SSE 逐块透传、请求体不落盘转发、`Cache-Control: no-store`、旧 `/react/*` 深链 302、无扩展名路径回退到入口页面。
- 新增：客户端真实 IP 经 `X-Forwarded-For` 传给应用写入审计日志（应用信任容器网络内的 nginx）。
- 安全要点：仅发布入口端口；`.env`、备份目录含全部凭据；生产启用 HTTPS；定期轮换口令；升级前必备份；`docker compose down -v` 会**删除全部数据卷**，非卸载重置切勿使用。
- 离线包与导出它的引擎绑定：podman 导出的镜像标签带 `localhost/` 前缀。请在与目标机相同类型的引擎上导出；podman 导出 → Docker 导入的交叉使用未验证。
- 脚本不依赖任何宿主路径绑定挂载（备份与恢复均经标准输入输出流传送归档），因此在 podman machine、远程守护进程等环境下行为一致。

## 13. 验证状态与实测记录

| 项目 | 状态 |
|---|---|
| 镜像构建（parser / React / Spring / nginx，linux/arm64，含镜像源） | **已实测通过** |
| 首次启动：`.env` 生成、镜像导入、`init` 预置、健康等待 | **已实测通过** |
| 首个管理员创建、重复创建保护、登录、鉴权边界（401、`/internal` 404、`/react` 302） | **已实测通过** |
| 上传冒烟与导入任务完成（小包与 131 MiB 大包） | **已实测通过** |
| nginx SSE 逐段到达（受控模型夹具） | **已实测通过** |
| 大上传流式透传与上传中断后的清理 | **已实测通过** |
| 离线包导出 → 删除本机镜像 → 解压导入 → 独立实例启动 | **已实测通过** |
| 备份（热备、`--stop-app --full`）→ 变更 → 恢复 | **已实测通过** |
| Linux x86_64 + Docker Engine 实机 | **未验证**（文件通用，首次现场部署须按第 6 节完整验收） |
| podman 导出 → Docker 导入 | **未验证** |
| 多副本部署 | 本手册不涉及（单实例形态） |

### 实测记录（2026-11-23）

环境：macOS（Apple Silicon，12 核 / 32 GB）上的 podman 6.0.2，podman machine（linux/arm64，6 vCPU / 7.7 GB），compose 提供方 docker-compose 5.8.0；脚本在 macOS 自带 bash 3.2.57 下执行；PATH 中的 `docker` 是指向 podman 的兼容垫片（脚本已自动识别）。构建网络访问 crates.io 极慢，cargo/npm/Maven 均使用 4.3 所列镜像源。

1. **构建**：`./build.sh --tag local --cargo-mirror … --npm-registry … --maven-mirror …` 成功，产出 `tracelens-web-app:local`（460 MB）与 `tracelens-web-web:local`（55.2 MB），parser 二进制 6.3 MB。首次全量构建约 15 分钟（含依赖下载与三条构建链的完整编译），之后走缓存约 1–2 分钟。
2. **首次启动**：`./deploy.sh up` 自动生成 `.env`（4 个随机密钥、权限 600、标签取本次构建），依次 postgres 健康 → minio 健康 → `init` 输出 `note.db ready` 与两个 `bucket ready` 后退出 → app 健康 → web 健康。应用 `/api/healthz` 返回 `unified:true`、五个分析模块，治理 `write`、导出 `write`、跨模块 `evidence`、协作 `reports`、客户会话开启。
3. **管理员**：`./admin.sh create admin` 输出 `user created: admin (admin)`；对同名账号再次执行输出 `user already exists, password kept` 并以退出码 2 结束（不改原密码）；`./admin.sh list` 正确列出。
4. **入口与鉴权**：`./verify.sh` 匿名 7 项全部通过（健康、统一实例标识、五模块、入口页面、`/react/windows/?a=1` → 302 `/windows/?a=1`、`/internal/…` 404、未登录命令 401）。
5. **上传与导入**：登录后 `./verify.sh --user admin --upload sample.zip --module middleware` 全部通过；合成包的 2000 行访问日志被内置规则 `Nginx Combined` 全量解析，任务状态经 `receiving → pending → running` 到 `done`。
6. **研判流**：启用验证叠加后 `./verify.sh … --analysis`：响应类型 `text/event-stream`，共 12 个 `delta` 事件与 1 个 `done` 事件，首帧 0.01 秒、末帧 2.44 秒，相邻事件间隔 0.15 秒，与夹具的输出节奏一致，入口未缓冲；无 `error` 事件。
7. **大上传**：131.1 MiB（460.2 万行）的包以 8 MB/s 限速上传 17.2 秒被受理（HTTP 202）。上传期间 nginx 请求体临时目录始终为空；应用侧暂存文件位于数据卷 `work-cache/tmp/`，第 4 秒 35.5 MB、第 8 秒 71.6 MB，与限速吻合，即边收边转。该包导入任务约 8–9 分钟后 `done`，入库 4,602,000 行。另一次上传在半途被客户端中断：未产生任务记录，暂存文件被清理。
8. **离线包**：`./export.sh --tag local` 得到 `tracelens-web-local-arm64.tar.gz`（470 MB，内含应用镜像与 postgres、minio、验证夹具所用基础镜像）。删除本机两个应用镜像后，在全新目录解压并以独立项目名、另一端口执行 `./deploy.sh up`：镜像由 `images.tar` 恢复，全新 `.env` 生成，全部服务健康；随后创建管理员、上传与导入均通过。
9. **备份与恢复**：库内有 460 万行批次时，热备份 10 秒完成（`postgres.dump` 118.7 MB）；`--stop-app --full` 停服备份同样完成并自动恢复服务。在独立实例上演练：1 个批次时备份 → 再导入 1 个批次（共 2 个）→ `./restore.sh <备份> --yes`：批次回到 1 个、账号仍在、`verify.sh` 全部通过。
10. **验证中发现并已修正的问题**（供回溯）：恢复最初采用 `pg_restore --clean`，因事件表的继承结构报 `cannot drop inherited constraint` 而中止，改为整库重建后通过；`--full` 备份最初把尚不存在的 `work/` 当作归档成员导致失败，改为只归档存在的目录；`/react/*` 跳转最初丢失对外端口，改为相对跳转；上传暂存最初落在容器可写层，已指向数据卷。

未实测项：Linux x86_64 + Docker Engine 实机；podman → Docker 交叉导入；超过 131 MiB 直至 2 GiB 上限的上传；真实大模型下的研判（仅用受控夹具验证了流式链路）。
