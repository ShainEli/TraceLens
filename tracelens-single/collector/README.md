# TL-Collector（日志采集工具 · Rust + TLSC v1）

TraceLens 自研日志采集工具，替代闭源原版（Get-Logs-Tool.exe / HW_getlog）。
设计文档：`docs/MXAT离线化日志分析平台/analysis/collector-rewrite-design.md`（不入库）。

特性：本地离线采集；Linux 主机文件直接读取，journalctl/iptables-save/getcap/ps 作为有超时与输出上限的可选能力，缺失或无权限会明确降级；
Linux 端 musl 静态单文件（实测约 4.6MB），Windows 端单 exe；输出 TLSC v1 包。

## 结构

```
crates/
├── tl-core/    # TLSC 规范核心：类型码表（单一事实源）/ 时间 / JSONL 分片 / manifest / 并行运行器 / zip 打包 / add_raw 原件保全
├── tl-linux/   # Linux 端 getlogs：15 个采集器（musl 静态；含 ln_oracle 数据库取证、ln_persist 持久化痕迹）
└── tl-win/     # Windows 端 getlogs-win.exe（发布改名 getlogs.exe）：12 个采集器 + 固定步骤（windows-rs 0.62 + rusqlite）
package.sh      # 发布打包：win（本机 MSVC→zip）/ linux（musl→tar.gz）→ dist/
```

`tl-core::schema` 为两端共用的类型码表单一事实源，平台侧（src-tauri）以 path 依赖引入同一份，
映射测试互锁（采集端新增类型码，平台端同步可见，未知码入批次 meta.unknownCodes）。

## 采集器清单（`--list` 可查，`--only/--skip` 按 id 过滤）

**Linux 端（15 个）**

| id | 内容 |
|---|---|
| ln_login | 登录事件（384 字节 wtmp/btmp 含轮转、认证日志、journal 补缺与交叠去重） |
| ln_account | 账户与组；shadow crypt 哈希**脱敏上报**（仅算法标识） |
| ln_cron | 计划任务（cron.d/spool/anacron） |
| ln_host | 主机信息（发行版/内核/时区/IP[fib_trie+if_inet6]） |
| ln_startup | 启动项（rc.local/systemd/init.d） |
| ln_authkeys | SSH authorized_keys（多公钥并存可查） |
| ln_history | passwd 真实家目录的 bash/zsh/sh history；最新 5000 条匹配命令/文件，原件另行保全 |
| ln_netstat | 网络连接与监听端口 |
| ln_process | 进程清单（`--hash` 附映像 sha256） |
| ln_ransom | 勒索信快照（文件名特征×扩展白名单×浅扫描，内容+sha256 保全） |
| ln_files | Web 目录可疑文件（`--full-disk` 扩为全盘浅层探测） |
| ln_service | systemd 系统/用户/运行时 service、drop-in、enable 链接与 mask；静态配置不代表运行状态 |
| ln_docker | 容器与镜像 |
| ln_oracle | 默认保全 Oracle listener/alert/adump 原件；配置 oracleQuery=true 才使用当前身份执行有界只读 sqlplus 查询 |
| ln_persist | 持久化痕迹：隐藏进程差集（readdir vs ps + 直接探测）、coreutils 工具摘要（ps/ls/netstat/ss/top sha256+mtime）、GPG 密钥清单 |

固定原件步骤独立于 `--only/--skip`，通过 JSON 配置 `disabledSources` 精确禁用：

| id | 默认行为 |
|---|---|
| raw_varlog | 默认保全系统/auth/audit/Web 日志与轮转，已知日志目录递归 ≤8 层 |
| raw_conf | 仅 `--with-raw` 保全中间件配置原件；主配置、include 目录及批准根内的正常链接 |
| raw_history | 默认保全已落盘 shell history；不能获取其他 shell 尚未落盘的内存历史 |
| raw_component_logs | 默认发现 MySQL/MariaDB、PostgreSQL、Redis、MongoDB、vsftpd、Postfix 的已存在文件日志 |
| raw_container_logs | 默认保全 Docker json-file/local 日志及 Kubernetes CRI Pod 日志；记录来源映射 |
| raw_journal | 默认有界导出当前可读 journal（最新优先）；这是 export 派生产物，不是二进制原件或一致性快照 |
| raw_extra | 保全 `--config` 中显式配置的额外日志路径 |

所有原件共享默认 8GiB 预算（单文件 ≤2GiB，配置 ≤1MiB，history ≤128MiB）；限额、权限与源变化可见。来源、包路径、限制与失败原因见包内 `metadata/linux-sources.json`。没有发现某源不等于未安装、日志被关闭或没有攻击。

`--since/--until` 只裁剪行为/变更事件；进程、服务、公钥等当前状态保留其原时间且不会被窗口删除。进程仍位于原有 `events/ln_process.jsonl`，类型码不变。新增原件是否被平台解析，需要另行验证。

**Windows 端（12 个）**

| id | 类型 | 内容 |
|---|---|---|
| win_user_check | 事件 | 账户审计（隐藏账户 ProfileList 差集 + SAM 克隆检测；后者需 SYSTEM，`--elevate` 也读不到，届时降级标注） |
| win_task | 事件 | 计划任务（Tasks XML；需管理员，读不到的条目计数并降级，不会静默当作没有任务） |
| win_console_history | 事件 | PowerShell 默认 PSReadLine 目录的各宿主历史（每文件最近 5000 行） |
| win_mssql | 事件 | SQL Server 错误日志中的登录记录（含配置路径及轮转） |
| sys_autorun | 事件 | 自启动项（注册表/启动目录/服务，含 WMI 永久订阅 COM 探测） |
| win_last_activity | 事件 | 用户最近活动（Prefetch/Recent/UserAssist 执行计数）。Windows 10+ 的 Prefetch 多为 MAM（XPRESS Huffman）压缩，先解压再解析；解不开或不完整的保全原件并计数 |
| sys_process | 快照 | 进程清单。路径/创建时间/属主走受限查询权限，命令行（NtQuery PEB）另需内存读权限，提权时启用调试权限；读不到命令行的进程数写入降级原因，系统与受保护进程读不到，故常为 `degraded`。非管理员下直接读不到的创建时间经一次 WMI `Win32_Process` 查询补全，原因里给出补全数量 |
| win_ransom | 快照 | 勒索信快照（同 Linux 端口径） |
| sys_netstat | 快照 | 网络连接 |
| sys_service | 快照 | 服务 |
| sys_browser | 快照 | 浏览器历史 |
| sys_info | 快照 | 系统信息（版本/补丁[WMI QFE，查询耗时约 1 秒]/加域[NetGetJoinInformation]/管理员[NetLocalGroupGetMembers]） |

Windows 固定步骤独立于 `--only/--skip`。

- `raw_evtx` 通过 Windows Event Log 服务按 30 个通道名导出到 `raw/evtx/`。权限、可选通道缺失和空日志见清单。
- `edr` 将深信服数据库表导入 `snapshots/edr.json`。
- `raw_middleware` 保全 IIS/HTTPERR 与常见 Windows nginx、Tomcat、Apache 安装目录的日志和配置；跳过仅 SYSTEM 可读的 `System32\LogFiles\WMI` 子树（它不是中间件日志）。
- `raw_registry` 在 `--with-raw` 时保全可读的 Amcache.hve。

Windows 复测步骤见仓库根 [docs/changelogs.md](../../docs/changelogs.md)（历史验收记录）。

## 采集器扩展（工厂模式）

新组件/数据库采集器实现 `tl_core::Collector` trait（`id/category/run`），
在 `tl-linux/src/collectors/mod.rs`（或 tl-win 同位文件）的 `all()` 注册一行即可——
自动获得并行执行、`--only/--skip` 过滤、manifest 四态统计与 TLSC 打包；
需要保全原件时在 `run` 内调 `ShardWriter::add_raw`（拷入 `raw/<rel>` + sha256 入 manifest）。
参考实现：`collectors/oracle.rs`（ln_oracle——SQL 经 stdin 喂入 sqlplus，平台一包两用自动派生「数据库日志」批次）。

**WMI 查询注意**：经提供程序的查询（`root\cimv2` 下的 `Win32_*`）必须在 `ConnectServer` 之后调用
`CoSetProxyBlanket` 设置模拟级别，否则 `ExecQuery` 返回 `WBEM_E_ACCESS_DENIED(0x80041003)`，
提权运行也一样；不经提供程序的 `root\subscription` 查询不受影响。可参照 `collectors/process.rs` 的
`wmi_creation_times`。WMI 不可用时保持降级并在原因里写明，不要静默吞掉。

## 构建与发布

```bash
# 开发/测试：整个 workspace。2026-11-25 实测 Windows 61 项、Linux 69 项全绿。
# 测试里的临时目录统一用 tl_core::testutil::TempRoot（特性 test-util，仅 dev-dependencies 启用），
# 离开作用域自动删除，断言失败展开时同样生效。
# 依赖 Unix 路径语义的 5 个 Linux 采集器测试已加 #[cfg(unix)]，在非 Windows 宿主上不编译；
# Linux 主机需有 C 工具链才能编译带 rusqlite 的 tl-win。
cargo test --locked

# Linux 端发布（musl 静态单文件，二选一）
rustup target add x86_64-unknown-linux-musl && cargo build --release -p tl-linux --target x86_64-unknown-linux-musl
# 或：cargo install cross && cross build --release --target x86_64-unknown-linux-musl -p tl-linux

# 发布打包（构建 + 汇集双端产物与 README → dist/）
bash package.sh win      # 本机 MSVC → dist/tl-collector-win-x64-v<ver>.zip（内含 getlogs.exe）
bash package.sh linux    # musl 静态 → dist/tl-collector-linux-amd64-v<ver>.tar.gz
```

musl 踩坑备忘：国内镜像（tuna 等）缺 rust-std musl 组件时，从官方源手动下载 tar.xz 合入工具链，链接可用 rust-lld（2026-10-26 演练 VM 交叉编译实测，详见仓库根 `docs/changelogs.md`）。

## 用法

**Linux 端（getlogs）**

```bash
sudo ./getlogs                                  # 全量采集 → ./<host>_<ip>_<时间戳>.tlsc.zip
./getlogs --out /tmp/ir                         # 指定输出目录
sudo ./getlogs --since "2026-10-01 00:00:00"    # 事件时间下限（RFC3339 或 YYYY-MM-DD HH:MM:SS 本地时间）
sudo ./getlogs --until "2026-10-02 00:00:00"    # 事件时间上限
sudo ./getlogs --only ln_login,ln_process       # 仅筛选结构化采集器，固定原件步骤仍运行
sudo ./getlogs --full-disk --hash --keep-dir    # 全盘 Web 探测 / 进程映像 sha256 / 保留展开目录
sudo ./getlogs --with-raw                       # 在默认日志原件之外，额外保全中间件配置
sudo ./getlogs --config linux-config.json       # 自定义路径/禁用源/预算
./getlogs --list                                # 查看全部采集器
```

非 root 可运行，manifest 会逐项标注 degraded（shadow 不可读等；可读时 crypt 哈希也只上报脱敏形态）。

**Linux JSON 配置示例**（UTF-8，≤1MiB，未知字段、非法路径、重复来源 id 和无效预算在采集前拒绝）：

```json
{
  "version": 1,
  "extraSources": [
    {
      "id": "custom-web",
      "kind": "log",
      "paths": ["/data/nginx/logs"],
      "recursive": true,
      "include": ["*.log", "*.log.*", "*.gz"],
      "maxDepth": 6,
      "maxBytes": 536870912
    }
  ],
  "disabledSources": [],
  "limits": { "totalRawBytes": 8589934592 },
  "oracleQuery": false
}
```

- 总预算允许显式配置 1 字节至 64GiB；提高默认值需要磁盘预检预留展开目录和 ZIP 空间，0 不表示无限。额外源上限不能高于总预算。
- `paths` 为明确绝对文件或目录，`include` 仅对文件名做 `*` 通配；不执行 shell、不求值配置表达式，禁止 `/`、proc/sys/dev 和输出自包含来源。
- `disabledSources` 可选择上表任意固定来源 id。只运行进程且不取原件时，应显式禁用全部七个固定来源。
- 默认不采 Redis AOF/RDB、数据库数据文件、邮件正文或容器根文件系统。AOF 如需保全，必须由额外路径显式选择，注意它含业务数据。
- 组件配置只做有限静态日志路径定位；变量、动态配置、未知日志驱动及非默认运行时可能需要额外路径。不会为补齐日志改变服务配置或重启服务。
- Oracle 查询为显式 opt-in，只使用当前 OS 身份，不切换用户、不等待密码，不保存数据库口令。真实 Oracle、多发行版与不同日志驱动的实机覆盖限制见实施验收文档。

**Windows 端（getlogs.exe）**

```bat
getlogs.exe --elevate                           :: UAC 自重启提权（计划任务/Security.evtx/Prefetch 需要；SAM 克隆检测需 SYSTEM，提权也读不到）
getlogs.exe --since "2026-10-01 00:00:00"       :: 同 Linux 端时间过滤
getlogs.exe --only win_task,sys_process         :: 按采集器 id 过滤
getlogs.exe --with-raw                          :: 附带 Amcache.hve 等取证注册表副本（raw/registry/）
getlogs.exe --list
```

非管理员可运行，但计划任务、Security 等 winevt 渠道、Prefetch、Amcache.hve 会读不到并降级（读不到的条目有计数，不会静默当作空）；进程清单只能拿到当前账户可打开的进程的路径与命令行，建议 `--elevate`。`sys_process` 在提权后仍会因系统与受保护进程读不到命令行而保持 `degraded`，原因里给出计数。
manifest 汇总行打印 `ok/empty/degraded/failed` 四态与耗时，degraded/failed 逐条给出原因。

**安全软件提示**：采集器本身在 Kaspersky 21.22 下的实采未被标记（含提权时启用调试权限）。读取 SAM 账户数据做克隆账户检测会触发行为型安全软件（实测被判定为木马并删除可执行文件），所以采集器不读 SAM；如需该项检测，请在授权取证时另行评估。

## 一个包多用途

产出的 `.tlsc.zip` 在 TraceLens 平台多处消费，无需拆包：

1. **Windows/Linux 日志页**：主机侧全链路（事件入库/快照工件/进程链/主机信息/勒索信/批次对比）。
2. **中间件日志页**：同一包上传，`raw/varlog|middleware/` 中的访问日志走规则解析，其余文件自动跳过。
3. **自动派生批次（一包多库）**：Linux 包含 `snapshots/ln_oracle.jsonl` 或 `raw/oracle/*` → 自动派生「数据库日志」批次（meta.dbBatch 关联）；Windows 包含 `snapshots/edr.json` → 派生 EDR 批次（meta.edrBatch）。
4. **配置原件**：`raw/conf/`、`raw/middleware-conf/` 是平台「从格式模板生成规则」（M21）的粘贴源，不自动解析。

## TLSC v1 包结构

```
manifest.json            # spec=tlsc/1：工具/主机/权限/逐采集器状态(ok|empty|degraded|failed)/文件 sha256
events/<模块>.jsonl       # 事件流：{"ts":RFC3339UTC毫秒|null,"type":"ln_x.y","data":{…}}
snapshots/<名>.json       # 快照型采集器输出（如 edr.json）
raw/<相对路径>            # 原件保全副本（varlog/evtx/registry/conf/middleware/oracle…，sha256 入 manifest）
```

manifest 的文件 sha256 由平台上传期重算比对（完整性证据链：篡改/损坏/EDR 动过样本 → 健康度 hash_mismatch 信号）。
TraceLens 平台侧（`services/tlsc.rs`）自动识别 TLSC 包并归一化入库，旧 result.linux 格式继续兼容（双栈）。

## 里程碑与迭代

- **M1（已完成）**：tl-core + Linux 采集器 + 平台双栈解析；真实 k8s-master 数据新旧格式统计口径等价
- **M2（已完成）**：Windows 端采集器（事件全量 + 快照 + UAC/降级标注）
- **M3（已完成）**：`--with-raw` 原始证据（var/log/Amcache）、autoruns/prefetch/UserAssist、WMI 订阅、隐藏/克隆账户、进程命令行 NtQuery、`--since/--until` 全模块贯通
- **M4（已完成，收官）**：EDR datasrvnew.db 六表采集 + 平台一包多库派生、package.sh 发布打包
- 后续迭代：M10 sys_info/ln_host 增补（补丁/加域/管理员/IP）；M11 双端勒索信采集器；M13 补漏（PowerShell/Admin 渠道、raw_middleware 固定步骤、Linux 中间件目录 glob 扩充、Amcache 路径 0x07 隐字符修复）；M17 `add_raw` 原件保全 + ln_oracle 工厂模式；M21 中间件 conf 原件采集（双端）
- 审计加固（B5 轮，见仓库根 `docs/changelogs.md`）：oracle SQL 经 stdin 喂入（GA-G1）、emit 错误全量传播不再虚报条数（GA-G3）、`--elevate` 重启参数按 CommandLineToArgvW 加引号（GA-G5）、getcap 证据修复（GA-G6）
- **2026-10-26 实机验证轮**：本机 musl 交叉编译 → 演练 VM sudo 全量采集（13 ok/2 empty/2 degraded/0 failed，1365 条，10s）→ 平台全链路：21 文件完整性校验零 mismatch、shadow 33 账户脱敏、getcap capabilities 入库；篡改副本精确点名 sha256 不符（详见平台 tests/live_vm_tlsc.rs）
- **2026-11-25 Windows 本机实采修复**：任务目录不可读降级计数、Prefetch MAM 压缩解压、进程详情分段读取并标注缺口、跳过 WMI 子树、1970 年前 FILETIME 无效、5 个 Linux 测试加 unix 门控；SAM 克隆检测实测会被行为型安全软件判定为木马，未实装（详见仓库根 `docs/changelogs.md`）
- **2026-11-25 第三轮**：测试临时目录统一用 `TempRoot` 自动清理（`test-util` 特性）；非管理员下进程创建时间经 WMI 补全；修正 WMI 模拟级别缺失，补丁清单查询恢复
