//! 溯源/检测统一规则库：config.db::trace_rule（A4 规则统一）。
//! 一张表两用——detect_rules 证据打标 + trace 引擎定性；种子 = 原 28 条内置打标规则
//! （补 attack_type/kill_chain 标注，行为与迁移前一致）+ MXAT 知识库规则（远控/致盲/穿透/
//! 勒索母体/dnslog/横向特征等，知识项取自 docs/攻击类型溯源功能规划.md §2 逆向结论，措辞自研）。
//! matcher 为 JSON 谓词：windows {"event_id":4625} 或 {"text_regex":"..."}；
//! linux {"source":"UserLoginInfo","text_regex":"..."}（source:"*" 任意来源）；
//! middleware {"text_regex":"..."}。

use rusqlite::{Connection, OpenFlags};
use std::{cell::RefCell, path::Path};

/// trace_rule 表结构：open() 与单测共用同一份 DDL（测试不得自建影子结构）
const SCHEMA_SQL: &str = "CREATE TABLE IF NOT EXISTS trace_rule (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            name         TEXT    NOT NULL UNIQUE,
            title        TEXT    NOT NULL,
            module       TEXT    NOT NULL,
            attack_type  TEXT    NOT NULL DEFAULT '',
            kill_chain   TEXT    NOT NULL DEFAULT '',
            severity     TEXT    NOT NULL DEFAULT '中危',
            mitre        TEXT    NOT NULL DEFAULT '',
            matcher      TEXT    NOT NULL,
            description  TEXT,
            enabled      INTEGER NOT NULL DEFAULT 1,
            is_system    INTEGER NOT NULL DEFAULT 0,
            created_at   TEXT    NOT NULL,
            updated_at   TEXT    NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_trule_enabled ON trace_rule(enabled);";

pub fn open() -> rusqlite::Result<Connection> {
    let p = crate::db_dir().join("config.db");
    // TST-01：与 note/config_rules/host 等同口径——先建目录再开库，
    // 否则未经 app 启动初始化（如单独运行集成测试）时 db/ 不存在会 CannotOpen
    if let Some(dir) = p.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let conn = Connection::open(&p)?;
    // GA-C2：写并发等待（规则 CRUD 与打标载入/上传收尾并发时不再立刻 SQLITE_BUSY）
    conn.execute_batch("PRAGMA busy_timeout=10000;")?;
    conn.execute_batch(SCHEMA_SQL)?;
    Ok(conn)
}

/// 启动幂等补种（事务原子，避免并发读到半张表）：新装机种子 + 未来新增系统规则的增量补齐；
/// 已存在同名行不动（用户禁用/编辑不受影响），系统规则禁删只能禁用
pub fn ensure_db() -> rusqlite::Result<()> {
    let conn = open()?;
    seed(&conn)?;
    Ok(())
}

/// (name, title, module, attack_type, kill_chain, severity, mitre, matcher, description)
/// attack_type：空=纯打标；T1~T6/L1~L4=可支撑该类型定性（engine 侧消费）
const SEED_RULES: &[(&str, &str, &str, &str, &str, &str, &str, &str, &str)] = &[
    // ---- Windows（原 detect_rules 28 条迁移，正则逐字保留）----
    ("w-audit-clear", "审计日志清除", "windows", "", "defense-evasion", "严重", "T1070.001", r#"{"event_id":1102}"#, "Security 日志被清除"),
    ("w-mimikatz", "凭据转储工具特征（mimikatz/lsass dump）", "windows", "", "credential-access", "严重", "T1003", r#"{"text_regex":"(?i)mimikatz|sekurlsa|lsass.*(dump|procdump)|comsvcs\\.dll|minidump"}"#, "文本命中（任意事件行）"),
    ("w-acct-create", "新建账户", "windows", "", "persistence", "高危", "T1136", r#"{"event_id":4720}"#, ""),
    ("w-service-install", "新装服务（可能的持久化）", "windows", "", "persistence", "高危", "T1543.003", r#"{"event_id":7045}"#, "横向工具常以服务落地"),
    ("w-logon-fail", "登录失败（爆破/口令猜测）", "windows", "T1", "initial-access", "高危", "T1110", r#"{"event_id":4625}"#, ""),
    ("w-ps-encoded", "PowerShell 加密/下载执行命令", "windows", "", "execution", "高危", "T1059.001", r#"{"text_regex":"(?i)-encodedcommand|-enc\\b|frombase64string|downloadstring|invoke-expression|\\biex\\b|invoke-webrequest|-nop\\b|-w\\s+hidden"}"#, ""),
    ("w-proc-suspicious", "可疑进程创建（信息收集/账户操作/持久化命令）", "windows", "", "execution", "高危", "T1059", r#"{"event_id":4688,"text_regex":"(?i)net\\s+user|net\\s+localgroup|whoami|tasklist|netstat\\s+-an|reg\\s+add|schtasks|sc\\s+create|netsh\\s+|wmic\\s+|vssadmin|bcdedit|wevtutil"}"#, "4688 事件文本命中"),
    ("w-acct-lock", "账户锁定（爆破佐证）", "windows", "T1", "initial-access", "中危", "T1110", r#"{"event_id":4740}"#, ""),
    ("w-acct-reset", "用户账户密码重置", "windows", "", "persistence", "中危", "T1098", r#"{"event_id":4724}"#, ""),
    ("w-acct-enable", "启用用户账户", "windows", "", "persistence", "中危", "T1098", r#"{"event_id":4722}"#, ""),
    ("w-acct-delete", "删除用户账户", "windows", "", "defense-evasion", "中危", "T1531", r#"{"event_id":4726}"#, ""),
    ("w-net-logon", "网络/远程登录成功", "windows", "", "initial-access", "中危", "T1021", r#"{"event_id":4624}"#, ""),
    ("w-special-logon", "特殊权限登录（4672）", "windows", "", "privilege-escalation", "中危", "T1134", r#"{"event_id":4672}"#, ""),
    ("w-rdp", "RDP 远程连接", "windows", "T1", "initial-access", "中危", "T1021.001", r#"{"text_regex":"(?i)rdp|终端服务|terminalservices|1149"}"#, "RDP 相关事件文本"),
    ("w-hidden-acct", "隐藏/克隆账户痕迹", "windows", "", "persistence", "严重", "T1136", r#"{"text_regex":"隐藏账户|克隆账户"}"#, ""),
    ("w-wmi-subscription", "WMI 永久事件订阅（无文件持久化）", "windows", "", "persistence", "高危", "T1546.003", r#"{"text_regex":"(?i)WMI\\s*订阅|__CommandLineEventConsumer|__ActiveScriptEventConsumer|__EventFilter"}"#, "采集器检出的 WMI 永久事件订阅持久化痕迹"),
    ("w-mssql-danger", "MSSQL 高危语句（xp_cmdshell/sp_oacreate/clr）", "windows", "T2", "execution", "严重", "T1059", r#"{"text_regex":"(?i)xp_cmdshell|sp_oacreate|sp_addextendedproc|openrowset|alter\\s+assembly"}"#, "配合 provider=MSSQL 行消费（T2 定性证据）"),
    // ---- Windows 补充高价值事件（P1-3，2026-11-13）：审计策略/日志清除/特权组/计划任务/显式凭据/Kerberos/DCSync/共享/Defender ----
    ("w-audit-policy-change", "审计策略被篡改（4719/4907）", "windows", "", "defense-evasion", "高危", "T1562.002", r#"{"text_regex":"(?i)审计策略.*(更改|变更)|EventID\\s+(4719|4907)|audit policy.*chang"}"#, ""),
    ("w-log-cleared-sys", "系统日志被清除（104/1100）", "windows", "", "defense-evasion", "高危", "T1070.001", r#"{"text_regex":"(?i)EventID\\s+(104|1100)|日志文件被清除|event log.*cleared"}"#, ""),
    ("w-admin-group-add", "加入特权组（4728/4732/4756）", "windows", "", "privilege-escalation", "高危", "T1098", r#"{"text_regex":"(?i)EventID\\s+(4728|4732|4756)|added to.*(admin|security-enabled)|加入安全组"}"#, ""),
    ("w-sched-task", "计划任务创建/更新（4698/4702）", "windows", "", "persistence", "高危", "T1053.005", r#"{"text_regex":"(?i)EventID\\s+(4698|4702)|scheduled task.*(creat|updat)"}"#, ""),
    ("w-explicit-creds", "显式凭据登录（4648，横向佐证）", "windows", "", "lateral-movement", "中危", "T1078", r#"{"text_regex":"(?i)EventID\\s+4648|explicit credential"}"#, ""),
    ("w-kerberoasting", "Kerberos 服务票据异常（4769 RC4，疑 Kerberoasting）", "windows", "", "credential-access", "高危", "T1558.003", r#"{"text_regex":"(?i)EventID\\s+4769.*0x17|kerberoast"}"#, ""),
    ("w-asrep-roast", "Kerberos 预认证异常（4768/4771，疑 AS-REP Roasting）", "windows", "", "credential-access", "中危", "T1558.004", r#"{"text_regex":"(?i)EventID\\s+(4768|4771).*(0x12|0x18)|as-rep"}"#, ""),
    ("w-dcsync", "DCSync 目录复制（4662 DS-Replication）", "windows", "", "credential-access", "严重", "T1003.006", r#"{"text_regex":"(?i)EventID\\s+4662.*(1131f6a|replicat)|dcsync"}"#, ""),
    ("w-share-access", "敏感共享访问（5140/5145，疑横向）", "windows", "T3", "lateral-movement", "中危", "T1021.002", r#"{"text_regex":"(?i)EventID\\s+(5140|5145)|\\\\.*\\\\(ADMIN|IPC|C)\\$"}"#, ""),
    ("w-defender-threat", "Windows Defender 检出/移除威胁（5001/5007/1116/1117）", "windows", "", "defense-evasion", "高危", "T1562.001", r#"{"text_regex":"(?i)EventID\\s+(1116|1117|5001|5007)|defender.*(detect|threat|disabl)"}"#, ""),
    // ---- Sysmon（provider 分派，summary 带 [Sysmon] 前缀；event_id=0 文本锚定避免与 Security 撞号）----
    ("sysmon-net-suspicious", "Sysmon 可疑外联（EventID 3，解释器/临时目录进程联网）", "windows", "", "command-and-control", "高危", "T1071", r#"{"text_regex":"(?i)\\[Sysmon\\] 网络连接.*(powershell|cmd\\.exe|rundll32|regsvr32|mshta|wscript|cscript|\\\\temp\\\\|\\\\tmp\\\\|/tmp/|certutil)"}"#, ""),
    ("sysmon-inject", "Sysmon 进程注入/凭据访问（EventID 8 远程线程 / 10 访问 lsass）", "windows", "", "defense-evasion", "严重", "T1055", r#"{"text_regex":"(?i)\\[Sysmon\\] (远程线程注入|进程访问.*lsass\\.exe)"}"#, ""),
    ("sysmon-proc-lolbin", "Sysmon LOLBin/可疑进程创建（EventID 1）", "windows", "", "execution", "高危", "T1059", r#"{"text_regex":"(?i)\\[Sysmon\\] 进程创建.*(certutil|bitsadmin|mshta|regsvr32\\s|rundll32.*javascript|wmic\\s+process|-encodedcommand|frombase64|downloadstring|/c\\s+echo)"}"#, ""),
    ("sysmon-dns-suspicious", "Sysmon DNS 查询可疑域（EventID 22 dnslog/动态域）", "windows", "", "command-and-control", "中危", "T1071.004", r#"{"text_regex":"(?i)\\[Sysmon\\] DNS 查询.*(dnslog|ceye\\.io|interact\\.sh|burpcollaborator|ngrok|\\.top\\b|\\.xyz\\b)"}"#, ""),
    ("sysmon-reg-persist", "Sysmon 注册表持久化（EventID 13 Run 键/服务）", "windows", "", "persistence", "高危", "T1547.001", r#"{"text_regex":"(?i)\\[Sysmon\\] 注册表.*(\\\\CurrentVersion\\\\Run|\\\\Services\\\\.*\\\\ImagePath|UserInit|\\\\Winlogon\\\\Shell)"}"#, ""),
    // ---- Linux ----
    ("l-webshell", "Webshell 检出", "linux", "L2", "execution", "严重", "T1505.003", r#"{"source":"LinuxFilesinfo","text_regex":"(?i)webshell[^\\n]{0,120}\\.(?:php|jsp|jspx|asp|aspx|asa|cer|ashx)\\b|(?:^|/)(?:cmd|shell|hack|door|backdoor|godzilla|behinder|chopper|c99|r57|b374k|antsword|ice_scorpion|wsoupload)[-_a-z0-9]*\\.(?:php|jsp|jspx|asp|aspx|asa|cer|ashx)"}"#, "采集器 Webshell 标记或可疑脚本文件名（批次3：webshell 词需伴随脚本扩展名，apport crash.class 等误报收紧；ATT&CK 修正 T1500→T1505.003）"),
    ("l-ssh-fail", "SSH 登录失败（爆破/口令猜测）", "linux", "L1", "initial-access", "高危", "T1110", r#"{"source":"UserLoginInfo","text_regex":"(?i)failed|invalid|失败"}"#, ""),
    ("l-ssh-ok", "SSH 登录成功", "linux", "L1", "initial-access", "中危", "T1021.004", r#"{"source":"UserLoginInfo","text_regex":"(?i)accepted|成功"}"#, ""),
    ("l-sudo", "sudo/su 提权", "linux", "", "privilege-escalation", "中危", "T1548", r#"{"source":"UserLoginInfo","text_regex":"(?i)sudo|su\\b"}"#, ""),
    ("l-authkey", "授权公钥异常（多公钥并存，可能的持久化后门）", "linux", "L3", "persistence", "高危", "T1098.004", r#"{"source":"authorized_keysFileInfo","text_regex":"(?s)ssh-[a-z0-9-]+[^\\n]{0,900}\\n[^\\n]{0,80}ssh-[a-z0-9-]+"}"#, "EVD-01：多公钥并存才命中，单公钥不误报"),
    ("l-cron-susp", "可疑计划任务（下载/反弹/解释器执行）", "linux", "L3", "persistence", "高危", "T1053.003", r#"{"source":"CronJobsInfo","text_regex":"(?i)(curl|wget|bash|sh\\s|nc\\s|ncat|python|perl)\\s"}"#, ""),
    ("l-service-susp", "可疑 systemd 单元（指向临时目录/下载执行）", "linux", "L3", "persistence", "高危", "T1543.002", r#"{"source":"StartUpInfo","text_regex":"(?i)/tmp/|/dev/shm|curl|wget|bash -c"}"#, ""),
    ("l-tmp-elf", "临时/敏感目录下的 ELF 可执行文件", "linux", "", "execution", "高危", "T1105", r#"{"source":"LinuxFilesinfo","text_regex":"(?i)(/tmp/|/dev/shm)[^\\n]{0,80}\\bELF\\b|\\bELF\\b[^\\n]{0,80}(/tmp/|/dev/shm)"}"#, "EVD-01：需 ELF 二进制判据，临时目录运维脚本/普通文件不误报"),
    ("l-acct-audit", "账户安全文件近期变更（passwd/shadow/sudoers）", "linux", "L3", "persistence", "中危", "T1098", r#"{"source":"AccountAudit","text_regex":"关键文件近期变更[\\s\\S]{0,400}/etc/(?:passwd|shadow|sudoers)"}"#, "EVD-01：仅 /etc 安全文件近期变更命中"),
    ("l-ldpreload", "LD_PRELOAD 劫持（ld.so.preload 非空）", "linux", "L3", "persistence", "严重", "T1574.006", r#"{"source":"LnPersist","text_regex":"(?i)ld\\.so\\.preload"}"#, "L1 线：ld.so.preload 出现即可疑"),
    ("l-rc-backdoor", "rc 文件后门（base64/下载管道/反弹）", "linux", "L3", "persistence", "高危", "T1059", r#"{"source":"LnPersist","text_regex":"(?i)base64[^|]{0,40}(\\| *(ba)?sh|-d )|(curl|wget)[^|]{0,80}\\|(ba)?sh|nc -e|/dev/tcp"}"#, "rc 文件内嵌解码执行/下载管道"),
    ("l-sudoers-nopasswd", "sudoers NOPASSWD 提权配置", "linux", "L3", "privilege-escalation", "中危", "T1548.003", r#"{"source":"LnPersist","text_regex":"(?i)nopasswd"}"#, ""),
    ("l-sshconfig-proxy", "ssh config 代理/跳板配置（ProxyCommand）", "linux", "", "command-and-control", "中危", "T1090", r#"{"source":"LnPersist","text_regex":"(?i)proxycommand"}"#, ""),
    ("l-cap-danger", "capabilities 危险能力（cap_setuid 等）", "linux", "", "privilege-escalation", "高危", "T1068", r#"{"source":"LnPersist","text_regex":"(?i)cap_setuid|cap_dac_read_search"}"#, ""),
    ("l-empty-password", "空口令账户（可直接登录）", "linux", "", "initial-access", "严重", "T1078", r#"{"source":"LnPersist","text_regex":"empty_password"}"#, ""),
    ("l-ptrace-off", "ptrace_scope 减弱（注入对抗提示）", "linux", "", "defense-evasion", "低危", "T1574", r#"{"source":"LnPersist","text_regex":"(?i)ptrace_scope"}"#, ""),
    ("l-hidden-proc", "隐藏进程差集（ps/top 枚举与 /proc 不一致）", "linux", "", "defense-evasion", "严重", "T1014", r#"{"source":"LnPersist","text_regex":"hidden_proc"}"#, "readdir 与 ps 差集/直接探测双向检出"),
    ("l-exe-deleted", "进程映像已删除（运行中恶意程序自删）", "linux", "", "defense-evasion", "高危", "T1070.004", r#"{"source":"ProcessesInfo","text_regex":"\\(deleted\\)"}"#, ""),
    ("l-tunnel", "隧道/内网穿透特征（ssh 转发/穿透工具）", "linux", "", "command-and-control", "高危", "T1090", r#"{"source":"*","text_regex":"\\bssh\\b[^|]{0,80}\\s-[A-Z]*[DLR][A-Z]*(\\s|$|\\d)|(?i:\\b(frpc|frps|earthworm|regeorg|suo5|chisel|gost)\\b|\\bnps\\b)"}"#, "ssh -D/-L/-R 转发与常见穿透工具（矿池见 l-mining-pool）"),
    ("l-iptables-redirect", "iptables 端口复用/流量劫持规则（REDIRECT/DNAT）", "linux", "", "command-and-control", "高危", "T1090", r#"{"source":"LnPersist","text_regex":"(?i)-j\\s+(REDIRECT|DNAT)"}"#, "同端口异协议复用是典型后门手法"),
    ("l-hosts-block", "hosts 屏蔽安全厂商域名（致盲杀软升级）", "linux", "", "defense-evasion", "中危", "T1562.001", r#"{"source":"LnPersist","text_regex":"(?i)(127\\.0\\.0\\.1|0\\.0\\.0\\.0)\\s+\\S*(microsoft|windowsupdate|kaspersky|mcafee|symantec|eset|nod32|avira|huorong|qihoo|360|kingsoft|rising|antivirus|avast|avg)\\S*"}"#, "亦常见于隐私屏蔽场景，需人工甄别"),
    ("l-hist-susp", "命令历史中的下载/加执行痕迹", "linux", "", "execution", "中危", "T1204", r#"{"source":"CommandHistory","text_regex":"(?i)(curl|wget|chmod\\s+\\+x|nc\\s+-e|bash.*http)"}"#, ""),
    // 批次3（2026-11-13）：Linux 凭据访问 / 日志清除 / 出站横向 / 反弹 shell
    ("l-cred-access", "凭据窃取（读 shadow/密钥/mimipenguin）", "linux", "", "credential-access", "高危", "T1003.008", r#"{"source":"CommandHistory","text_regex":"(?i)(cat|cp|less|vi|nano|strings)\\s+[^\\n]{0,40}/etc/shadow|mimipenguin|\\bunshadow\\b|\\bjohn\\b|hashcat|/\\.ssh/id_(rsa|ed25519|dsa)\\b|gcore\\s"}"#, ""),
    ("l-log-clear", "日志/历史清除（反取证）", "linux", "", "defense-evasion", "高危", "T1070", r#"{"source":"CommandHistory","text_regex":"(?i)history\\s+-c|unset\\s+histfile|export\\s+histfile=/dev/null|rm\\s+[^\\n]{0,40}\\.bash_history|>\\s*/var/log/(secure|auth\\.log|wtmp|btmp|messages)|truncate\\s+-s\\s*0\\s+/var/log|shred\\s"}"#, ""),
    ("l-outbound-lateral", "出站横向移动（ssh/scp 外连其他主机）", "linux", "", "lateral-movement", "中危", "T1021.004", r#"{"source":"CommandHistory","text_regex":"(?i)\\bssh\\s+[a-z0-9._-]+@|\\bscp\\s+[^\\n]{0,60}@|\\bsshpass\\s+-p"}"#, ""),
    ("l-reverse-shell", "反弹 shell 命令痕迹", "linux", "", "execution", "严重", "T1059.004", r#"{"source":"CommandHistory","text_regex":"(?i)bash\\s+-i\\s+>&\\s*/dev/tcp/|/dev/tcp/[0-9]|nc\\s+[^\\n]{0,30}-e\\s+/bin/(ba)?sh|python[0-9]?\\s+-c\\s+[^\\n]{0,80}(socket|pty\\.spawn)|mkfifo\\s[^\\n]{0,40}\\|\\s*(ba)?sh"}"#, ""),
    // ---- 中间件 ----
    ("m-scanner-ua", "扫描器/攻击工具 UA", "middleware", "T4", "initial-access", "严重", "T1190", r#"{"text_regex":"(?i)sqlmap|nmap|nessus|havij|acunetix|dirbuster|gobuster|nikto|masscan|zgrab|w3af|netsparker|wpscan|openvas|burpsuite|xray|goby|nuclei"}"#, ""),
    ("m-sqli", "SQL 注入特征 URI", "middleware", "T4", "initial-access", "严重", "T1190", r#"{"text_regex":"(?i)union.{0,20}select|select.{0,20}from.{0,20}information_schema|sleep\\(\\d|benchmark\\(|or\\s+1=1|'--|;\\s*drop\\s+table"}"#, ""),
    ("m-traversal", "路径穿越特征 URI", "middleware", "T4", "initial-access", "高危", "T1083", r#"{"text_regex":"(\\.\\./){2,}|%2e%2e%2f|/etc/passwd|boot\\.ini|win\\.ini"}"#, ""),
    ("m-webshell-path", "疑似 Webshell 路径", "middleware", "T4", "initial-access", "严重", "T1505.003", r#"{"text_regex":"(?i)[/\\\\](cmd|shell|hack|webshell|hackshell|c99|r57|b374k|cmd8|111|90sec|tool)\\.(aspx?|jsp|php)\\b|(?i)\\b(1|cmd|shell)\\.aspx\\b"}"#, ""),
    ("m-rce-probe", "RCE/命令执行探测 URI", "middleware", "T4", "initial-access", "高危", "T1190", r#"{"text_regex":"(?i)(cmd|command|exec)=.*(whoami|id|uname|net%20user|ipconfig)|\\beval\\(|assert\\(|system\\("}"#, ""),
    ("m-file-upload", "敏感文件上传/写入", "middleware", "T4", "initial-access", "高危", "T1105", r#"{"text_regex":"(?i)\\.(jsp|aspx|ashx|war)\\b.*(upload|uploadfile|filemanager|kindeditor|ueditor)"}"#, ""),
    ("m-probe-path", "敏感路径探测", "middleware", "T4", "initial-access", "中危", "T1083", r#"{"text_regex":"(?i)/(\\.git|\\.svn|\\.env|phpinfo|actuator|druid|console)/?|backup\\.(sql|zip|rar)|\\.(bak|old)\\b"}"#, ""),
    ("m-memshell-inject-uri", "内存马注入器访问特征", "middleware", "T4", "persistence", "严重", "T1505.003", r#"{"text_regex":"(?i)[/\\\\](inject|memshell|memoryshell|regfilter|addservlet|injectfilter|loadclass)\\.(jsp|jspx|war)\\b"}"#, "D4：注入器 URI 特征（访问注入器是内存马落地的直接痕迹）"),
    // 批次3（2026-11-13）：Java/框架 Nday 利用特征
    ("m-log4shell", "Log4Shell JNDI 注入（CVE-2021-44228）", "middleware", "T4", "initial-access", "严重", "T1190", r#"{"text_regex":"(?i)\\$\\{jndi:(ldap|ldaps|rmi|dns|iiop|nis|corba)|\\$\\{(lower|upper|env|sys|java):|\\$\\{::-j"}"#, ""),
    ("m-ognl-struts", "OGNL/Struts2 表达式注入", "middleware", "T4", "initial-access", "严重", "T1190", r#"{"text_regex":"(?i)%\\{.*ognl|\\(#.*(context|_memberaccess|processbuilder)|multipart/form-data.*%\\{|redirect:\\$\\{|action:\\$\\{"}"#, ""),
    ("m-shiro", "Shiro rememberMe 反序列化探测", "middleware", "T4", "initial-access", "高危", "T1190", r#"{"text_regex":"(?i)rememberme=|shiro"}"#, ""),
    ("m-fastjson", "Fastjson/Jackson 反序列化（@type/autotype）", "middleware", "T4", "initial-access", "严重", "T1190", r#"{"text_regex":"(?i)@type.{0,40}(rmi|ldap|jndi|jdbcrowset|templatesimpl|bcel)|[\"']@type[\"']\\s*:"}"#, ""),
    ("m-spring", "Spring 利用（classLoader/SpEL/Cloud Function）", "middleware", "T4", "initial-access", "严重", "T1190", r#"{"text_regex":"(?i)class\\.module\\.classloader|spring\\.cloud\\.function\\.routing-expression|T\\(java\\.lang\\.runtime\\)|#\\{.*t\\(java"}"#, ""),
    ("m-xxe", "XXE 外部实体注入探测", "middleware", "T4", "initial-access", "高危", "T1190", r#"{"text_regex":"(?i)<!doctype.{0,60}<!entity|<!entity.{0,40}system|file:///etc/|php://filter"}"#, ""),
    ("m-ssrf-metadata", "SSRF 云元数据/内网探测", "middleware", "T4", "initial-access", "高危", "T1190", r#"{"text_regex":"(?i)169\\.254\\.169\\.254|/latest/meta-data/|metadata\\.google|100\\.100\\.100\\.200|/computeMetadata/|dict://|gopher://"}"#, ""),
    // ---- MXAT 知识库规则（docs/攻击类型溯源功能规划.md §2，措辞自研）----
    ("w-rat-tool", "远控服务进程痕迹", "windows", "", "command-and-control", "高危", "T1219", r#"{"text_regex":"(?i)todesk|teamviewer|anydesk|sunlogin|gotohttp|rustdesk|向日葵"}"#, "常见商业远控，需人工甄别是否授权运维"),
    ("w-edr-blind", "EDR 致盲/强杀驱动痕迹", "windows", "", "defense-evasion", "严重", "T1562.001", r#"{"text_regex":"(?i)procesxp152\\.sys|ptcore64\\.sys|ksapi\\.sys|winkbj\\.sys|pchunter"}"#, "借助管理类驱动摘除安全进程/隐藏文件"),
    ("w-proxy-tunnel", "代理穿透/内网隧道工具", "windows", "", "command-and-control", "高危", "T1090", r#"{"text_regex":"(?i)\\bfrpc?\\b|\\bnps\\b|earthworm|regeorg|suo5|\\biox\\b|\\bew\\.exe"}"#, "frp/nps/reGeorg 等内网穿透"),
    ("w-ransom-malware", "勒索母体/家族名命中", "windows", "T5", "impact", "严重", "T1486", r#"{"text_regex":"(?i)mkp_visual|svchost\\.com|lb3\\.exe|lockbit|phobos|makop|devos|8lock|wannaren|blackcat"}"#, ""),
    ("w-vss-delete", "删除卷影/恢复选项（勒索前兆）", "windows", "T5", "impact", "严重", "T1490", r#"{"text_regex":"(?i)vssadmin.*delete.*shadows|shadowcopy.*delete|recoveryenabled\\s+no"}"#, ""),
    ("w-dnslog", "dnslog 平台回连域名", "windows", "", "exfiltration", "高危", "T1041", r#"{"text_regex":"(?i)ceye\\.io|dnslog\\.(cn|com)|oastify\\.com|oast\\.pro|1433\\.eu\\.org|burpcollaborator\\.net|requestbin\\.net"}"#, "盲注/命令回传验证平台"),
    ("w-psexec-lateral", "PsExec 横向特征（随机名服务/系统目录落地）", "windows", "T3", "lateral-movement", "高危", "T1021.002", r#"{"text_regex":"(?i)(%systemroot%|c:\\\\windows)\\\\[a-z0-9]{8}\\.exe|psexesvc"}"#, "四位服务名+%systemroot% 八位随机 exe 特征"),
    ("w-smbexec-lateral", "SMBexec 横向特征", "windows", "T3", "lateral-movement", "高危", "T1021.002", r#"{"text_regex":"(?i)c:\\\\temp\\\\execute\\.bat|__output\\.txt|smbexec"}"#, ""),
    ("w-share-scan", "共享/内网扫描工具痕迹", "windows", "", "discovery", "中危", "T1046", r#"{"text_regex":"(?i)ns-v2\\.exe|advanced[_ ]ip[_ ]scanner|lansee|netsess\\.exe|nmap\\.exe"}"#, ""),
    ("l-dnslog", "dnslog 平台回连域名", "linux", "", "exfiltration", "高危", "T1041", r#"{"source":"*","text_regex":"(?i)ceye\\.io|dnslog\\.(cn|com)|oastify\\.com|oast\\.pro|1433\\.eu\\.org"}"#, "任意来源文本命中"),
    ("l-mining-pool", "矿池/挖矿外联特征", "linux", "L4", "impact", "高危", "T1496", r#"{"source":"*","text_regex":"(?i)stratum\\+tcp|xmr\\.|monero|pool\\..*:(3333|14444|45700)|minerd|xmr-stak"}"#, ""),
    ("m-dnslog", "dnslog 平台域名出现在请求中", "middleware", "", "exfiltration", "高危", "T1041", r#"{"text_regex":"(?i)ceye\\.io|dnslog\\.(cn|com)|oastify\\.com|oast\\.pro|1433\\.eu\\.org"}"#, ""),
    // ---- 数据库（M16：工厂模块，新数据库源共用该族文本规则）----
    ("d-scanner-program", "数据库扫描/爆破客户端特征", "database", "", "discovery", "严重", "T1046", r#"{"text_regex":"(?i)fscan|zgrab|masscan|nmap|hydra|medusa|sqlmap"}"#, "PROGRAM/事件文本命中"),
    ("d-java-backdoor", "数据库内 Java 后门特征（JAVA SOURCE/命令执行）", "database", "", "persistence", "严重", "T1500", r#"{"text_regex":"(?i)runtime\\.getruntime\\(\\)\\.exec|as\\s+language\\s+java\\s+name|create\\s+or\\s+replace\\s+(and\\s+compile\\s+)?java"}"#, "库内 Java 对象后门（挖矿/后门保存于库内的典型痕迹）"),
    ("d-shell-program", "监听连接来自命令行程序（异常客户端）", "database", "", "execution", "高危", "T1059", r#"{"text_regex":"(?i)\\b(cmd\\.exe|powershell(\\.exe)?|/bin/(ba)?sh|python[23]?)\\b"}"#, "含 python 脚本客户端"),
    ("d-scheduler-cmd", "调度任务执行系统命令（外联/反弹）", "database", "", "execution", "高危", "T1053", r#"{"text_regex":"(?i)(dbms_scheduler|dbms_job).*?(curl|wget|base64|nc\\s+-e|/dev/tcp)|(curl|wget|base64|nc\\s+-e).*?(dbms_scheduler|dbms_job)"}"#, ""),
    ("d-utl-danger", "危险 PL/SQL 包调用（UTL_FILE/DBMS_JAVA 等）", "database", "", "execution", "高危", "T1059", r#"{"text_regex":"(?i)\\bdbms_java\\b|\\butl_file\\b|\\bextproc\\b"}"#, ""),
    ("d-audit-off", "审计关闭迹象", "database", "", "defense-evasion", "中危", "T1562.002", r#"{"text_regex":"(?i)audit_trail\\s*=\\s*(none|false|os, false)|no\\s+audit\\s+(trail|option)"}"#, ""),
    // ---- D1 数据库攻击演练新增（MySQL general/error、PG、Redis AOF 事件文本命中）----
    ("d-db-brute", "数据库弱口令爆破（认证失败）", "database", "", "credential-access", "高危", "T1110", r#"{"text_regex":"(?i)access denied for user|password authentication failed|ora-01017"}"#, "MySQL general/error、PG FATAL、Oracle alert 失败行"),
    ("d-sqli-statement", "SQL 注入语句特征", "database", "", "initial-access", "严重", "T1190", r#"{"text_regex":"(?i)union\\s+select|information_schema|into\\s+outfile|load_file\\s*\\(|sleep\\s*\\(\\s*\\d|benchmark\\s*\\("}"#, "general.log/PG statement 事件原文命中"),
    ("d-db-backdoor-account", "建后门账号/授权提权语句", "database", "", "persistence", "严重", "T1136", r#"{"text_regex":"(?i)create\\s+user\\s+\\S|grant\\s+[^;]{0,120}(all|dba)"}"#, "CREATE USER / GRANT ALL / DBA"),
    ("d-pg-copy-program", "PG COPY TO PROGRAM / 敏感文件读取（命令执行）", "database", "", "execution", "严重", "T1059", r#"{"text_regex":"(?i)copy\\s*\\(.*to\\s+program|pg_read_file|pg_ls_dir|lo_import"}"#, ""),
    ("d-redis-rce-config", "Redis CONFIG SET dir/dbfilename（写文件利用链）", "database", "", "execution", "严重", "T1105", r#"{"text_regex":"(?i)config\\s+set\\s+(dir|dbfilename)"}"#, "AOF 不记 CONFIG——命中来自 MONITOR 记录/取证文本"),
    ("d-redis-flush", "Redis 全库清空（破坏/清痕）", "database", "", "impact", "中危", "T1485", r#"{"text_regex":"(?i)\\bflushall\\b|\\bflushdb\\b"}"#, ""),
    // ---- M19 数据库族扩展（MongoDB / vsftpd / postfix 事件文本命中）----
    ("d-mongo-brute", "MongoDB 认证失败（爆破）", "database", "", "credential-access", "高危", "T1110", r#"{"text_regex":"(?i)failed\\s+to\\s+authenticate|authentication\\s+failed"}"#, "mongod.log 7.x 5286307「Failed to authenticate」/旧版 54901-3 + 企业 audit errMsg"),
    ("d-mongo-backdoor-account", "MongoDB 建后门账号（createUser）", "database", "", "persistence", "严重", "T1136", r#"{"text_regex":"(?i)\"atype\"\\s*:\\s*\"createuser\"|\"command\"\\s*:\\s*\\{\\s*\"createuser\""}"#, "mongod.log 全量命令口径/企业 audit"),
    ("d-mongo-dropdb", "MongoDB 删库（dropDatabase 清痕/破坏）", "database", "", "impact", "中危", "T1485", r#"{"text_regex":"(?i)\"atype\"\\s*:\\s*\"dropdatabase\"|\"command\"\\s*:\\s*\\{\\s*\"dropdatabase\"|\"msg\"\\s*:\\s*\"dropdatabase\""}"#, ""),
    ("d-ftp-brute", "FTP 登录失败（爆破）", "database", "", "credential-access", "高危", "T1110", r#"{"text_regex":"(?i)fail\\s+login:\\s*client"}"#, "vsftpd FAIL LOGIN 行"),
    ("d-ftp-upload", "FTP 文件上传落地", "database", "", "execution", "中危", "T1105", r#"{"text_regex":"(?i)ok\\s+upload:\\s*client"}"#, "vsftpd OK UPLOAD 行（落地文件名在行内）"),
    ("d-smtp-brute", "SMTP SASL 认证失败（爆破）", "database", "", "credential-access", "高危", "T1110", r#"{"text_regex":"(?i)sasl\\s+\\w+\\s+authentication\\s+failed"}"#, "postfix mail.log warning 行"),
    ("d-smtp-relay-reject", "SMTP 中继滥用被拒", "database", "", "initial-access", "中危", "T1190", r#"{"text_regex":"(?i)noqueue:\\s*reject"}"#, "postfix NOQUEUE reject（多为扫描/滥用试探）"),
    // ---- Q6 主机取证族（plaso 时间线）----
    ("f-ransom-file", "勒索文件/勒索信落地痕迹", "forensics", "T5", "impact", "严重", "T1486", r#"{"text_regex":"(?i)how_to_decrypt|readme_for_decrypt|ransom|\\.locked|\\.encrypted|lockbit|phobos|makop|wannaren|勒索"}"#, "T5 定性证据（主机侧勒索落地）"),
    ("f-exec-suspicious-path", "可疑路径执行痕迹（Prefetch/缓存）", "forensics", "", "execution", "高危", "T1059", r#"{"text_regex":"(?i)(prefetch|syscache|shimcache).{0,160}(temp|public|appdata|programdata)"}"#, "临时/公共目录执行痕迹"),
    ("f-persist-registry", "持久化注册表写入（Run/Startup）", "forensics", "", "persistence", "高危", "T1547.001", r#"{"text_regex":"(?i)\\b(run|runonce|startup|winlogon)\\b.{0,120}\\.(exe|dll|bat|ps1|vbs|hta)"}"#, "注册表自启动持久化"),
    // ---- E1 组合谓词示范（阈值/序列；引用既有单事件规则 by name，attack_type 指向既有定性则加分）----
    ("w-logon-brute-flood", "登录失败洪峰（滑窗阈值）", "windows", "T1", "initial-access", "高危", "T1110", r#"{"threshold":{"ref":"w-logon-fail","count":50,"window_min":30,"group_by":"ip"}}"#, "30 分钟内同 IP 失败≥50 次"),
    ("w-fail-then-logon", "失败后成功登录（序列）", "windows", "T1", "initial-access", "高危", "T1078", r#"{"sequence":[{"ref":"w-logon-fail"},{"ref":"w-net-logon"}],"within_min":120,"same_subject":true}"#, "同 IP 先失败后成功（弱口令命中可能）"),
    ("l-ssh-fail-then-ok", "SSH 先失败后成功（序列）", "linux", "L1", "initial-access", "高危", "T1078", r#"{"sequence":[{"ref":"l-ssh-fail"},{"ref":"l-ssh-ok"}],"within_min":120,"same_subject":true}"#, "同 IP SSH 先失败后成功"),
    ("l-ssh-brute-flood", "SSH 失败洪峰（滑窗阈值）", "linux", "L1", "initial-access", "高危", "T1110", r#"{"threshold":{"ref":"l-ssh-fail","count":50,"window_min":30,"group_by":"ip"}}"#, "30 分钟内同 IP SSH 失败≥50 次"),
    ("m-upload-then-webshell", "上传后 Webshell 访问（序列）", "middleware", "T4", "initial-access", "严重", "T1505.003", r#"{"sequence":[{"ref":"m-file-upload"},{"ref":"m-webshell-path"}],"within_min":1440,"same_subject":true}"#, "同 IP 上传敏感文件后访问 Webshell 路径"),
    ("mw-shell-then-memshell", "Webshell 使用后部署内存马（隐蔽化升级）", "middleware", "", "persistence", "严重", "T1505.003", r#"{"sequence":[{"ref":"m-webshell-path"},{"ref":"m-memshell-inject-uri"}],"within_min":1440,"same_subject":true}"#, "同主体先访问 Webshell 再访问注入器（演练实测时序：上传→使用→注入内存马→清痕）"),
    // ---- E8 EDR 行为族（合成行为行：外联行/进程创建行/伪装标志行）----
    ("e-appdata-c2ip", "用户可写目录进程外网外联（伪装落地马 C2 心跳）", "edr", "", "command-and-control", "高危", "T1071", r#"{"text_regex":"(?i)外联 .{0,160}(?:\\\\appdata\\\\|/appdata/|\\\\users\\\\public|\\\\temp\\\\|\\\\programdata\\\\|\\\\downloads\\\\)"}"#, "实跑校准：国产软件常态 AppData 装机致命中面大（企业微信/WPS 等），降为高危线索型，由研判层结合目标 IP/签名复核"),
    ("e-task-appdata", "计划任务宿主拉起用户可写目录程序", "edr", "", "persistence", "高危", "T1053.005", r#"{"text_regex":"(?i)创建 .{0,200}(?:\\\\appdata\\\\|/appdata/|\\\\users\\\\public|\\\\temp\\\\|\\\\programdata\\\\|\\\\downloads\\\\).{0,80}\\[计划任务宿主\\]"}"#, "processes_create 父链 svchost(-s Schedule) + 子进程用户目录；噪声较高：正常软件的计划任务拉起同样命中，需结合签名/路径/威胁情报复核"),
    ("e-masquerade-flag", "EDR 隐藏文件标志进程（file_hide 非零）", "edr", "", "defense-evasion", "高危", "T1564.002", r#"{"text_regex":"(?i)file_hide_flag=[1-9]"}"#, "实跑校准：icon_spoof_flag=12 真机近全量（3487 中 3148）无判别力已移除，仅保留语义明确的 file_hide；缺列批次自然不触发"),
];

/// 种子规则的 (name, severity)：detect_rules 的防漂移单测拿它比对内置兜底表。
/// 同一份数据源，不额外维护第二张「名字→严重度」映射；DB 可用时以本表为准，
/// 兜底表漂移会让降级/收紧在「库不可用」异常路径上静默失效。
#[cfg(test)] // 仅测试用于「种子 ↔ 内置兜底表」严重度防漂移比对
pub(crate) fn seed_severities() -> Vec<(&'static str, &'static str)> {
    SEED_RULES.iter().map(|r| (r.0, r.5)).collect()
}

fn seed(conn: &Connection) -> rusqlite::Result<()> {
    let now = chrono::Local::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let tx = conn.unchecked_transaction()?;
    for (name, title, module, atype, kchain, sev, mitre, matcher, desc) in SEED_RULES {
        tx.execute(
            "INSERT OR IGNORE INTO trace_rule
             (name, title, module, attack_type, kill_chain, severity, mitre, matcher, description, enabled, is_system, created_at, updated_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,1,1,?10,?10)",
            rusqlite::params![name, title, module, atype, kchain, sev, mitre, matcher, desc, now],
        )?;
    }
    // EVD-01 存量迁移：INSERT OR IGNORE 不会更新既有库的旧种子行——三条「(?s)^ 全量关注」正则
    // 曾使任何 Linux 批次都定性 L2/L3。仅当存量行仍是旧种子原文（用户未自定义过）时按名覆盖；
    // 用户改过的行不动。
    for (name, title, old_matcher, new_matcher, new_desc) in [
        ("l-webshell", "Webshell 检出",
         r#"{"source":"LinuxFilesinfo","text_regex":"(?s)^"}"#,
         r#"{"source":"LinuxFilesinfo","text_regex":"(?i)webshell[^\\n]{0,120}\\.(?:php|jsp|jspx|asp|aspx|asa|cer|ashx)\\b|(?:^|/)(?:cmd|shell|hack|door|backdoor|godzilla|behinder|chopper|c99|r57|b374k|antsword|ice_scorpion|wsoupload)[-_a-z0-9]*\\.(?:php|jsp|jspx|asp|aspx|asa|cer|ashx)"}"#,
         "采集器 Webshell 标记或可疑脚本文件名（批次3：webshell 词需伴随脚本扩展名收紧误报）"),
        // 批次3（2026-11-13）：从 EVD-01 中间形态（裸 webshell 词命中）再收紧为「webshell 词 + 脚本扩展名」——
        // apport crash.class 等含 Webshell 标记但非脚本的文件不再误报 L2
        ("l-webshell", "Webshell 检出",
         r#"{"source":"LinuxFilesinfo","text_regex":"(?i)webshell|(?:^|/)(?:cmd|shell|hack|door|backdoor|godzilla|behinder|chopper|c99|r57|b374k|antsword|ice_scorpion|wsoupload)[-_a-z0-9]*\\.(?:php|jsp|jspx|asp|aspx|asa|cer|ashx)"}"#,
         r#"{"source":"LinuxFilesinfo","text_regex":"(?i)webshell[^\\n]{0,120}\\.(?:php|jsp|jspx|asp|aspx|asa|cer|ashx)\\b|(?:^|/)(?:cmd|shell|hack|door|backdoor|godzilla|behinder|chopper|c99|r57|b374k|antsword|ice_scorpion|wsoupload)[-_a-z0-9]*\\.(?:php|jsp|jspx|asp|aspx|asa|cer|ashx)"}"#,
         "采集器 Webshell 标记或可疑脚本文件名（批次3：webshell 词需伴随脚本扩展名收紧误报）"),
        ("l-authkey", "授权公钥异常（多公钥并存，可能的持久化后门）",
         r#"{"source":"authorized_keysFileInfo","text_regex":"(?s)^"}"#,
         r#"{"source":"authorized_keysFileInfo","text_regex":"(?s)ssh-[a-z0-9-]+[^\\n]{0,900}\\n[^\\n]{0,80}ssh-[a-z0-9-]+"}"#,
         "EVD-01：多公钥并存才命中，单公钥不误报"),
        ("l-tmp-elf", "临时/敏感目录下的 ELF 可执行文件",
         r#"{"source":"LinuxFilesinfo","text_regex":"(?i)/tmp/|/dev/shm.*ELF"}"#,
         r#"{"source":"LinuxFilesinfo","text_regex":"(?i)(/tmp/|/dev/shm)[^\\n]{0,80}\\bELF\\b|\\bELF\\b[^\\n]{0,80}(/tmp/|/dev/shm)"}"#,
         "EVD-01：需 ELF 二进制判据，临时目录运维脚本/普通文件不误报"),
        // 上一轮修复的中间形态（脚本扩展也算可执行——真实 k8s 干净主机 /tmp 运维脚本误报 L4 高，再收紧为 ELF 判据）
        ("l-tmp-elf", "临时/敏感目录下的 ELF 可执行文件",
         r#"{"source":"LinuxFilesinfo","text_regex":"(?i)(/tmp/|/dev/shm)[^\\n]{0,150}(ELF|[r-][w-]x|\\.(?:sh|py|pl|bin|elf|exe)\\b)|(?:ELF|[r-][w-]x|\\.(?:sh|py|pl|bin|elf|exe)\\b)[^\\n]{0,150}(/tmp/|/dev/shm)"}"#,
         r#"{"source":"LinuxFilesinfo","text_regex":"(?i)(/tmp/|/dev/shm)[^\\n]{0,80}\\bELF\\b|\\bELF\\b[^\\n]{0,80}(/tmp/|/dev/shm)"}"#,
         "EVD-01：需 ELF 二进制判据，临时目录运维脚本/普通文件不误报"),
        ("l-acct-audit", "账户安全文件近期变更（passwd/shadow/sudoers）",
         r#"{"source":"AccountAudit","text_regex":"(?s)^"}"#,
         r#"{"source":"AccountAudit","text_regex":"关键文件近期变更[\\s\\S]{0,400}/etc/(?:passwd|shadow|sudoers)"}"#,
         "EVD-01：仅 /etc 安全文件近期变更命中"),
        // A-01（2026-11-13）：旧种子 matcher 里 `alter\s+assembly` 的 `\s` 是非法 JSON 转义，
        // serde_json 解析失败，leak_rule 把整条规则静默丢弃——DB 驱动模式下 T2 MSSQL 证据消失。
        // 存量库该行文本仍是旧非法原文（用户无法在 UI 保存非法 JSON，故等价于未自定义），按名覆盖。
        ("w-mssql-danger", "MSSQL 高危语句（xp_cmdshell/sp_oacreate/clr）",
         r#"{"text_regex":"(?i)xp_cmdshell|sp_oacreate|sp_addextendedproc|openrowset|alter\s+assembly"}"#,
         r#"{"text_regex":"(?i)xp_cmdshell|sp_oacreate|sp_addextendedproc|openrowset|alter\\s+assembly"}"#,
         "配合 provider=MSSQL 行消费（T2 定性证据）"),
        // A-15（2026-11-13）：扫描器 UA 清单漏 w3af/Netsparker 等，纯扫描器 UA 不在清单即隐身（实测 w3af 包规则零命中）。
        ("m-scanner-ua", "扫描器/攻击工具 UA",
         r#"{"text_regex":"(?i)sqlmap|nmap|nessus|havij|acunetix|dirbuster|gobuster|nikto|masscan|zgrab"}"#,
         r#"{"text_regex":"(?i)sqlmap|nmap|nessus|havij|acunetix|dirbuster|gobuster|nikto|masscan|zgrab|w3af|netsparker|wpscan|openvas|burpsuite|xray|goby|nuclei"}"#,
         ""),
        ("w-acct-reset", "用户账户密码重置", r#"{"event_id":0}"#, r#"{"event_id":4724}"#, "原占位死规则改为 4724；4722/4726 使用独立规则"),
        ("f-persist-registry", "持久化注册表写入（Run/Startup）",
         r#"{"text_regex":"(?i)(run|runonce|startup|winlogon).{0,120}\\.(exe|dll|bat|ps1|vbs|hta)"}"#,
         r#"{"text_regex":"(?i)\\b(run|runonce|startup|winlogon)\\b.{0,120}\\.(exe|dll|bat|ps1|vbs|hta)"}"#,
         "Run/Startup 键名须为完整词，避免 runtime/truncate 等普通路径误报"),
        // 实跑校准（2026-10-28 GBG 真机）：e-masquerade-flag 的 icon_spoof=12 近全量无判别力 → 收紧为 file_hide；
        // e-appdata-c2ip 在 AppData 常态装机下命中面过大 → 严重降高危（matcher 不变，单独条件迁移）
        ("e-masquerade-flag", "EDR 隐藏文件标志进程（file_hide 非零）",
         r#"{"text_regex":"(?i)icon_spoof_flag=[1-9]|file_hide_flag=[1-9]"}"#,
         r#"{"text_regex":"(?i)file_hide_flag=[1-9]"}"#,
         "实跑校准：icon_spoof_flag=12 真机近全量无判别力已移除，仅保留语义明确的 file_hide"),
    ] {
        let n = tx.execute(
            "UPDATE trace_rule SET title=?2, matcher=?3, description=?4, updated_at=?5
             WHERE name=?1 AND is_system=1 AND matcher=?6",
            rusqlite::params![name, title, new_matcher, new_desc, now, old_matcher],
        )?;
        if n > 0 {
            log::info!("trace_rule 迁移：{name} 全量关注正则已改为锚定判据");
        }
    }
    // 实跑校准：e-appdata-c2ip 严重→高危（AppData 常态装机噪声大；matcher 未变故按严重度条件迁移，
    // 用户已自定义过严重度的行不动）
    let n2 = tx.execute(
        "UPDATE trace_rule SET severity='高危', description=?1, updated_at=?2
         WHERE name='e-appdata-c2ip' AND is_system=1 AND severity='严重'
           AND matcher=?3",
        rusqlite::params![
            "实跑校准：国产软件常态 AppData 装机致命中面大（企业微信/WPS 等），降为高危线索型，由研判层结合目标 IP/签名复核",
            now,
            r#"{"text_regex":"(?i)外联 .{0,160}(?:\\\\appdata\\\\|/appdata/|\\\\users\\\\public|\\\\temp\\\\|\\\\programdata\\\\|\\\\downloads\\\\)"}"#
        ],
    )?;
    if n2 > 0 {
        log::info!("trace_rule 迁移：e-appdata-c2ip 严重度 严重→高危（实跑校准）");
    }
    // 实跑校准（GBG 真机，2026-10-29）：e-task-appdata 修复键空间后真机命中 6 条，其中 WPS ksolaunch /
    // OneDrive Launcher 等正常软件的计划任务拉起同命中 → 降为高危线索型。不采用厂商白名单：本案真凶
    // LenovoAICCLoader 自带 Lenovo 签名，按「知名厂商」排除必放走真凶（病毒会伪装）——只降严重度，
    // matcher 不动。同 e-appdata-c2ip 形态：severity='严重' 既是存量标识也是幂等守卫（跑过即不再命中），
    // 用户已自定义过严重度的行不动。
    let n3 = tx.execute(
        "UPDATE trace_rule SET severity='高危', description=?1, updated_at=?2
         WHERE name='e-task-appdata' AND is_system=1 AND severity='严重'",
        rusqlite::params![
            "processes_create 父链 svchost(-s Schedule) + 子进程用户目录；噪声较高：正常软件的计划任务拉起同样命中，需结合签名/路径/威胁情报复核",
            now
        ],
    )?;
    if n3 > 0 {
        log::info!("trace_rule 迁移：e-task-appdata 严重度 严重→高危（实跑校准）");
    }
    // 通用线索不直接等于攻击类型：新装服务不证明横向，临时 ELF 不证明挖矿。
    for (name, old_type, matcher) in [
        ("w-service-install", "T3", r#"{"event_id":7045}"#),
        ("l-tmp-elf", "L4", r#"{"source":"LinuxFilesinfo","text_regex":"(?i)(/tmp/|/dev/shm)[^\\n]{0,80}\\bELF\\b|\\bELF\\b[^\\n]{0,80}(/tmp/|/dev/shm)"}"#),
    ] {
        tx.execute("UPDATE trace_rule SET attack_type='',updated_at=?1 WHERE name=?2 AND is_system=1 AND attack_type=?3 AND matcher=?4", rusqlite::params![now,name,old_type,matcher])?;
    }
    tx.commit()
}

/// DB 载入的原始规则（detect_rules 层负责转编译/泄漏为静态表）
#[derive(Clone, serde::Serialize)]
pub struct RawRule {
    pub name: String,
    pub title: String,
    pub module: String,
    pub attack_type: String,
    pub kill_chain: String,
    pub severity: String,
    pub mitre: String,
    pub matcher: String,
}

thread_local! {
    static SCOPED_RULES: RefCell<Option<Vec<RawRule>>> = const { RefCell::new(None) };
}

/// The governance worker takes a consistent rules snapshot, with no live configuration writes.
pub(crate) fn governance_snapshot(path: Option<&Path>) -> anyhow::Result<Vec<RawRule>> {
    let conn = if let Some(path) = path {
        Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?
    } else {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(SCHEMA_SQL)?;
        seed(&conn)?;
        conn
    };
    let mut rows = read_enabled(&mut prepare_enabled(&conn)?)?;
    rows.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(rows)
}

pub(crate) fn with_scoped_rules<T>(rows: Vec<RawRule>, f: impl FnOnce() -> T) -> T {
    struct Restore(Option<Vec<RawRule>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            SCOPED_RULES.replace(self.0.take());
        }
    }
    let _restore = Restore(SCOPED_RULES.replace(Some(rows)));
    f()
}

/// 载入启用的规则（GA-C2 三态区分）：
/// Ok(None)=表不可用（冷启动/库文件异常，调用方回退内置表）；
/// Ok(Some(v))=正常载入——v 可能为空（用户全部禁用是有效状态，必须尊重而非回退内置）；
/// Err=库读写异常（调用方告警后回退内置表，不再静默）
pub fn load_trace_rules() -> Result<Option<Vec<RawRule>>, rusqlite::Error> {
    if let Some(rows) = SCOPED_RULES.with(|slot| slot.borrow().clone()) {
        return Ok(Some(rows));
    }
    let conn = match open() {
        Ok(c) => c,
        Err(e) => {
            log::warn!("config.db 打开失败，统一规则库回退内置表：{e}");
            return Ok(None);
        }
    };
    let mut stmt = match prepare_enabled(&conn) {
        Ok(stmt) => stmt,
        Err(e) => {
            log::warn!("trace_rule 读取失败，统一规则库回退内置表：{e}");
            return Ok(None);
        }
    };
    read_enabled(&mut stmt).map(Some)
}

fn prepare_enabled(conn: &Connection) -> rusqlite::Result<rusqlite::Statement<'_>> {
    conn.prepare(
        "SELECT name, title, module, attack_type, kill_chain, severity, mitre, matcher
                  FROM trace_rule WHERE enabled=1",
    )
}

fn read_enabled(stmt: &mut rusqlite::Statement<'_>) -> rusqlite::Result<Vec<RawRule>> {
    let rows = stmt.query_map([], |r| {
            Ok(RawRule {
                name: r.get(0)?,
                title: r.get(1)?,
                module: r.get(2)?,
                attack_type: r.get(3)?,
                kill_chain: r.get(4)?,
                severity: r.get(5)?,
                mitre: r.get(6)?,
                matcher: r.get(7)?,
            })
        })?;
    rows.collect()
}

// ---- CRUD（镜像 middleware config_rules 交互模式；系统规则禁删可改可停）----

pub fn list(q: &str) -> rusqlite::Result<serde_json::Value> {
    let conn = open()?;
    let total: i64 = conn.query_row(
        "SELECT COUNT(*) FROM trace_rule WHERE name LIKE ?1 ESCAPE '\\' OR title LIKE ?1 ESCAPE '\\'",
        rusqlite::params![crate::services::fts::like_pattern(q)],
        |r| r.get(0),
    )?;
    let mut stmt = conn.prepare(
        "SELECT id, name, title, module, attack_type, kill_chain, severity, mitre, matcher, description, enabled, is_system
         FROM trace_rule WHERE name LIKE ?1 ESCAPE '\\' OR title LIKE ?1 ESCAPE '\\' ORDER BY module, severity, name",
    )?;
    let rows = stmt
        .query_map(rusqlite::params![crate::services::fts::like_pattern(q)], |r| {
            Ok(serde_json::json!({
                "id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?,
                "title": r.get::<_, String>(2)?, "module": r.get::<_, String>(3)?,
                "attackType": r.get::<_, String>(4)?, "killChain": r.get::<_, String>(5)?,
                "severity": r.get::<_, String>(6)?, "mitre": r.get::<_, String>(7)?,
                "matcher": r.get::<_, String>(8)?, "description": r.get::<_, Option<String>>(9)?,
                "enabled": r.get::<_, i64>(10)? != 0, "isSystem": r.get::<_, i64>(11)? != 0,
            }))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(serde_json::json!({ "total": total, "data": rows }))
}

/// 取规则 JSON 字符串字段，缺省回退 d
fn field<'a>(rule: &'a serde_json::Value, k: &str, d: &'a str) -> &'a str {
    rule[k].as_str().unwrap_or(d)
}

pub fn create(rule: &serde_json::Value) -> rusqlite::Result<i64> {
    let conn = open()?;
    let now = chrono::Local::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    conn.execute(
        "INSERT INTO trace_rule (name, title, module, attack_type, kill_chain, severity, mitre, matcher, description, enabled, is_system, created_at, updated_at)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,0,?11,?11)",
        rusqlite::params![
            field(rule, "name", ""), field(rule, "title", ""), field(rule, "module", "windows"),
            field(rule, "attackType", ""), field(rule, "killChain", ""), field(rule, "severity", "中危"),
            field(rule, "mitre", ""), field(rule, "matcher", "{}"),
            rule["description"].as_str(), rule["enabled"].as_bool().unwrap_or(true) as i64, now
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn edit(id: i64, rule: &serde_json::Value) -> rusqlite::Result<()> {
    let conn = open()?;
    let now = chrono::Local::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    conn.execute(
        "UPDATE trace_rule SET name=?1, title=?2, module=?3, attack_type=?4, kill_chain=?5, severity=?6, mitre=?7, matcher=?8, description=?9, enabled=?10, updated_at=?11 WHERE id=?12",
        rusqlite::params![
            field(rule, "name", ""), field(rule, "title", ""), field(rule, "module", "windows"),
            field(rule, "attackType", ""), field(rule, "killChain", ""), field(rule, "severity", "中危"),
            field(rule, "mitre", ""), field(rule, "matcher", "{}"),
            rule["description"].as_str(), rule["enabled"].as_bool().unwrap_or(true) as i64, now, id
        ],
    )?;
    Ok(())
}

pub fn delete(id: i64) -> rusqlite::Result<()> {
    let conn = open()?;
    let is_system: i64 =
        conn.query_row("SELECT is_system FROM trace_rule WHERE id=?1", [id], |r| r.get(0))?;
    if is_system == 1 {
        return Err(rusqlite::Error::InvalidParameterName("系统规则不可删除（可禁用或编辑）".into()));
    }
    conn.execute("DELETE FROM trace_rule WHERE id=?1", [id])?;
    Ok(())
}

pub fn toggle(id: i64, enabled: bool) -> rusqlite::Result<()> {
    let conn = open()?;
    let now = chrono::Local::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    conn.execute(
        "UPDATE trace_rule SET enabled=?1, updated_at=?2 WHERE id=?3",
        rusqlite::params![enabled as i64, now, id],
    )?;
    Ok(())
}

// ---- 校验（W1-c 自命令层下沉：桌面与 Web server 单源） ----

/// 批次 ID 白名单（字母数字与连字符，≤64）
pub fn check_batch_id(id: &str) -> anyhow::Result<()> {
    let ok = !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    if ok {
        Ok(())
    } else {
        anyhow::bail!("非法批次 ID")
    }
}

/// matcher JSON 校验：模块相关字段合法 + 正则可编译（不阻断保存的前端提示用）；
/// E1 组合谓词校验引用存在性与环引用（threshold/sequence 的 ref 必须指向同模块已存在规则）
pub fn validate_matcher(module: &str, matcher: &str) -> serde_json::Value {
    use serde_json::json;
    let v: serde_json::Value = match serde_json::from_str(matcher) {
        Ok(v) => v,
        Err(e) => return json!({ "valid": false, "error": format!("JSON 解析失败：{e}") }),
    };
    let mut out = json!({ "valid": true, "groups": [] });
    // E1：组合谓词分支（引用校验 + 环检测）
    if v.get("threshold").is_some() || v.get("sequence").is_some() {
        let mut refs: Vec<String> = Vec::new();
        if let Some(t) = v.get("threshold") {
            let Some(r) = t.get("ref").and_then(|x| x.as_str()) else {
                return json!({ "valid": false, "error": "threshold 需要 ref（引用的单事件规则名）" });
            };
            if t.get("count").and_then(|x| x.as_u64()).unwrap_or(0) == 0 {
                return json!({ "valid": false, "error": "threshold.count 需 ≥1" });
            }
            refs.push(r.to_string());
        }
        if let Some(steps) = v.get("sequence").and_then(|x| x.as_array()) {
            if steps.len() < 2 {
                return json!({ "valid": false, "error": "sequence 需至少两个环节（ref）" });
            }
            for step in steps {
                match step.get("ref").and_then(|x| x.as_str()) {
                    Some(r) => refs.push(r.to_string()),
                    None => return json!({ "valid": false, "error": "sequence 每个环节需要 ref" }),
                }
            }
        }
        return check_refs(module, &refs);
    }
    if let Some(p) = v.get("text_regex").and_then(|x| x.as_str()) {
        match regex::Regex::new(p) {
            Ok(re) => {
                out["groups"] = json!(re.capture_names().filter_map(|c| c).collect::<Vec<_>>());
            }
            Err(e) => return json!({ "valid": false, "error": format!("正则错误：{e}") }),
        }
    }
    match module {
        "windows" => {
            let eid = v.get("event_id").and_then(|x| x.as_i64());
            let has_re = v.get("text_regex").is_some();
            if eid.is_none() && !has_re {
                out["valid"] = json!(false);
                out["error"] = json!("windows 规则需 event_id 或 text_regex 之一");
            }
        }
        "middleware" => {
            if v.get("text_regex").is_none() {
                out["valid"] = json!(false);
                out["error"] = json!("middleware 规则必须提供 text_regex");
            }
        }
        _ => {}
    }
    out
}

/// 引用规则存在性 + 环引用检测（组合规则引用组合规则时沿链展开，步数上限 64）
fn check_refs(module: &str, refs: &[String]) -> serde_json::Value {
    use serde_json::json;
    let Ok(all) = list("") else {
        return json!({ "valid": false, "error": "规则库不可用" });
    };
    let all = all["data"].as_array().cloned().unwrap_or_default();
    let find = |name: &str| all.iter().find(|r| r["name"].as_str() == Some(name)).cloned();
    for r in refs {
        let Some(rule) = find(r) else {
            return json!({ "valid": false, "error": format!("引用的规则不存在：{r}") });
        };
        // 被引用规则与本规则须同模块（打标流按模块隔离）
        if rule["module"].as_str() != Some(module) {
            return json!({ "valid": false, "error": format!("引用的规则 {r} 属于 {} 模块（须与本规则同模块）", rule["module"].as_str().unwrap_or("?")) });
        }
    }
    // 环检测：从每个 ref 沿组合引用链走，重复到达即环
    let mut seen: Vec<String> = Vec::new();
    let mut queue: Vec<String> = refs.to_vec();
    let mut steps = 0;
    while let Some(name) = queue.pop() {
        steps += 1;
        if steps > 64 {
            return json!({ "valid": false, "error": "引用链过深（疑似环引用）" });
        }
        if seen.contains(&name) {
            return json!({ "valid": false, "error": format!("存在环引用：{name}") });
        }
        seen.push(name.clone());
        if let Some(rule) = find(&name) {
            if let Some(m) = rule["matcher"].as_str() {
                if let Ok(mv) = serde_json::from_str::<serde_json::Value>(m) {
                    if let Some(t) = mv.get("threshold").and_then(|t| t.get("ref")).and_then(|x| x.as_str()) {
                        queue.push(t.to_string());
                    }
                    if let Some(arr) = mv.get("sequence").and_then(|x| x.as_array()) {
                        for s in arr {
                            if let Some(r) = s.get("ref").and_then(|x| x.as_str()) {
                                queue.push(r.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    json!({ "valid": true, "refs": refs })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mem_conn() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(SCHEMA_SQL).unwrap();
        conn
    }

    fn seed_matcher(name: &str) -> &'static str {
        SEED_RULES.iter().find(|r| r.0 == name).expect("种子规则不存在").7
    }

    /// 构造存量行：模拟升级前已入库的系统规则（severity 由调用方指定）
    fn insert_legacy(conn: &Connection, name: &str, severity: &str, updated_at: &str) {
        conn.execute(
            "INSERT INTO trace_rule
             (name,title,module,attack_type,kill_chain,severity,mitre,matcher,description,enabled,is_system,created_at,updated_at)
             VALUES (?1,'旧标题','edr','','persistence',?2,'T1053.005',?3,'旧描述',1,1,'2026-01-01T00:00:00Z',?4)",
            rusqlite::params![name, severity, seed_matcher(name), updated_at],
        )
        .unwrap();
    }

    /// (severity, description, updated_at, 同名行数)
    fn fetch(conn: &Connection, name: &str) -> (String, String, String, i64) {
        let n: i64 = conn
            .query_row("SELECT COUNT(*) FROM trace_rule WHERE name=?1", [name], |r| r.get(0))
            .unwrap();
        let (sev, desc, upd) = conn
            .query_row(
                "SELECT severity, COALESCE(description,''), updated_at FROM trace_rule WHERE name=?1",
                [name],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        (sev, desc, upd, n)
    }

    /// (a) 新库种子：e-task-appdata 直接落高危（不再定严重），description 带噪声说明
    #[test]
    fn seed_e_task_appdata_is_high_severity() {
        let conn = mem_conn();
        seed(&conn).unwrap();
        let (sev, desc, _, n) = fetch(&conn, "e-task-appdata");
        assert_eq!(n, 1, "种子应只有一行 e-task-appdata");
        assert_eq!(sev, "高危", "新库种子应直接落高危：{sev}");
        assert!(desc.contains("噪声较高"), "description 应补噪声说明：{desc}");
    }

    /// (b) 存量迁移：已是系统行的 e-task-appdata 严重 → 高危，并刷新 updated_at
    #[test]
    fn migrate_existing_task_appdata_downgraded() {
        let conn = mem_conn();
        insert_legacy(&conn, "e-task-appdata", "严重", "2026-01-01T00:00:00Z");
        seed(&conn).unwrap();
        let (sev, desc, upd, n) = fetch(&conn, "e-task-appdata");
        assert_eq!(n, 1, "INSERT OR IGNORE 不得新增同名行");
        assert_eq!(sev, "高危", "存量严重行应被迁移降级：{sev}");
        assert_ne!(upd, "2026-01-01T00:00:00Z", "迁移应刷新 updated_at");
        assert!(desc.contains("噪声较高"), "迁移应写入新的噪声说明：{desc}");
    }

    /// (c) 幂等：已是高危时再跑迁移不报错且不动 updated_at（守卫 severity='严重'）
    #[test]
    fn migrate_task_appdata_idempotent() {
        let conn = mem_conn();
        insert_legacy(&conn, "e-task-appdata", "严重", "2026-01-01T00:00:00Z");
        seed(&conn).unwrap();
        conn.execute("UPDATE trace_rule SET updated_at='SENTINEL' WHERE name='e-task-appdata'", [])
            .unwrap();
        seed(&conn).unwrap();
        let (sev, _, upd, n) = fetch(&conn, "e-task-appdata");
        assert_eq!(n, 1);
        assert_eq!(sev, "高危");
        assert_eq!(upd, "SENTINEL", "已降级的行再次迁移不得刷新 updated_at：{upd}");
    }
}
