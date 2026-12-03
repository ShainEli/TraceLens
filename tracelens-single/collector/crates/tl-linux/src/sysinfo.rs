//! Linux 系统文件共享解析层：纯函数实现（passwd / wtmp 二进制 / /proc 网络表 /
//! inode→pid 映射 / syslog 时间年份推断），root 可注入 → 合成树跨平台可测。

use std::collections::HashMap;
use std::path::Path;

// ---------- passwd ----------

#[derive(Debug, Clone, PartialEq)]
pub struct PasswdEntry {
    pub user: String,
    pub uid: u32,
    pub shell: String,
}

pub fn parse_passwd(text: &str) -> Vec<PasswdEntry> {
    text.lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            if f.len() < 7 {
                return None;
            }
            Some(PasswdEntry {
                user: f[0].to_string(),
                uid: f[2].parse().ok()?,
                shell: f[6].to_string(),
            })
        })
        .collect()
}

const NON_LOGIN_SHELLS: &[&str] = &["/nologin", "/false", "/sync", "/halt", "/shutdown"];

/// 可登录账户：shell 不在常见 nologin 集合
pub fn login_users(entries: &[PasswdEntry]) -> Vec<&str> {
    entries
        .iter()
        .filter(|e| !NON_LOGIN_SHELLS.iter().any(|n| e.shell.ends_with(n)))
        .map(|e| e.user.as_str())
        .collect()
}

pub fn uid_to_user(entries: &[PasswdEntry], uid: u32) -> String {
    entries
        .iter()
        .find(|e| e.uid == uid)
        .map(|e| e.user.clone())
        .unwrap_or_else(|| uid.to_string())
}

// ---------- wtmp / btmp（glibc x86_64 utmp，384 字节/条，小端） ----------

#[derive(Debug, Clone, PartialEq)]
pub struct WtmpRecord {
    pub typ: i16,
    pub pid: i32,
    pub line: String, // tty
    pub user: String,
    pub host: String, // 远端地址（ssh 登录时为 IP/主机名）
    pub ts: i64,      // unix 秒；0 = 无效
}

pub const UT_USER_PROCESS: i16 = 7;

/// 解析 384 字节小端 utmp 流（wtmp=登录成功记录 / btmp=失败记录）
pub fn parse_wtmp(bytes: &[u8]) -> Vec<WtmpRecord> {
    let mut out = Vec::new();
    for chunk in bytes.as_chunks::<384>().0.iter() {
        let typ = i16::from_le_bytes([chunk[0], chunk[1]]);
        let pid = i32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
        let line = cstr(&chunk[8..40]);
        let user = cstr(&chunk[44..76]);
        let host = cstr(&chunk[76..332]);
        let ts = i32::from_le_bytes(chunk[340..344].try_into().unwrap()) as i64;
        out.push(WtmpRecord {
            typ,
            pid,
            line,
            user,
            host,
            ts: ts.max(0),
        });
    }
    out
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

// ---------- /proc/net/{tcp,tcp6,udp,udp6} ----------

#[derive(Debug, Clone, PartialEq)]
pub struct NetRow {
    pub proto: String,
    pub local: String,
    pub remote: String,
    pub state: String,
    pub inode: u64,
}

/// "0100007F:1F90" → ("127.0.0.1", 8080)；v6 32 hex 按 4 字节组翻转
pub fn hex_to_addr_port(hex: &str) -> Option<(String, u16)> {
    let (addr, port) = hex.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    if addr.len() == 8 {
        let v = u32::from_str_radix(addr, 16).ok()?;
        Some((
            format!(
                "{}.{}.{}.{}",
                v & 0xff,
                (v >> 8) & 0xff,
                (v >> 16) & 0xff,
                (v >> 24) & 0xff
            ),
            port,
        ))
    } else if addr.len() == 32 {
        let mut groups: Vec<String> = Vec::with_capacity(4);
        for g in addr.as_bytes().chunks(8) {
            let v = u32::from_str_radix(std::str::from_utf8(g).ok()?, 16).ok()?;
            groups.push(format!(
                "{:02x}{:02x}:{:02x}{:02x}",
                v & 0xff,
                (v >> 8) & 0xff,
                (v >> 16) & 0xff,
                (v >> 24) & 0xff
            ));
        }
        Some((groups.join(":"), port))
    } else {
        None
    }
}

pub fn state_name(st: &str) -> &'static str {
    match st {
        "01" => "ESTABLISHED",
        "02" => "SYN_SENT",
        "03" => "SYN_RECV",
        "04" => "FIN_WAIT1",
        "05" => "FIN_WAIT2",
        "06" => "TIME_WAIT",
        "07" => "CLOSE",
        "08" => "CLOSE_WAIT",
        "09" => "LAST_ACK",
        "0A" => "LISTEN",
        "0B" => "CLOSING",
        _ => "UNKNOWN",
    }
}

/// 解析 /proc/net/tcp* / udp* 文本（proto 传入 "tcp"/"tcp6"/"udp"/"udp6"）
pub fn parse_proc_net(text: &str, proto: &str) -> Vec<NetRow> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 {
            continue;
        }
        let Some((local, lport)) = hex_to_addr_port(f[1]) else {
            continue;
        };
        let Some((remote, rport)) = hex_to_addr_port(f[2]) else {
            continue;
        };
        let Ok(inode) = f[9].parse::<u64>() else {
            continue;
        };
        out.push(NetRow {
            proto: proto.to_string(),
            local: format!("{local}:{lport}"),
            remote: format!("{remote}:{rport}"),
            state: state_name(f[3]).to_string(),
            inode,
        });
    }
    out
}

/// inode → (pid, comm)：遍历 /proc/<pid>/fd/* 的 "socket:[inode]" 符号链接
pub fn inode_pid_map(root: &Path) -> HashMap<u64, (i32, String)> {
    let mut map = HashMap::new();
    let proc_dir = root.join("proc");
    let Ok(entries) = std::fs::read_dir(&proc_dir) else {
        return map;
    };
    for pid_entry in entries.filter_map(|e| e.ok()) {
        let fname = pid_entry.file_name().to_string_lossy().into_owned();
        let Ok(pid) = fname.parse::<i32>() else {
            continue;
        };
        let comm = std::fs::read_to_string(pid_entry.path().join("comm"))
            .unwrap_or_default()
            .trim()
            .to_string();
        let Ok(fds) = std::fs::read_dir(pid_entry.path().join("fd")) else {
            continue;
        };
        for fd in fds.filter_map(|e| e.ok()) {
            if let Ok(target) = std::fs::read_link(fd.path()) {
                let t = target.to_string_lossy();
                if let Some(rest) = t.strip_prefix("socket:[") {
                    if let Ok(ino) = rest.trim_end_matches(']').parse::<u64>() {
                        map.entry(ino).or_insert((pid, comm.clone()));
                    }
                }
            }
        }
    }
    map
}

// ---------- 时间辅助 ----------

/// syslog 时间 "Oct 13 22:01:02"（无年份）+ 参考时刻 → unix 秒；
/// 推断年份：默认参考年，若得出的时刻比参考晚 1 天以上则回退一年（跨年日志）
pub fn syslog_time_to_unix(s: &str, now: chrono::DateTime<chrono::Utc>) -> Option<i64> {
    let s = s.trim();
    use chrono::{Datelike, TimeZone};
    let year = now.with_timezone(&chrono::Local).year();
    let with_year = format!("{year} {s}");
    let dt = chrono::NaiveDateTime::parse_from_str(&with_year, "%Y %b %d %H:%M:%S").ok()?;
    let ts = chrono::Local.from_local_datetime(&dt).single()?.timestamp();
    if ts > now.timestamp() + 86_400 {
        let with_prev = format!("{} {s}", year - 1);
        return chrono::NaiveDateTime::parse_from_str(&with_prev, "%Y %b %d %H:%M:%S")
            .ok()
            .and_then(|d| {
                chrono::Local
                    .from_local_datetime(&d)
                    .single()
                    .map(|v| v.timestamp())
            });
    }
    Some(ts)
}

/// 文件 mtime → unix 秒
pub fn mtime_unix(p: &Path) -> Option<i64> {
    std::fs::metadata(p)
        .ok()?
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs() as i64)
}

/// 权限八进制（如 "644"）；非 Unix 平台返回 "-"
pub fn mode_octal(p: &Path) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(p)
            .map(|m| format!("{:o}", m.permissions().mode() & 0o777))
            .unwrap_or_else(|_| "-".into())
    }
    #[cfg(not(unix))]
    {
        let _ = p;
        "-".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwd_and_login_users() {
        let text = "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\nshain:x:1000:1000::/home/shain:/bin/bash\nbad line\n";
        let e = parse_passwd(text);
        assert_eq!(e.len(), 3);
        assert_eq!(e[0].uid, 0);
        let lu = login_users(&e);
        assert_eq!(lu, vec!["root", "shain"]);
        assert_eq!(uid_to_user(&e, 1000), "shain");
        assert_eq!(uid_to_user(&e, 4242), "4242");
    }

    #[test]
    fn wtmp_roundtrip() {
        let mut rec = vec![0u8; 384];
        rec[0..2].copy_from_slice(&7i16.to_le_bytes()); // USER_PROCESS
        rec[4..8].copy_from_slice(&1234i32.to_le_bytes());
        for (i, b) in b"pts/0\0".iter().enumerate() {
            rec[8 + i] = *b;
        }
        for (i, b) in b"shain\0".iter().enumerate() {
            rec[44 + i] = *b;
        }
        for (i, b) in b"192.168.1.5\0".iter().enumerate() {
            rec[76 + i] = *b;
        }
        let ts = 1760366933_i64;
        rec[340..344].copy_from_slice(&(ts as i32).to_le_bytes());
        let parsed = parse_wtmp(&rec);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].typ, UT_USER_PROCESS);
        assert_eq!(parsed[0].user, "shain");
        assert_eq!(parsed[0].host, "192.168.1.5");
        assert_eq!(parsed[0].ts, ts);
        assert_eq!(parsed[0].line, "pts/0");
    }

    #[test]
    fn proc_net_addr_and_states() {
        // 127.0.0.1:1F90(8080) ← 0100007F；IPv4 小端
        assert_eq!(
            hex_to_addr_port("0100007F:1F90"),
            Some(("127.0.0.1".into(), 8080))
        );
        assert_eq!(
            hex_to_addr_port("00000000:0016"),
            Some(("0.0.0.0".into(), 22))
        );
        let text = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0\n";
        let rows = parse_proc_net(text, "tcp");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].local, "127.0.0.1:8080");
        assert_eq!(rows[0].state, "LISTEN");
        assert_eq!(rows[0].inode, 12345);
        // IPv6：::  全零
        assert_eq!(
            hex_to_addr_port("00000000000000000000000000000000:0016"),
            Some(("0000:0000:0000:0000:0000:0000:0000:0000".into(), 22))
        );
    }

    #[test]
    fn syslog_year_inference() {
        let now = chrono::NaiveDateTime::parse_from_str("2026-10-13 12:00:00", "%Y-%m-%d %H:%M:%S")
            .unwrap()
            .and_utc();
        let expect = chrono::TimeZone::from_local_datetime(
            &chrono::Local,
            &chrono::NaiveDateTime::parse_from_str("2026-10-13 22:01:02", "%Y-%m-%d %H:%M:%S")
                .unwrap(),
        )
        .single()
        .unwrap()
        .timestamp();
        assert_eq!(syslog_time_to_unix("Oct 13 22:01:02", now).unwrap(), expect);
        // 未来时间（跨年 12 月日志在 1 月回看）→ 回退一年
        let jan = chrono::NaiveDateTime::parse_from_str("2026-01-02 00:00:00", "%Y-%m-%d %H:%M:%S")
            .unwrap()
            .and_utc();
        let dec30 = chrono::TimeZone::from_local_datetime(
            &chrono::Local,
            &chrono::NaiveDateTime::parse_from_str("2025-12-30 23:59:59", "%Y-%m-%d %H:%M:%S")
                .unwrap(),
        )
        .single()
        .unwrap()
        .timestamp();
        assert_eq!(syslog_time_to_unix("Dec 30 23:59:59", jan).unwrap(), dec30);
    }

    #[test]
    fn mode_on_this_platform() {
        let p = std::env::temp_dir();
        assert!(!mode_octal(&p).is_empty());
    }
}

// ---------- --with-raw：var/log 关键日志副本 ----------

/// var/log 关键日志清单（前缀）与 Web/中间件日志目录（段内支持 * 通配）
pub(crate) const RAW_LOG_PREFIXES: &[&str] = &[
    "auth.log",
    "auth.log.",
    "secure",
    "secure.",
    "syslog",
    "syslog.",
    "messages",
    "messages.",
    "kern.log",
    "cron.log",
    "daemon.log",
    "dmesg",
    "wtmp",
    "btmp",
    "lastlog",
    "faillog",
];
pub(crate) const RAW_LOG_DIRS: &[&str] = &[
    "var/log/audit",
    "var/log/nginx",
    "var/log/apache2",
    "var/log/httpd",
    // 中间件补漏：源码安装/常见发行版/宝塔（docs/web应急之各中间件日志保存位置.pdf）
    "usr/local/nginx/logs",
    "usr/local/apache2/logs",
    "usr/local/apache/logs",
    "usr/local/tomcat*/logs",
    "opt/tomcat*/logs",
    "var/lib/tomcat*/logs",
    // JBoss 双布局（M18：7.x+ standalone 与 4/5/6 server/default，PDF 位置手册）
    "opt/*jboss*/standalone/log",
    "opt/*jboss*/server/default/log",
    "opt/*weblogic*/user_projects/domains/*/servers/*/logs",
    "www/server/nginx/logs",
    "www/server/apache/logs",
    "www/wwwlogs",
];

/// 中间件配置原件清单（M21 §5.6：采 conf 原件供「格式模板生成规则」粘贴，平台不自动解析）
pub(crate) const CONF_ORIGINS: &[&str] = &[
    // nginx：主配置 + include 目录（发行版与源码安装双布局）
    "etc/nginx/nginx.conf",
    "etc/nginx/conf.d",
    "etc/nginx/sites-enabled",
    "usr/local/nginx/conf/nginx.conf",
    "usr/local/nginx/conf.d",
    // Apache
    "etc/httpd/conf/httpd.conf",
    "etc/httpd/conf.d",
    "etc/apache2/apache2.conf",
    "etc/apache2/conf.d",
    "etc/apache2/sites-enabled",
    "usr/local/apache2/conf/httpd.conf",
    "usr/local/apache/conf/httpd.conf",
    // Tomcat（server.xml 含 AccessLogValve pattern）
    "usr/local/tomcat*/conf/server.xml",
    "opt/tomcat*/conf/server.xml",
    "var/lib/tomcat*/conf/server.xml",
    // 宝塔面板 vhost
    "www/server/panel/vhost/nginx",
    "www/server/panel/vhost/apache",
    "www/server/nginx/conf/nginx.conf",
    "www/server/apache/conf/httpd.conf",
];
/// 单段通配匹配（仅 *，不支持 ?），用于目录名展开
pub(crate) fn glob_match(pat: &str, name: &str) -> bool {
    if !pat.contains('*') {
        return pat == name;
    }
    let parts = pat.split('*').collect::<Vec<_>>();
    let first = parts[0];
    let last = parts[parts.len() - 1];
    if !name.starts_with(first) || !name.ends_with(last) {
        return false;
    }
    let mut start = first.len();
    let end = name.len().saturating_sub(last.len());
    if start > end {
        return false;
    }
    for part in &parts[1..parts.len() - 1] {
        if part.is_empty() {
            continue;
        }
        match name[start..end].find(part) {
            Some(pos) => start += pos + part.len(),
            None => return false,
        }
    }
    true
}

/// 展开受限路径，末段允许文件；目录读取失败单独汇报
pub(crate) fn expand_paths(root: &Path, pattern: &str) -> Vec<std::path::PathBuf> {
    expand_paths_checked(root, pattern).0
}
pub(crate) fn expand_paths_checked(
    root: &Path,
    pattern: &str,
) -> (Vec<std::path::PathBuf>, Vec<String>) {
    let mut paths = vec![root.to_path_buf()];
    let mut problems = Vec::new();
    for seg in pattern.split('/').filter(|s| !s.is_empty()) {
        if seg.contains('*') {
            let mut next = Vec::new();
            for p in paths {
                for e in crate::diagnostics::entries(&p, &mut problems) {
                    if glob_match(seg, &e.file_name().to_string_lossy()) {
                        next.push(e.path());
                    }
                }
            }
            paths = next;
        } else {
            paths = paths.into_iter().map(|p| p.join(seg)).collect();
        }
    }
    (paths, problems)
}

/// 拷贝 var/log 关键日志 → staging/raw/varlog/（保留相对名；Web 目录按子目录归组）
/// 返回 (成功 FileStat 列表, 跳过原因)；root 传 "/" 为真实系统，可注入合成树测试
pub fn copy_varlog(staging: &std::path::Path) -> (Vec<tl_core::FileStat>, Vec<String>) {
    copy_varlog_from(std::path::Path::new("/"), staging)
}

/// 拷贝中间件配置原件 → staging/raw/conf/（M21：≤1MB/文件，与日志同待遇本地保全不出网）
pub fn copy_conf(staging: &std::path::Path) -> (Vec<tl_core::FileStat>, Vec<String>) {
    copy_conf_from(std::path::Path::new("/"), staging)
}

pub fn copy_conf_from(root: &Path, staging: &Path) -> (Vec<tl_core::FileStat>, Vec<String>) {
    copy_legacy(root, staging, true)
}
pub fn copy_varlog_from(root: &Path, staging: &Path) -> (Vec<tl_core::FileStat>, Vec<String>) {
    copy_legacy(root, staging, false)
}
fn copy_legacy(root: &Path, staging: &Path, conf: bool) -> (Vec<tl_core::FileStat>, Vec<String>) {
    let mut ctx = tl_core::Ctx::real("fixture".into());
    ctx.root = root.into();
    ctx.real_root = false;
    let config = crate::config::Config {
        disabled_sources: if conf {
            vec!["raw_varlog".into(), "raw_history".into()]
        } else {
            vec!["raw_conf".into(), "raw_history".into()]
        },
        ..Default::default()
    };
    let budget = tl_core::sink::RawBudget::new(config.limits.total_raw_bytes);
    let mut sources = crate::raw_logs::Sources::new(&ctx, staging, staging, budget, &config);
    sources.defaults(conf);
    let skipped = sources
        .stats
        .iter()
        .filter_map(|s| s.reason.clone())
        .collect();
    (sources.files, skipped)
}

#[cfg(test)]
mod raw_tests {
    use super::*;
    use tl_core::testutil::TempRoot;

    #[test]
    fn copy_varlog_from_synthetic_root() {
        let root = TempRoot::new("tl-raw");
        let staging = TempRoot::new("tl-raw-stage");
        std::fs::create_dir_all(root.join("var/log/nginx")).unwrap();
        std::fs::write(root.join("var/log/auth.log"), "line1\nline2\n").unwrap();
        std::fs::write(root.join("var/log/auth.log.1.gz"), b"\x1f\x8b-gz-").unwrap();
        std::fs::write(root.join("var/log/irrelevant.txt"), "skip me").unwrap();
        std::fs::write(root.join("var/log/nginx/access.log"), "GET /\n").unwrap();

        // 中间件 glob 目录：源码 tomcat、宝塔
        std::fs::create_dir_all(root.join("usr/local/tomcat9/logs")).unwrap();
        std::fs::write(
            root.join("usr/local/tomcat9/logs/localhost_access_log.2026-10-13.txt"),
            "GET / HTTP/1.1 200
",
        )
        .unwrap();
        std::fs::create_dir_all(root.join("www/wwwlogs")).unwrap();
        std::fs::write(
            root.join("www/wwwlogs/example.com.log"),
            "GET / HTTP/1.1 200
",
        )
        .unwrap();

        let (files, skipped) = copy_varlog_from(&root, &staging);
        let names: Vec<&str> = files.iter().map(|f| f.path.as_str()).collect();
        assert!(names.contains(&"raw/varlog/auth.log"), "{names:?}");
        assert!(names.contains(&"raw/varlog/auth.log.1.gz"));
        assert!(names.contains(&"raw/varlog/nginx/access.log"));
        assert!(
            names
                .contains(&"raw/varlog/usr/local/tomcat9/logs/localhost_access_log.2026-10-13.txt"),
            "{names:?}"
        );
        assert!(
            names.contains(&"raw/varlog/www/wwwlogs/example.com.log"),
            "{names:?}"
        );
        assert!(!names.iter().any(|n| n.contains("irrelevant")));
        assert!(skipped.is_empty());
        assert!(files.iter().all(|f| f.sha256.len() == 64 && f.bytes > 0));
    }

    /// GA-G4：var/log 内植入指向敏感文件的 symlink 不被拷贝（防取证包任意文件读取通道）
    #[test]
    #[cfg(unix)]
    fn copy_varlog_rejects_symlink() {
        let root = TempRoot::new("tl-raw-sym");
        let staging = TempRoot::new("tl-raw-sym-stage");
        std::fs::create_dir_all(root.join("var/log")).unwrap();
        std::fs::write(root.join("secret.txt"), "SHADOW-LIKE-CONTENT").unwrap();
        std::os::unix::fs::symlink(root.join("secret.txt"), root.join("var/log/auth.log")).unwrap();
        std::fs::write(root.join("var/log/syslog"), "normal\n").unwrap();

        let (files, skipped) = copy_varlog_from(&root, &staging);
        let names: Vec<&str> = files.iter().map(|f| f.path.as_str()).collect();
        assert!(
            !names.contains(&"raw/varlog/auth.log"),
            "symlink 不应被拷贝：{names:?}"
        );
        assert!(names.contains(&"raw/varlog/syslog"));
        assert!(
            skipped
                .iter()
                .any(|s| s.contains("auth.log") && s.contains("符号链接")),
            "{skipped:?}"
        );
    }
}

#[cfg(test)]
mod glob_tests {
    use super::*;

    #[test]
    fn segment_glob() {
        assert!(glob_match("*.log", "app.log.archived.log"));
        assert!(glob_match("*日志*.log", "应用日志.log"));
        assert!(!glob_match("a*a", "a"));
        assert!(glob_match("tomcat*", "tomcat9"));
        assert!(glob_match("tomcat*", "tomcat"));
        assert!(!glob_match("tomcat*", "apache2"));
        assert!(glob_match("*jboss*", "eap-jboss-7"));
        assert!(glob_match("servers", "servers"));
        assert!(!glob_match("logs", "logsx"));
        assert!(glob_match("*", "anything"));
    }
}
