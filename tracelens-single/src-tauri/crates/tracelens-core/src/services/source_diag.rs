//! 证据源诊断层（Q8，借鉴 vol3 requirements 的 `unsatisfied()` 思想）：
//! 未被认领的文件不再只有原样登记——按「扩展名 + 内容特征」打分给出**最接近的源**与**缺失特征**，
//! 输出「疑似 X（缺 Y 特征）」的可操作提示（现场误传/格式走样快速定位）。
//! 只读旁路：不参与认领决策（各模块 detect/路由逻辑不动），提示错误不产生副作用；
//! 特征子串与各解析器 detect 签名同源维护，描述符滞后最多损失提示精度，不影响解析。

/// 证据源描述符（静态表；覆盖八类证据源的代表性认领特征）
struct SourceDesc {
    module: &'static str,
    name: &'static str,
    /// 文件扩展名提示（不含点；命中 +2）
    exts: &'static [&'static str],
    /// 内容特征（标签, 子串；命中 +1，未命中计入「缺」）
    sigs: &'static [(&'static str, &'static str)],
}

const DESCS: &[SourceDesc] = &[
    SourceDesc { module: "中间件", name: "访问日志（combined/common）", exts: &["log", "txt"], sigs: &[("请求行 HTTP/x", "HTTP/1."), ("combined 引号结构", "\" \"")] },
    SourceDesc { module: "Windows", name: "evtx 事件日志", exts: &["evtx"], sigs: &[] },
    SourceDesc { module: "Windows", name: "采集器 JSON（Get-Logs-Tool）", exts: &["json"], sigs: &[("CommonId 字段", "\"CommonId\"")] },
    SourceDesc { module: "Linux", name: "HW_getlog result.linux", exts: &["linux"], sigs: &[] },
    SourceDesc { module: "Linux", name: "TLSC 采集包 manifest", exts: &["json"], sigs: &[("tlsc 规范标记", "tlsc/1")] },
    SourceDesc { module: "数据库", name: "Oracle listener.log", exts: &["log"], sigs: &[("CONNECT_DATA 段", "CONNECT_DATA")] },
    SourceDesc { module: "数据库", name: "Oracle alert.log", exts: &["log"], sigs: &[("ORA- 错误码", "ORA-")] },
    SourceDesc { module: "数据库", name: "MySQL general.log", exts: &["log"], sigs: &[(" Query 列", " Query\t"), (" Connect 列", " Connect\t")] },
    SourceDesc { module: "数据库", name: "MySQL error.log", exts: &["log"], sigs: &[("[MY- 错误码", "[MY-")] },
    SourceDesc { module: "数据库", name: "PostgreSQL 日志", exts: &["log"], sigs: &[("statement 行", "LOG:  statement"), ("FATAL 行", "FATAL")] },
    SourceDesc { module: "数据库", name: "Redis 日志", exts: &["log"], sigs: &[("版本横幅", "Redis version="), ("就绪标记", "Ready to accept")] },
    SourceDesc { module: "数据库", name: "Redis AOF", exts: &["aof"], sigs: &[("RESP 批量串帧", "\r\n$")] },
    SourceDesc { module: "数据库", name: "MongoDB mongod.log", exts: &["log"], sigs: &[("$date 时间字段", "\"$date\""), ("msg 字段", "\"msg\"")] },
    SourceDesc { module: "数据库", name: "MongoDB audit.log", exts: &["log", "json"], sigs: &[("atype 字段", "\"atype\"")] },
    SourceDesc { module: "数据库", name: "vsftpd 日志", exts: &["log"], sigs: &[("LOGIN: Client 行", "LOGIN: Client \""), ("[pid] 结构", "[pid ")] },
    SourceDesc { module: "数据库", name: "postfix mail.log", exts: &["log"], sigs: &[("postfix 程序标记", "postfix/"), ("smtpd 行", "postfix/smtpd")] },
    SourceDesc { module: "内存取证", name: "volatility3 JSONL", exts: &["jsonl", "json", "txt", "log"], sigs: &[("pslist ImageFileName", "ImageFileName"), ("netscan LocalAddr", "LocalAddr"), ("malfind Protection", "Protection"), ("cmdline CommandLine", "CommandLine")] },
    SourceDesc { module: "主机取证", name: "plaso dynamic CSV", exts: &["csv"], sigs: &[("timestamp_desc 列", "timestamp_desc")] },
    SourceDesc { module: "EDR", name: "datasrvnew 数据导出", exts: &["json"], sigs: &[("已知表字段", "p_path_hash")] },
];

/// 诊断结论：最接近的源 + 已命中/缺失特征
pub struct Diagnosis {
    pub module: &'static str,
    pub name: &'static str,
    pub matched: Vec<&'static str>,
    pub missing: Vec<&'static str>,
}

impl Diagnosis {
    /// 「疑似 数据库：MySQL general.log（缺 Query 列、Connect 列）」
    pub fn hint(&self) -> String {
        if self.missing.is_empty() {
            format!("疑似{}：{}（特征基本齐全，未达认领门槛，请人工核验）", self.module, self.name)
        } else {
            format!("疑似{}：{}（缺 {}）", self.module, self.name, self.missing.join("、"))
        }
    }
}

/// 打分取最接近的源：特征命中 ×2 + 扩展名命中 ×1；文本样本 ≥3 分（须有内容证据）、
/// 空/二进制样本仅对独占扩展名（evtx/aof/linux）提示 1 分——宁可沉默不瞎猜
pub fn closest(fname: &str, sample: &str) -> Option<Diagnosis> {
    let ext = fname.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase());
    let textish = sample.chars().count() >= 20;
    /// 候选打分中间态（分数, 特征命中数, 描述符, 命中/缺失标签）
    struct Cand {
        score: i32,
        sig_hits: usize,
        desc: &'static SourceDesc,
        matched: Vec<&'static str>,
        missing: Vec<&'static str>,
    }
    let mut best: Option<Cand> = None;
    for d in DESCS {
        let mut score = 0i32;
        let mut matched = Vec::new();
        let mut missing = Vec::new();
        if ext.as_deref().is_some_and(|e| d.exts.contains(&e)) {
            score += 1;
        }
        for &(label, needle) in d.sigs {
            if sample.contains(needle) {
                score += 2;
                matched.push(label);
            } else {
                missing.push(label);
            }
        }
        let ok = if textish { score >= 3 } else { score >= 1 && ext.as_deref().is_some_and(|e| UNIQUE_EXTS.contains(&e)) };
        if !ok {
            continue;
        }
        if best
            .as_ref()
            .map(|b| (score, matched.len()) > (b.score, b.sig_hits))
            .unwrap_or(true)
        {
            best = Some(Cand { score, sig_hits: matched.len(), desc: d, matched, missing });
        }
    }
    best.map(|c| Diagnosis { module: c.desc.module, name: c.desc.name, matched: c.matched, missing: c.missing })
}

/// 独占扩展名（仅一个证据源使用，空样本也足以提示）
const UNIQUE_EXTS: &[&str] = &["evtx", "aof", "linux"];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closest_real_signatures() {
        // mysql general 走样（只剩 Connect 列，无 Query 列）→ 提示缺 Query 特征
        let d = closest("general.log", "Time  Id Command    Argument\n2026-01-01T00:00:00Z\t  1 Connect\troot@localhost:0 on").unwrap();
        assert_eq!((d.module, d.name), ("数据库", "MySQL general.log"));
        assert!(d.missing.iter().any(|m| m.contains("Query")));
        assert!(d.hint().starts_with("疑似数据库：MySQL general.log"));
        // mongod JSON 特征齐全但未认领（如行残缺未过 JSON 解析）
        let d = closest("x.log", r#"{"t":{"$date":"2026-10-25T02:00:00Z"},"s":"I","c":"NETWORK","msg":"connection accepted"}"#).unwrap();
        assert_eq!(d.name, "MongoDB mongod.log");
        assert!(d.hint().contains("未达认领门槛"));
        // postfix 泛化场景
        let d = closest("syslog.log", "Oct 25 18:00:02 mail postfix/smtpd[100]: warning: SASL fail").unwrap();
        assert_eq!(d.name, "postfix mail.log");
        // 二进制/空样本仅独占扩展名：evtx 误传数据库页
        let d = closest("security.evtx", "").unwrap();
        assert_eq!((d.module, d.name), ("Windows", "evtx 事件日志"));
        // AOF 扩展名 + RESP 帧
        assert_eq!(closest("appendonly.aof.1.incr.aof", "*2\r\n$6\r\nSELECT\r\n").unwrap().name, "Redis AOF");
        // vol3 pslist
        assert_eq!(closest("pslist.jsonl", r#"{"PID": 1, "PPID": 0, "ImageFileName": "System"}"#).unwrap().module, "内存取证");
    }

    #[test]
    fn closest_no_guess_below_threshold() {
        // 随机文本/无特征 → None（不瞎猜）
        assert!(closest("readme.txt", "hello world 123").is_none());
        assert!(closest("data.bin", "\u{0}\u{1}\u{2}binary-ish payload").is_none());
        // 单特征命中且无扩展名加分（2 分）→ 低于文本阈值 3，不提示
        assert!(closest("x.out", "LOGIN: Client \"1.2.3.4\" and nothing else").is_none());
        // 弱扩展名（json）空样本不提示
        assert!(closest("dump.json", "").is_none());
    }
}
