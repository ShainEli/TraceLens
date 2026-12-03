//! 批次健康度（Q2，借鉴 plaso warnings + pinfo 的导入健康度仪表盘）：
//! 从批次 meta.json **按需**计算导入质量信号（plaso 在导入期落 warning 容器；
//! TraceLens 的摘要信息已足以推导，按需计算让旧批次同样受益——与 Q1 重放哲学一致）。
//! 信号本身是「证据完整性陈述」：解析成功率、哪些文件没被认领、是否编码回退。

use serde_json::{json, Value};

/// 信号 kind 语义（plaso 五类 warning 的对齐映射 + TLSC 特有）：
/// - unclaimed_file：文件未被任何解析器/规则认领（database 走证据登记、middleware 直接跳过）
/// - time_parse_fail：行级解析失败（探测命中但部分行解析不出）
/// - encoding_fallback：非 UTF-8 内容（GB18030 回退解码，展示层需注意）
/// - line_dropped：解析跳过行（windows evtx skipped 等）
/// - heuristic：启发式解析待人工抽检（M23 琥珀标）
/// - collector_empty：TLSC 采集器零事件（空/降级，对照 manifest 状态）
/// - unknown_code：TLSC 包内未识别类型码（Q9：降级可接受、不可见不可接受——
///   linux 回退为原始 source/kind 保全，windows 快照型外未知码不产事件，均提示升级平台核对）
/// - read_error：文件读取失败（EDR/AV 拦截、权限）——证据可能被安全软件隔离，必须人工核对
fn signal(kind: &str, file: &str, count: u64, detail: &str) -> Value {
    json!({ "kind": kind, "file": file, "count": count, "detail": detail })
}

/// 纯函数：模块 + 批次 meta → 健康信号清单
pub fn signals(module: &str, meta: &Value) -> Vec<Value> {
    let files = meta.get("files").and_then(Value::as_array).cloned().unwrap_or_default();
    let mut out = Vec::new();
    // GA-G2：TLSC 包完整性（上传期 manifest sha256 与解压产物比对结果）——篡改/损坏/EDR 动过样本可见
    if matches!(module, "linux" | "windows") {
        if let Some(arr) = meta.pointer("/integrity/mismatched").and_then(Value::as_array) {
            if !arr.is_empty() {
                let detail = arr
                    .iter()
                    .take(3)
                    .filter_map(|m| Some(format!("{}（{}）", m["path"].as_str()?, m["reason"].as_str().unwrap_or("?"))))
                    .collect::<Vec<_>>()
                    .join("、");
                out.push(signal(
                    "hash_mismatch",
                    "manifest",
                    arr.len() as u64,
                    &format!("{} 个文件与采集端 sha256 不符（传输篡改/解压损坏/EDR 动过样本）：{detail}", arr.len()),
                ));
            }
        }
    }
    for f in &files {
        if f["type"] == "derive-failed" {
            out.push(signal("derive_failed",f["file"].as_str().unwrap_or("包内日志"),1,f["note"].as_str().unwrap_or("自动派生失败，请单独导入原件复核")));
        }
    }
    match module {
        "middleware" => {
            for f in &files {
                let name = f["file"].as_str().unwrap_or("?");
                let claimed = f.get("rule").map(|r| !r.is_null()).unwrap_or(false);
                let errors = f["errors"].as_u64().unwrap_or(0);
                let is_heuristic = f["heuristic"].as_bool().unwrap_or(false);
                if is_heuristic {
                    out.push(signal("heuristic", name, 1, "启发式解析（请人工抽检，可采纳为规则）"));
                } else if !claimed && errors == 0 {
                    out.push(signal("unclaimed_file", name, 1, "未被任何规则认领（既未解析也未抽出错误行）"));
                }
                let lines = f["lines"].as_u64().unwrap_or(0);
                let parsed = f["parsed"].as_u64().unwrap_or(0);
                if claimed && parsed > 0 && parsed < lines {
                    out.push(signal("time_parse_fail", name, lines - parsed, &format!("解析 {parsed}/{lines} 行，其余行格式不符")));
                }
                match f["encoding"].as_str() {
                    Some("gb18030") => out.push(signal("encoding_fallback", name, 1, "非 UTF-8 内容（GB18030 回退解码）")),
                    Some("unknown") => out.push(signal("encoding_fallback", name, 1, "双解码失败（UTF-8/GB18030 均有坏字节）")),
                    _ => {}
                }
            }
        }
        "windows" => {
            for f in &files {
                let skipped = f["skipped"].as_u64().unwrap_or(0);
                if skipped > 0 {
                    out.push(signal("line_dropped", f["file"].as_str().unwrap_or("?"), skipped, "evtx 解析跳过记录"));
                }
            }
            unknown_code_signals(meta, &mut out);
        }
        "linux" => {
            for f in &files {
                // TLSC 采集器 events=0：空采或降级（对照 manifest 四态）
                if f.get("events").and_then(Value::as_u64) == Some(0) {
                    out.push(signal("collector_empty", f["file"].as_str().unwrap_or("?"), 1, "采集器零事件（空采/降级，对照 manifest 状态）"));
                }
            }
            unknown_code_signals(meta, &mut out);
        }
        "database" => {
            for f in &files {
                if f["parser"].as_str() == Some("读取失败") {
                    // 真实事故沉淀：EDR/AV 拦截含攻击载荷的证据文件读取——必须可见
                    out.push(signal("read_error", f["file"].as_str().unwrap_or("?"), 1, "文件读取失败（安全软件拦截/权限）——证据可能被 EDR/AV 隔离，请检查原文件"));
                } else if f["parser"].as_str() == Some("证据文件") {
                    // Q8：诊断提示（疑似源+缺失特征）随健康度呈现
                    let detail = match f["hint"].as_str() {
                        Some(h) => format!("未认领，按证据文件登记（全文可检索）｜{h}"),
                        None => "未认领，按证据文件登记（全文可检索）".into(),
                    };
                    out.push(signal("unclaimed_file", f["file"].as_str().unwrap_or("?"), 1, &detail));
                }
            }
        }
        _ => {}
    }
    out
}

/// Q9：meta.unknownCodes → unknown_code 信号（每类型码一条，count=出现次数）
fn unknown_code_signals(meta: &Value, out: &mut Vec<Value>) {
    if let Some(codes) = meta.get("unknownCodes").and_then(Value::as_array) {
        for c in codes {
            let code = c["code"].as_str().unwrap_or("?");
            let count = c["count"].as_u64().unwrap_or(0);
            out.push(signal("unknown_code", code, count, "采集器版本较新，类型码未识别（建议升级平台版本核对采集内容）"));
        }
    }
}

/// 批次 meta 路径（健康度覆盖五日志模块）
fn meta_path(module: &str, batch_id: &str) -> Option<std::path::PathBuf> {
    // GA-F1：批次 ID 白名单（防路径穿越，与其他批次命令同口径——此前本处可直拼）
    if batch_id.is_empty() || !batch_id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return None;
    }
    let sub = match module {
        "middleware" => "web",
        "windows" => "windows",
        "linux" => "linux",
        "database" => "db",
        "edr" => "edr",
        _ => return None,
    };
    Some(crate::data_dir().join(sub).join(batch_id).join("meta.json"))
}

/// batch_health 命令入口：读 meta → 信号清单（ok = 零信号即导入干净）
pub fn batch_health(module: &str, batch_id: &str) -> anyhow::Result<Value> {
    let p = meta_path(module, batch_id).ok_or_else(|| anyhow::anyhow!("未知模块：{module}"))?;
    let meta: Value = serde_json::from_slice(&std::fs::read(&p)?)
        .map_err(|e| anyhow::anyhow!("读取批次 meta 失败：{e}"))?;
    let sig = signals(module, &meta);
    Ok(json!({
        "module": module, "batchId": batch_id,
        "name": meta.get("name").cloned().unwrap_or(Value::Null),
        "ok": sig.is_empty(), "signals": sig,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn middleware_signals_shapes() {
        let meta = json!({ "files": [
            { "file": "access.log", "rule": {"id": 1}, "lines": 100, "parsed": 100, "encoding": "utf-8" },
            { "file": "catalina.log", "rule": null, "lines": 0, "parsed": 0 },
            { "file": "part.log", "rule": {"id": 2}, "lines": 100, "parsed": 60 },
            { "file": "gb.log", "rule": {"id": 3}, "lines": 10, "parsed": 10, "encoding": "gb18030" },
            { "file": "heu.log", "rule": {"id": 0}, "lines": 5, "parsed": 5, "heuristic": true },
            { "file": "err.log", "rule": null, "errors": 5000 },
        ]});
        let s = signals("middleware", &meta);
        let kinds: Vec<&str> = s.iter().map(|x| x["kind"].as_str().unwrap()).collect();
        assert_eq!(kinds, vec!["unclaimed_file", "time_parse_fail", "encoding_fallback", "heuristic"], "{s:?}");
        // err.log 有错误行抽取不算未认领；access.log 干净无信号
    }

    #[test]
    fn other_modules_and_clean_batch() {
        let w = json!({ "files": [ { "file": "a.evtx", "skipped": 7 }, { "file": "b.json", "events": 3 } ] });
        assert_eq!(signals("windows", &w)[0]["kind"], "line_dropped");
        let l = json!({ "files": [ { "file": "ln_cron", "events": 0 }, { "file": "ln_login", "events": 42 } ] });
        assert_eq!(signals("linux", &l)[0]["kind"], "collector_empty");
        let d = json!({ "files": [ { "file": "x.log", "parser": "证据文件" }, { "file": "listener.log", "parser": "Oracle listener.log" } ] });
        assert_eq!(signals("database", &d)[0]["kind"], "unclaimed_file");
        // 干净批次零信号；未知模块零信号
        let clean = json!({ "files": [ { "file": "a.log", "rule": {"id": 1}, "lines": 10, "parsed": 10, "encoding": "utf-8" } ] });
        assert!(signals("middleware", &clean).is_empty());
        assert!(signals("memshell", &clean).is_empty());
    }

    /// Q9：unknownCodes → unknown_code 信号；Q8：未认领 hint 随信号呈现
    #[test]
    fn unknown_code_and_hint_signals() {
        let l = json!({ "files": [], "unknownCodes": [ { "code": "ln_future.x", "count": 3 } ] });
        let s = signals("linux", &l);
        assert_eq!(s.len(), 1);
        assert!(s[0]["kind"] == "unknown_code" && s[0]["file"] == "ln_future.x" && s[0]["count"] == 3);
        assert!(s[0]["detail"].as_str().unwrap().contains("采集器版本较新"));
        // windows 同口径；无 unknownCodes 的旧批次零新信号
        assert_eq!(signals("windows", &l)[0]["kind"], "unknown_code");
        let old = json!({ "files": [ { "file": "a.evtx", "skipped": 0 } ] });
        assert!(signals("windows", &old).is_empty());
        // Q8：database 未认领带诊断 hint
        let d = json!({ "files": [ { "file": "m.log", "parser": "证据文件", "hint": "疑似数据库：MongoDB mongod.log（特征基本齐全，未达认领门槛，请人工核验）" } ] });
        let s = signals("database", &d);
        assert_eq!(s.len(), 1);
        assert!(s[0]["detail"].as_str().unwrap().contains("MongoDB"));
        // 读取失败（EDR/AV 拦截）→ read_error 信号
        let r = json!({ "files": [ { "file": "x.aof", "parser": "读取失败", "parsed": 0 } ] });
        let s = signals("database", &r);
        assert_eq!(s.len(), 1);
        assert!(s[0]["kind"] == "read_error" && s[0]["detail"].as_str().unwrap().contains("EDR/AV"));
    }
}
