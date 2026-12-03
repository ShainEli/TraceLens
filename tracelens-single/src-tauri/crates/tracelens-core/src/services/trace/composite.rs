//! E1 多事件关联规则：trace_rule matcher 扩展两类组合谓词（引用既有规则 by name，不做嵌套 DSL）。
//! 阈值型：{"threshold":{"ref":"规则名","count":50,"window_min":30,"group_by":"ip"}}
//! 序列型：{"sequence":[{"ref":"A"},{"ref":"B"}],"within_min":60,"same_subject":true}
//! 引擎在窗口内事件打标流（TagHit）上做分组计数 + 时序判定，全部纯函数可单测；
//! 组合命中输出独立定性条目（types 数组），并按规则 severity 映射置信度。

use serde_json::Value;

/// 打标流单元：某规则在某时刻对某主体的一次命中（引擎 gather 阶段收集）
#[derive(Clone, Debug)]
pub struct TagHit {
    pub time: i64,
    pub actor: String,
    pub rule: String,
    pub text: String,
}

/// 组合谓词（解析自 matcher JSON）
#[derive(Clone, Debug)]
pub enum Predicate {
    Threshold {
        ref_rule: String,
        count: u64,
        window_min: i64,
        group_by: String,
    },
    Sequence {
        refs: Vec<String>,
        within_min: i64,
        same_subject: bool,
    },
}

#[derive(Clone, Debug)]
pub struct CompositeRule {
    pub name: String,
    pub title: String,
    pub attack_type: String,
    pub severity: String,
    pub predicate: Predicate,
}

/// matcher JSON 是否为组合谓词（detect_rules 层据此跳过单事件编译）
pub fn is_composite_matcher(matcher: &str) -> bool {
    let Ok(v) = serde_json::from_str::<Value>(matcher) else {
        return false;
    };
    v.get("threshold").is_some() || v.get("sequence").is_some()
}

fn parse_predicate(matcher: &Value) -> Option<Predicate> {
    if let Some(t) = matcher.get("threshold") {
        let ref_rule = t.get("ref")?.as_str()?.to_string();
        let count = t.get("count").and_then(Value::as_u64).unwrap_or(1).max(1);
        let window_min = t.get("window_min").and_then(Value::as_i64).unwrap_or(0).max(0);
        let group_by = t.get("group_by").and_then(Value::as_str).unwrap_or("ip").to_string();
        return Some(Predicate::Threshold { ref_rule, count, window_min, group_by });
    }
    if let Some(s) = matcher.get("sequence") {
        let refs = s
            .as_array()?
            .iter()
            .filter_map(|r| r.get("ref").and_then(Value::as_str).map(String::from))
            .collect::<Vec<_>>();
        if refs.len() < 2 {
            return None;
        }
        let within_min = s
            .get("within_min")
            .and_then(Value::as_i64)
            .or_else(|| matcher.get("within_min").and_then(Value::as_i64))
            .unwrap_or(60)
            .max(1);
        let same_subject = s
            .get("same_subject")
            .and_then(Value::as_bool)
            .or_else(|| matcher.get("same_subject").and_then(Value::as_bool))
            .unwrap_or(true);
        return Some(Predicate::Sequence { refs, within_min, same_subject });
    }
    None
}

/// 载入启用中的组合规则（trace_rule；module 过滤由调用方 gather 对应模块的打标流保证）
pub fn load_composite_rules(module: &str) -> Vec<CompositeRule> {
    // GA-C2：三态载入——Ok(None)/Err（库不可用/异常）无组合规则；Ok(Some)（含空集）正常过滤
    let raws = match crate::services::trace::rules::load_trace_rules() {
        Ok(v) => v.unwrap_or_default(),
        Err(_) => Vec::new(),
    };
    raws.into_iter()
        .filter(|r| r.module == module && is_composite_matcher(&r.matcher))
        .filter_map(|r| {
            let matcher: Value = serde_json::from_str(&r.matcher).ok()?;
            let predicate = parse_predicate(&matcher)?;
            Some(CompositeRule {
                name: r.name,
                title: r.title,
                attack_type: r.attack_type,
                severity: r.severity,
                predicate,
            })
        })
        .collect()
}

/// 组合命中摘要（引擎转 types/证据用）
pub struct CompositeHit {
    pub actors: Vec<(String, u64)>,
    pub reason: String,
    pub first: i64,
}

/// 阈值判定（纯函数）：任一主体在 window_min 分钟滑窗内命中 ref 规则 ≥ count 次。
/// window_min=0 表示整个分析窗口内累计。返回主体按命中数降序。
fn eval_threshold(ref_rule: &str, count: u64, window_min: i64, hits: &[TagHit]) -> Option<CompositeHit> {
    let mut by_actor: std::collections::BTreeMap<String, Vec<i64>> = std::collections::BTreeMap::new();
    for h in hits {
        if h.rule == ref_rule && !h.actor.is_empty() {
            by_actor.entry(h.actor.clone()).or_default().push(h.time);
        }
    }
    let span = window_min * 60;
    let mut actors = Vec::new();
    let mut first = i64::MAX;
    for (actor, mut times) in by_actor {
        times.sort_unstable();
        // 两指针滑窗：window_min 分钟内命中次数达标（window_min=0 表示全窗口累计）
        let mut ok = span == 0 && times.len() as u64 >= count;
        if !ok && span > 0 && times.len() >= 2 {
            let mut lo = 0usize;
            for hi in 0..times.len() {
                while times[hi] - times[lo] > span {
                    lo += 1;
                }
                if (hi - lo + 1) as u64 >= count {
                    ok = true;
                    break;
                }
            }
        }
        if ok {
            first = first.min(*times.first().unwrap());
            actors.push((actor, times.len() as u64));
        }
    }
    if actors.is_empty() {
        return None;
    }
    actors.sort_by_key(|a| std::cmp::Reverse(a.1));
    let (top, n) = actors.first().cloned().unwrap_or_default();
    let win = if window_min > 0 { format!("{window_min} 分钟内") } else { "分析窗口内".to_string() };
    Some(CompositeHit {
        reason: format!("{top} 等主体{win}命中「{ref_rule}」达 {n}+ 次（阈值 {count}）"),
        first,
        actors,
    })
}

/// 序列判定（纯函数）：按 refs 顺序在 hits 中找升序子序列；
/// same_subject=true 时整条链须同一主体；within_min 为首尾跨度上限（分钟）。
/// GA-E4：同主体模式先按主体分桶再走链，整体 O(N log N)——原实现逐主体对全量桶线性 find
/// 为 O(N²)，大打标流（TAG_STREAM_CAP 5 万）下组合规则评估秒级卡顿
fn eval_sequence(refs: &[String], within_min: i64, same_subject: bool, hits: &[TagHit]) -> Option<CompositeHit> {
    let span = within_min * 60;
    // refs 命中过滤 + 链上某环节全局零命中即不成链（原语义保留）
    let wanted: std::collections::HashSet<&str> = refs.iter().map(|s| s.as_str()).collect();
    let filtered: Vec<&TagHit> = hits.iter().filter(|h| wanted.contains(h.rule.as_str())).collect();
    if refs.iter().any(|r| !filtered.iter().any(|h| h.rule == *r)) {
        return None;
    }
    // 成链：各环节桶按时间升序，逐环节取首个晚于前一环节的时刻
    let walk = |buckets: &[Vec<i64>]| -> Option<(i64, i64)> {
        let mut last_time = i64::MIN;
        let mut first_time = 0i64;
        for b in buckets {
            let t = b.iter().find(|t| **t > last_time)?;
            if last_time == i64::MIN {
                first_time = *t;
            }
            last_time = *t;
        }
        Some((first_time, last_time))
    };

    if same_subject {
        // 主体 → 环节 → 该主体时间升序命中（各桶仅含本主体，走链总代价线性于命中总数）
        let mut by_subject: std::collections::BTreeMap<&str, std::collections::BTreeMap<&str, Vec<i64>>> =
            std::collections::BTreeMap::new();
        for h in &filtered {
            if h.actor.is_empty() {
                continue;
            }
            by_subject
                .entry(h.actor.as_str())
                .or_default()
                .entry(h.rule.as_str())
                .or_default()
                .push(h.time);
        }
        let mut subjects: std::collections::BTreeMap<String, Vec<i64>> = std::collections::BTreeMap::new();
        for (actor, buckets) in &by_subject {
            let chain: Vec<Vec<i64>> = refs
                .iter()
                .map(|r| buckets.get(r.as_str()).cloned().unwrap_or_default())
                .collect();
            if chain.iter().any(|b| b.is_empty()) {
                continue;
            }
            if let Some((f, l)) = walk(&chain) {
                if l - f <= span {
                    subjects.insert(actor.to_string(), vec![f]);
                }
            }
        }
        if subjects.is_empty() {
            return None;
        }
        let top = subjects.keys().next().cloned().unwrap_or_default();
        Some(CompositeHit {
            actors: subjects.keys().map(|k| (k.clone(), 1)).collect(),
            reason: format!("{top} 在 {within_min} 分钟内依次命中 {}（{}）", refs.join(" → "), refs.first().cloned().unwrap_or_default()),
            first: *subjects.values().next()?.first()?,
        })
    } else {
        // 跨主体链：全局桶走链（每桶仅走一次，桶内 find 从头扫——与主体数无关）
        let mut by_rule: std::collections::BTreeMap<&str, Vec<i64>> = std::collections::BTreeMap::new();
        for h in &filtered {
            by_rule.entry(h.rule.as_str()).or_default().push(h.time);
        }
        let chain: Vec<Vec<i64>> = refs
            .iter()
            .map(|r| {
                let mut v = by_rule.get(r.as_str()).cloned().unwrap_or_default();
                v.sort_unstable();
                v
            })
            .collect();
        let (f, l) = walk(&chain)?;
        if l - f > span {
            return None;
        }
        Some(CompositeHit {
            actors: Vec::new(),
            reason: format!("窗口内依次命中 {}（{within_min} 分钟成链）", refs.join(" → ")),
            first: f,
        })
    }
}

pub fn eval(rule: &CompositeRule, hits: &[TagHit]) -> Option<CompositeHit> {
    match &rule.predicate {
        Predicate::Threshold { ref_rule, count, window_min, group_by: _ } => {
            eval_threshold(ref_rule, *count, *window_min, hits)
        }
        Predicate::Sequence { refs, within_min, same_subject } => {
            eval_sequence(refs, *within_min, *same_subject, hits)
        }
    }
}

/// severity → 置信度（组合命中本身即多事件证据，阈值型下调一档避免与硬编码定性抢跑）
pub fn confidence_of(rule: &CompositeRule) -> &'static str {
    match (rule.severity.as_str(), &rule.predicate) {
        ("严重", _) => "高",
        ("高危", Predicate::Sequence { .. }) => "高",
        ("高危", _) => "中",
        (_, Predicate::Sequence { .. }) => "中",
        _ => "低",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hit(time: i64, actor: &str, rule: &str) -> TagHit {
        TagHit { time, actor: actor.into(), rule: rule.into(), text: String::new() }
    }

    /// GA-E4：同主体链在大规模主体 × 命中下仍正确（原逐主体全量桶扫描为 O(N²)）
    #[test]
    fn sequence_same_subject_scale() {
        let mut hits = Vec::new();
        for i in 0..3000i64 {
            let actor = format!("10.0.{}.{}", i / 256, i % 256);
            hits.push(hit(i, &actor, "m-file-upload"));
            hits.push(hit(i + 10, &actor, "m-webshell-path"));
        }
        let r = eval_sequence(
            &["m-file-upload".to_string(), "m-webshell-path".to_string()],
            1440,
            true,
            &hits,
        );
        let h = r.expect("全部主体都应成链");
        assert_eq!(h.actors.len(), 3000, "主体数 {}", h.actors.len());
        // 乱序主体成链失败不影响其余（单环节主体跳过）
        let mut hits2 = hits.clone();
        hits2.push(hit(999_999, "1.1.1.1", "m-webshell-path")); // 只有后环节的主体不成链
        let r2 = eval_sequence(&["m-file-upload".to_string(), "m-webshell-path".to_string()], 1440, true, &hits2);
        assert_eq!(r2.unwrap().actors.len(), 3000, "孤环节主体不应计入");
    }

    #[test]
    fn threshold_sliding_window() {
        let hits: Vec<TagHit> = (0..49).map(|i| hit(i * 30, "1.2.3.4", "w-logon-fail")).collect();
        // 全窗口累计 49 < 50
        assert!(eval_threshold("w-logon-fail", 50, 0, &hits).is_none());
        // 滑窗 30 分钟（1800s）内 49 条全在 → 达标
        assert!(eval_threshold("w-logon-fail", 40, 30, &hits).is_some());
        // 稀疏序列：60 条分布在 60 分钟（每分钟 1 条），10 分钟滑窗内至多 11 条 < 12
        let sparse: Vec<TagHit> = (0..60).map(|i| hit(i * 60, "9.9.9.9", "x")).collect();
        assert!(eval_threshold("x", 12, 10, &sparse).is_none());
        assert!(eval_threshold("x", 10, 10, &sparse).is_some());
    }

    #[test]
    fn sequence_same_subject_order() {
        let hits = vec![
            hit(100, "1.1.1.1", "l-ssh-ok"),   // 顺序颠倒（成功在前）
            hit(200, "1.1.1.1", "l-ssh-fail"),
            hit(300, "2.2.2.2", "l-ssh-fail"),
            hit(400, "2.2.2.2", "l-ssh-ok"),   // 正确顺序，同主体，跨度 100s
        ];
        let r = eval_sequence(&["l-ssh-fail".into(), "l-ssh-ok".into()], 60, true, &hits);
        assert!(r.is_some(), "2.2.2.2 先败后成成链");
        assert_eq!(r.unwrap().first, 300);
        // 跨度超限（within_min=0→min 1 分钟？within 由调用方控制）——用 1 分钟内不成立的长跨度验证
        let wide = vec![hit(100, "3.3.3.3", "a"), hit(3600 * 5, "3.3.3.3", "b")];
        assert!(eval_sequence(&["a".into(), "b".into()], 60, true, &wide).is_none());
        // 跨主体不允许：same_subject=true 且无单主体成链 → None
        let mixed = vec![hit(100, "4.4.4.4", "a"), hit(200, "5.5.5.5", "b")];
        assert!(eval_sequence(&["a".into(), "b".into()], 60, true, &mixed).is_none());
        assert!(eval_sequence(&["a".into(), "b".into()], 60, false, &mixed).is_some());
        // 链上环节缺失
        assert!(eval_sequence(&["a".into(), "c".into()], 60, true, &mixed).is_none());
    }

    #[test]
    fn matcher_detection_and_confidence() {
        assert!(is_composite_matcher(r#"{"threshold":{"ref":"x","count":5}}"#));
        assert!(is_composite_matcher(r#"{"sequence":[{"ref":"a"},{"ref":"b"}]}"#));
        assert!(!is_composite_matcher(r#"{"text_regex":"x"}"#));
        let mut rule = CompositeRule {
            name: "t".into(), title: "t".into(), attack_type: "".into(),
            severity: "高危".into(),
            predicate: Predicate::Sequence { refs: vec!["a".into(), "b".into()], within_min: 5, same_subject: true },
        };
        assert_eq!(confidence_of(&rule), "高");
        rule.predicate = Predicate::Threshold { ref_rule: "a".into(), count: 5, window_min: 5, group_by: "ip".into() };
        assert_eq!(confidence_of(&rule), "中");
    }
}
