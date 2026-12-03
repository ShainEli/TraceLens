//! 应急报告导出：聚合笔记 + 各模块批次统计 + 风险要点 → 自包含 HTML
//! 输出 exe 同目录 reports/应急响应报告_YYYYMMDD_HHMMSS.html

use anyhow::Result;
use serde_json::{json, Value};
use std::path::PathBuf;

/// 聚合全部数据（笔记 / 中间件 / Windows / Linux / EDR / fscan）；
/// customer_id=Some 时仅聚合该客户名下批次并携带最新关联研判结论
pub fn gather(customer_id: Option<i64>) -> Value {
    let mut report = json!({
        "generatedAt": chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        "notes": [],
        "middleware": [],
        "windows": [],
        "linux": [],
        "edr": [],
        "database": [],
        "scanner": [],
        "customer": Value::Null,
        "correlation": Value::Null,
        "trace": [],
        "deep": [],
    });

    // P2-4：按客户报告时，trace/deep 结论限定在该客户名下批次（avoid 串入他案全局最近结论）
    let mut customer_batch_ids: Option<Vec<String>> = None;
    if let Some(cid) = customer_id {
        if let Ok(c) = crate::services::customer::get(cid) {
            report["customer"] = c;
        }
        if let Some(concl) = crate::services::note::latest_conclusion("correlate", &format!("customer:{cid}")) {
            report["correlation"] = json!(concl);
        }
        // 该客户名下所有批次 ID（trace 的 scope 可能是单批次 ID，deep 的 file 是 windows 批次 ID）
        let ids: Vec<String> = crate::services::customer::batches_of(cid)
            .unwrap_or_default()
            .iter()
            .filter_map(|b| b["batchId"].as_str().map(String::from))
            .collect();
        customer_batch_ids = Some(ids);
    }

    // 攻击溯源研判（最近 3 次；全局报告取全局最近，按客户报告限定该客户批次）
    report["trace"] = json!(crate::services::note::recent_conclusions_scoped(
        "trace", 3, customer_batch_ids.as_deref()
    ));

    // 分级研判（R3a：最近 2 次全源融合/智能体调查结论，含调查轨迹表）
    report["deep"] = json!(crate::services::note::recent_conclusions_scoped(
        "deep", 2, customer_batch_ids.as_deref()
    ));

    // 笔记
    if let Ok(notes) = crate::services::note::list() {
        report["notes"] = serde_json::to_value(&notes).unwrap_or(json!([]));
    }

    // 按客户过滤批次列表（未指定客户时原样返回）
    fn owned(list: Vec<Value>, module: &str, cid: Option<i64>) -> Result<Vec<Value>, String> {
        if let Some(cid) = cid {
            let ids = crate::services::customer::ref_ids(module, cid).unwrap_or_default();
            return Ok(list
                .into_iter()
                .filter(|b| b["id"].as_str().map(|id| ids.iter().any(|x| x == id)).unwrap_or(false))
                .collect());
        }
        Ok(list)
    }

    // 批次统计：各模块读取 meta + 统计接口
    let mut collect = |list_json: Result<Vec<Value>, String>, key: &str, stats_of: &dyn Fn(&Value) -> Option<Value>| {
        if let Ok(list) = list_json {
            let with_stats: Vec<Value> = list
                .into_iter()
                .map(|b| {
                    let mut b = b;
                    if let Some(s) = stats_of(&b) {
                        b["stats"] = s;
                    }
                    b
                })
                .collect();
            report[key] = Value::Array(with_stats);
        }
    };

    collect(
        owned(crate::services::batch_list::middleware_list(), "middleware", customer_id),
        "middleware",
        &|b| {
            b["id"].as_str().and_then(|id| {
                crate::services::middleware::query::dashboard_stats(
                    &crate::services::middleware::db::open_readonly(&crate::web_dir().join(id)).ok()?,
                )
                .ok()
            })
        },
    );
    collect(
        owned(crate::services::batch_list::windows_list(), "windows", customer_id),
        "windows",
        &|b| {
            b["id"].as_str().and_then(|id| {
                let dir = crate::services::windows::upload::windows_dir().join(id);
                crate::services::windows::query::stats(&crate::services::windows::db::open_readonly(&dir).ok()?).ok()
            })
        },
    );
    collect(
        owned(crate::services::batch_list::linux_list(), "linux", customer_id),
        "linux",
        &|b| {
            b["id"].as_str().and_then(|id| {
                let dir = crate::services::linux::upload::linux_dir().join(id);
                crate::services::linux::query::stats(&crate::services::linux::db::open_readonly(&dir).ok()?).ok()
            })
        },
    );
    collect(
        owned(crate::services::batch_list::database_list(), "database", customer_id),
        "database",
        &|b| {
            b["id"].as_str().and_then(|id| {
                let dir = crate::services::database::upload::database_dir().join(id);
                crate::services::database::query::stats(
                    &crate::services::database::db::open_readonly(&dir).ok()?,
                )
                .ok()
            })
        },
    );
    collect(
        owned(crate::services::batch_list::edr_list(), "edr", customer_id),
        "edr",
        &|b| {
            b["id"].as_str().and_then(|id| {
                let conn = crate::services::edr::query::open_readonly(&crate::services::edr::import::edr_dir().join(id)).ok()?;
                crate::services::edr::query::process_tree(&conn).ok().map(|t| {
                    json!({ "totalRows": b["totalRows"], "tree": { "total": t["total"], "risky": t["risky"],
                            "riskyNodes": t["nodes"].as_array().map(|a| a.iter().filter(|n| n["risk"].as_u64().unwrap_or(0) > 0)
                                .take(20).cloned().collect::<Vec<_>>()).unwrap_or_default() } })
                })
            })
        },
    );
    // fscan 任务
    if let Ok(tasks) = crate::services::scanner::list_tasks(1, 50, "") {
        report["scanner"] = tasks;
    }
    // Q2：批次健康度（只收有信号的批次；按需计算，旧批次同样覆盖）
    {
        let mut health = Vec::new();
        for key in ["middleware", "windows", "linux", "database"] {
            for b in report[key].as_array().cloned().unwrap_or_default() {
                let Some(id) = b["id"].as_str() else { continue };
                if let Ok(h) = crate::services::health::batch_health(key, id) {
                    if !h["ok"].as_bool().unwrap_or(true) {
                        health.push(h);
                    }
                }
            }
        }
        report["health"] = Value::Array(health);
    }
    report
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn vstr(v: &Value) -> String {
    match v {
        Value::String(s) => esc(s),
        Value::Null => "-".into(),
        other => esc(&other.to_string()),
    }
}

fn kv_table(rows: &[(String, String)]) -> String {
    let trs = rows
        .iter()
        .map(|(k, v)| format!("<tr><th>{}</th><td>{}</td></tr>", esc(k), esc(v)))
        .collect::<Vec<_>>()
    .join("");
    format!("<table class=\"kv\">{trs}</table>")
}

fn list_table(cols: &[&str], rows: &[Value]) -> String {
    let head = cols.iter().map(|c| format!("<th>{}</th>", esc(c))).collect::<Vec<_>>().join("");
    let body = rows
        .iter()
        .map(|r| {
            let tds = cols
                .iter()
                .map(|c| {
                    let key = c.to_lowercase();
                    // 列名 → JSON 键的粗略映射（camelCase 兼容）
                    let v = r.get(&key)
                        .or_else(|| r.get(c));
                    format!("<td>{}</td>", vstr(v.unwrap_or(&Value::Null)))
                })
                .collect::<Vec<_>>()
                .join("");
            format!("<tr>{tds}</tr>")
        })
        .collect::<Vec<_>>()
        .join("");
    format!("<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>")
}

fn section(title: &str, body: String) -> String {
    format!("<section><h2>{}</h2>{body}</section>", esc(title))
}

/// 纯函数：报告数据 → 自包含 HTML（便于单测）
pub fn build_html(r: &Value) -> String {
    let mut risk_items: Vec<String> = Vec::new();

    let mut out = String::new();
    out.push_str("<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">");
    out.push_str("<title>TraceLens 应急响应报告</title><style>");
    out.push_str(
        "body{font-family:'Segoe UI','Microsoft YaHei',sans-serif;margin:0;background:#f5f7fa;color:#1c2430;line-height:1.7}\
         .wrap{max-width:960px;margin:0 auto;padding:32px 24px}\
         h1{font-size:24px;border-bottom:3px solid #3b6fd4;padding-bottom:10px}\
         h2{font-size:18px;color:#3b6fd4;margin:28px 0 10px;border-left:4px solid #3b6fd4;padding-left:10px}\
         table{border-collapse:collapse;width:100%;font-size:13px;background:#fff;margin:8px 0}\
         th,td{border:1px solid #d8dee9;padding:6px 10px;text-align:left;vertical-align:top;word-break:break-all}\
         thead th{background:#eef2f9}\
         table.kv th{width:160px;background:#eef2f9}\
         .risk{background:#fff5f5;border:1px solid #ffd6d6;border-radius:8px;padding:12px 16px}\
         .risk li{margin:4px 0}\
         .muted{color:#8a94a6}\
         .tag{display:inline-block;padding:1px 8px;border-radius:10px;background:#eef2f9;font-size:12px;margin:0 6px 6px 0}\
         .danger{background:#ffe9e9;color:#c0392b}\
         footer{margin-top:32px;color:#8a94a6;font-size:12px;border-top:1px solid #d8dee9;padding-top:10px}\
         /* C3 打印友好：浏览器「打印为 PDF」即可交付；分页控制 + 去屏幕化装饰 */
         @media print{\
           body{background:#fff}\
           .wrap{max-width:100%;padding:0}\
           h1,h2{break-after:avoid}\
           h2{page-break-after:avoid}\
           table,.risk{break-inside:avoid;page-break-inside:avoid}\
           tr{break-inside:avoid;page-break-inside:avoid}\
           footer{display:none}\
         }",
    );
    out.push_str("</style></head><body><div class=\"wrap\">");
    out.push_str(&format!("<h1>TraceLens 溯镜 · 应急响应报告</h1>"));
    out.push_str(&kv_table(&[
        ("生成时间".into(), vstr(&r["generatedAt"])),
        ("工具版本".into(), "TraceLens v0.1.0".into()),
    ]));

    // 按客户导出：客户信息 + 最新多主机关联研判结论置顶
    if r.get("customer").map(|v| !v.is_null()).unwrap_or(false) {
        out.push_str(&kv_table(&[
            ("客户".into(), vstr(&r["customer"]["name"])),
            ("备注".into(), vstr(&r["customer"]["remark"])),
        ]));
    }
    if let Some(concl) = r.get("correlation").and_then(Value::as_str) {
        out.push_str(&section(
            "多主机关联研判结论（最新）",
            format!("<pre style=\"white-space:pre-wrap;font-family:inherit\">{}</pre>", esc(concl)),
        ));
    }

    // 攻击溯源研判（溯源 M4：每次 LLM 深度研判自动落库，报告引用最近 3 次）
    for tr in r["trace"].as_array().cloned().unwrap_or_default() {
        let meta = format!(
            "{} · {} · {}",
            tr["batchName"].as_str().unwrap_or("溯源"),
            tr["modelType"].as_str().unwrap_or("?"),
            tr["createdAt"].as_str().unwrap_or(""),
        );
        if let Some(concl) = tr["conclusion"].as_str() {
            let title = format!("攻击溯源研判（{meta}）");
            out.push_str(&section(
                &title,
                format!("<pre style=\"white-space:pre-wrap;font-family:inherit\">{}</pre>", esc(concl)),
            ));
        }
    }

    // 分级研判（R3a：全源融合/智能体调查结论随历史落库，报告引用最近 2 次——含调查轨迹表可审计）
    for dp in r["deep"].as_array().cloned().unwrap_or_default() {
        let meta = format!(
            "{} · {} · {}",
            dp["batchName"].as_str().unwrap_or("分级研判"),
            dp["modelType"].as_str().unwrap_or("?"),
            dp["createdAt"].as_str().unwrap_or(""),
        );
        if let Some(concl) = dp["conclusion"].as_str() {
            let title = format!("分级研判（{meta}）");
            out.push_str(&section(
                &title,
                format!("<pre style=\"white-space:pre-wrap;font-family:inherit\">{}</pre>", esc(concl)),
            ));
        }
    }

    // 一、应急记录
    let notes = r["notes"].as_array().cloned().unwrap_or_default();
    if !notes.is_empty() {
        let body = list_table(
            &["attackTime", "victimHost", "attackMachine", "attackMethod", "aiConclusion", "manualConclusion"],
            &notes,
        );
        out.push_str(&section("一、应急记录", body));
    }

    // 二、中间件日志批次
    for b in r["middleware"].as_array().cloned().unwrap_or_default() {
        let s = &b["stats"];
        let rows = vec![
            ("批次".into(), format!("{}（{}）", vstr(&b["name"]), vstr(&b["uploadedAt"]))),
            ("请求总量 / 独立 IP".into(), format!("{} / {}", vstr(&s["total"]), vstr(&s["uniqueIps"]))),
            ("Top 来源 IP".into(), {
                s["topIps"].as_array().map(|a| {
                    a.iter().take(10).map(|x| format!("{}（{}）", vstr(&x["value"]), vstr(&x["count"]))).collect::<Vec<_>>().join("、")
                }).unwrap_or_default()
            }),
            ("状态码分布".into(), {
                s["statusDist"].as_array().map(|a| {
                    a.iter().take(10).map(|x| format!("{}：{}", vstr(&x["value"]), vstr(&x["count"]))).collect::<Vec<_>>().join("，")
                }).unwrap_or_default()
            }),
        ];
        if s["total"].as_i64().unwrap_or(0) > 0 {
            risk_items.push(format!(
                "[中间件] {}：{} 条请求，独立源 IP {} 个",
                vstr(&b["name"]), vstr(&s["total"]), vstr(&s["uniqueIps"])
            ));
        }
        out.push_str(&section("中间件日志批次", kv_table(&rows)));
    }

    // 三、Windows 批次
    for b in r["windows"].as_array().cloned().unwrap_or_default() {
        let s = &b["stats"];
        let fail_ips = s["failedLogonIps"].as_array().map(|a| {
            a.iter().take(10).map(|x| format!("{}（失败 {}）", vstr(&x["value"]), vstr(&x["count"]))).collect::<Vec<_>>().join("、")
        }).unwrap_or_default();
        let svc = s["serviceInstalls"].as_array().map(|a| {
            a.iter().take(10).map(|x| vstr(&x["value"])).collect::<Vec<_>>().join("<br>")
        }).unwrap_or_default();
        let rows = vec![
            ("批次".into(), format!("{}（{}）", vstr(&b["name"]), vstr(&b["uploadedAt"]))),
            ("事件总量".into(), vstr(&s["total"])),
            ("登录失败 IP Top".into(), fail_ips.clone()),
            ("新装服务（7045）".into(), svc.clone()),
        ];
        for x in s["failedLogonIps"].as_array().unwrap_or(&Vec::new()).iter().take(5) {
            risk_items.push(format!("[Windows] 登录失败源 IP {}（{} 次）", vstr(&x["value"]), vstr(&x["count"])));
        }
        if !svc.is_empty() {
            risk_items.push(format!("[Windows] 存在新装服务（7045）记录"));
        }
        out.push_str(&section("Windows 事件批次", kv_table(&rows)));
    }

    // 四、Linux 批次
    for b in r["linux"].as_array().cloned().unwrap_or_default() {
        let s = &b["stats"];
        let ssh = s["sshByIp"].as_array().map(|a| {
            a.iter().take(10).map(|x| format!("{}（成功 {} / 失败 {}）", vstr(&x["ip"]), vstr(&x["ok"]), vstr(&x["fail"]))).collect::<Vec<_>>().join("、")
        }).unwrap_or_default();
        let ws = s["webshells"].as_array().map(|a| {
            a.iter().take(10).map(|x| vstr(&x["value"])).collect::<Vec<_>>().join("<br>")
        }).unwrap_or_default();
        let rows = vec![
            ("主机 / 批次".into(), format!("{}（{}）", vstr(&b["hostname"]), vstr(&b["name"]))),
            ("事件总量".into(), vstr(&s["total"])),
            ("SSH 来源排行".into(), ssh.clone()),
            ("Webshell 检出".into(), ws.clone()),
        ];
        for x in s["sshByIp"].as_array().unwrap_or(&Vec::new()).iter().take(5) {
            if x["fail"].as_i64().unwrap_or(0) > 10 {
                risk_items.push(format!("[Linux] SSH 爆破迹象：{}（失败 {} 次）", vstr(&x["ip"]), vstr(&x["fail"])));
            }
        }
        if !ws.is_empty() {
            risk_items.push(format!("[Linux] Webshell 检出 {} 条", s["webshells"].as_array().map(|a| a.len()).unwrap_or(0)));
        }
        out.push_str(&section("Linux 事件批次", kv_table(&rows)));
    }

    // 数据库日志批次（M16）
    for b in r["database"].as_array().cloned().unwrap_or_default() {
        let s = &b["stats"];
        let ips = s["topIps"].as_array().map(|a| {
            a.iter().take(10).map(|x| format!("{}（{}）", vstr(&x["value"]), vstr(&x["count"]))).collect::<Vec<_>>().join("、")
        }).unwrap_or_default();
        let sus: Vec<String> = s["programs"]
            .as_array()
            .map(|a| a.iter().filter(|p| p["suspicious"].as_bool().unwrap_or(false)).take(5)
                .map(|p| vstr(&p["value"])).collect())
            .unwrap_or_default();
        let rules: Vec<String> = s["ruleHits"].as_array().map(|a| {
            a.iter().take(5).map(|x| format!("{}×{}", vstr(&x["title"]), vstr(&x["count"]))).collect()
        }).unwrap_or_default();
        let rows = vec![
            ("批次".into(), format!("{}（{}）", vstr(&b["name"]), vstr(&b["uploadedAt"]))),
            ("事件总量 / 失败".into(), format!("{} / {}", vstr(&s["total"]), vstr(&s["failTotal"]))),
            ("来源 IP Top".into(), ips.clone()),
            ("异常客户端程序 ⚠".into(), sus.join("、")),
            ("规则命中".into(), rules.join("<br>")),
        ];
        if !sus.is_empty() {
            risk_items.push(format!("[数据库] 异常客户端程序：{}", sus.join("、")));
        }
        if !rules.is_empty() {
            risk_items.push(format!("[数据库] 检测规则命中：{}", rules.join("、")));
        }
        out.push_str(&section("数据库日志批次", kv_table(&rows)));
    }

    // 五、EDR 批次
    for b in r["edr"].as_array().cloned().unwrap_or_default() {
        let t = &b["stats"]["tree"];
        let risky: Vec<String> = t["riskyNodes"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|n| format!("{}（pid={}，{}）", vstr(&n["label"]), vstr(&n["pid"]), if n["risk"] == 2 { "高危" } else { "可疑" }))
                    .collect()
            })
            .unwrap_or_default();
        let rows = vec![
            ("批次".into(), format!("{}（{}）", vstr(&b["name"]), vstr(&b["uploadedAt"]))),
            ("导入行数".into(), vstr(&b["stats"]["totalRows"])),
            ("进程链".into(), format!("{} 节点，风险 {} 个", vstr(&t["total"]), vstr(&t["risky"]))),
            ("风险节点".into(), risky.join("<br>")),
        ];
        if t["risky"].as_i64().unwrap_or(0) > 0 {
            risk_items.push(format!("[EDR] 进程链存在 {} 个风险节点", vstr(&t["risky"])));
        }
        out.push_str(&section("EDR 数据批次", kv_table(&rows)));
    }

    // 六、fscan 任务
    let tasks = r["scanner"].as_array().cloned().unwrap_or_default();
    if !tasks.is_empty() {
        out.push_str(&section("fscan 过滤任务", list_table(&["createdAt", "taskName", "total", "matched"], &tasks)));
    }

    // 七、批次健康度（Q2：只列有信号的批次——证据完整性陈述）
    let health = r["health"].as_array().cloned().unwrap_or_default();
    if !health.is_empty() {
        let mut rows = String::new();
        rows.push_str("<table><thead><tr><th>模块</th><th>批次</th><th>信号</th><th>文件</th><th>说明</th></tr></thead><tbody>");
        for h in &health {
            for s in h["signals"].as_array().cloned().unwrap_or_default() {
                rows.push_str(&format!(
                    "<tr><td>{}</td><td>{}</td><td>{} ×{}</td><td>{}</td><td>{}</td></tr>",
                    esc(&vstr(&h["module"])),
                    esc(&vstr(&h["name"])),
                    esc(&vstr(&s["kind"])),
                    vstr(&s["count"]),
                    esc(&vstr(&s["file"])),
                    esc(&vstr(&s["detail"])),
                ));
            }
        }
        rows.push_str("</tbody></table>");
        out.push_str(&section("批次健康度（导入质量/证据完整性）", rows));
    }

    // 风险要点（正文收集完，拼装时插在报告头之后）
    let risk_html = if risk_items.is_empty() {
        "<p class='muted'>未聚合到明显风险信号（或尚无批次数据）。</p>".to_string()
    } else {
        format!("<ul>{}</ul>", risk_items.iter().map(|i| format!("<li>{i}</li>")).collect::<Vec<_>>().join(""))
    };
    let risk_section = format!("<section><h2>⚠ 风险要点汇总</h2><div class=\"risk\">{risk_html}</div></section>");
    let (head, rest) = match out.find("</table>") {
        Some(pos) => out.split_at(pos + "</table>".len()),
        None => (out.as_str(), ""),
    };
    format!("{head}{risk_section}{rest}</div></body></html>")
}

/// 生成并落盘报告，返回文件路径；customer_id=Some 时仅含该客户批次
pub fn export(customer_id: Option<i64>) -> Result<PathBuf> {
    let r = gather(customer_id);
    let html = build_html(&r);
    let dir = crate::app_dir().join("reports");
    std::fs::create_dir_all(&dir)?;
    let cust = r["customer"]["name"].as_str().map(sanitize_name).unwrap_or_default();
    let name = if cust.is_empty() {
        format!("应急响应报告_{}.html", chrono::Local::now().format("%Y%m%d_%H%M%S"))
    } else {
        format!("应急响应报告_{cust}_{}.html", chrono::Local::now().format("%Y%m%d_%H%M%S"))
    };
    let path = dir.join(name);
    std::fs::write(&path, html)?;
    log::info!("应急报告已生成：{path:?}");
    Ok(path)
}

pub fn export_web(customer_id: Option<i64>, path: &std::path::Path) -> Result<()> {
    let mut report = gather(customer_id);
    if let Some(customer_id) = customer_id {
        anyhow::ensure!(!report["customer"].is_null(), "客户不存在");
        report["notes"] = serde_json::to_value(crate::services::note::list_customer_notes(customer_id)?)?;
        // The legacy global sections do not retain verifiable customer provenance.
        for section in ["scanner", "trace", "deep"] {
            report[section] = json!([]);
        }
        report["correlation"] = Value::Null;
    }
    std::fs::write(path, build_html(&report))?;
    Ok(())
}

/// 文件名净化：仅字母数字/-/_，截 32 字符（GA-F4：export_excel 复用）
pub(crate) fn sanitize_name(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_alphanumeric() || matches!(c, '-' | '_') { c } else { '_' })
        .take(32)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_contains_sections_and_escapes() {
        let r = json!({
            "generatedAt": "2026-10-13 16:00:00",
            "notes": [ { "attackTime": "t", "victimHost": "<b>x</b>", "attackMachine": "1.2.3.4",
                          "attackMethod": "钓鱼", "aiConclusion": "c", "manualConclusion": "m" } ],
            "windows": [ { "name": "SHAIN.zip", "uploadedAt": "t", "stats": {
                "total": 100,
                "failedLogonIps": [ { "value": "6.6.6.6", "count": 99 } ],
                "serviceInstalls": [ { "value": "svc", "count": 1 } ],
            } } ],
            "linux": [], "middleware": [], "edr": [], "scanner": []
        });
        let html = build_html(&r);
        assert!(html.contains("应急响应报告"));
        assert!(html.contains("风险要点汇总"));
        assert!(html.contains("6.6.6.6"));
        assert!(html.contains("&lt;b&gt;x&lt;/b&gt;"), "笔记内容须转义");
        assert!(!html.contains("<b>x</b>"));
    }

    #[test]
    fn html_empty_report_ok() {
        let html = build_html(&json!({ "generatedAt": "t", "notes": [], "windows": [], "linux": [], "middleware": [], "edr": [], "scanner": [] }));
        assert!(html.contains("未聚合到明显风险信号"));
    }

    #[test]
    fn export_writes_file() {
        let path = export(None).expect("导出失败");
        assert!(path.is_file(), "报告文件应存在：{path:?}");
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.starts_with("<!doctype html>"));
        assert!(content.ends_with("</html>"));
        let _ = std::fs::remove_file(&path);
    }
}
