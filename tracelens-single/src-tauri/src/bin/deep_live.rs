//! 分级研判真机验收夹具：
//! 对开发目录（target/debug/data）里已导入的批次实跑 Tier 1 / Tier 2，走真实 LLM 平台。
//!
//! 用法（须把示例二进制拷到 target/debug 下运行，使 current_exe 与应用同目录）：
//! ```bash
//! cargo build --example deep_live
//! cp target/debug/examples/deep_live.exe target/debug/
//! cd target/debug && ./deep_live.exe <win批次ID> <tier1|tier2> [平台名=DeepSeek] [线索，;分隔]
//! ```
//! 结论与工具轨迹输出到 stdout，并落 target/debug/reports/分级研判_实跑_<mode>.md

use std::path::PathBuf;

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if let Some(root) = std::env::var_os("TL_ROOT_DIR") {
        assert!(tracelens_lib::set_root_dir(tracelens_lib::RootDir::new(root)));
    }
    if args.len() < 3 {
        eprintln!("用法: deep_live <win批次ID> <tier1|tier2> [平台名=DeepSeek] [线索，分号分隔]");
        std::process::exit(2);
    }
    let batch_id = args[1].clone();
    let mode = args[2].clone();
    let platform = args.get(3).cloned().unwrap_or_else(|| "DeepSeek".into());
    let leads = args.get(4).cloned().unwrap_or_default().replace(';', "\n");

    // 客户会话验收复用相同夹具；TL_ROOT_DIR 指向隔离数据目录。
    if let Some(id) = batch_id.strip_prefix("customer:") {
        let customer = id.parse::<i64>().expect("客户 ID 必须为整数");
        let (fused, scope) = tracelens_lib::services::deep_session::build(customer).expect("构建多主机会话失败");
        let result = if mode == "tier2" {
            tracelens_lib::services::deep_analysis::run_session_agent(fused, &leads, &platform, scope, |t| {
                println!("[turn {}] {}",t["round"],t["tool"]);
            }).await
        } else { tracelens_lib::services::deep_analysis::run_tier1_fused(fused, &leads, &platform).await };
        let result = result.expect("多主机会话研判失败");
        if result["llmError"] == true {
            eprintln!("{}",result["conclusion"].as_str().unwrap_or("LLM 请求失败").lines().next().unwrap_or("LLM 请求失败"));
        }
        assert!(result["llmError"] != true,"LLM 请求失败，不能把本地降级文本当作 AI 验收通过");
        let report_dir = tracelens_lib::app_dir().join("reports");
        std::fs::create_dir_all(&report_dir).unwrap();
        std::fs::write(report_dir.join(format!("session-{mode}.json")),serde_json::to_vec_pretty(&result).unwrap()).unwrap();
        std::fs::write(report_dir.join(format!("session-{mode}.md")),result["conclusion"].as_str().unwrap_or("")).unwrap();
        println!("多主机会话完成：报告 {}，校验告警 {}，工具调用 {}",report_dir.display(),result["violations"].as_array().map_or(0,Vec::len),result["turns"].as_array().map_or(0,Vec::len));
        return;
    }

    let app_dir = tracelens_lib::app_dir();
    let win_dir: PathBuf = tracelens_lib::data_dir().join("windows").join(&batch_id);
    assert!(win_dir.is_dir(), "批次不存在：{}", win_dir.display());
    println!("== 分级研判实跑 ==\n批次 {batch_id}\n模式 {mode}\n平台 {platform}\n线索：{:?}\n", if leads.is_empty() { "（无，自主分析）" } else { &leads });

    let started = std::time::Instant::now();
    // fused：仅构建并落盘全源融合证据文本（无 LLM，调证据面/验证预检用）
    if mode == "fused" {
        let f = tracelens_lib::services::deep_analysis::build_fused(&win_dir, &batch_id).expect("构建融合证据失败");
        let text = tracelens_lib::services::deep_analysis::render_fused(&f);
        println!("{text}");
        let out = app_dir.join("reports/分级研判_实跑_fused.md");
        let _ = std::fs::create_dir_all(app_dir.join("reports"));
        std::fs::write(&out, format!("# 融合证据面（fused，无 LLM）\n\n> 批次 {batch_id}\n\n```text\n{text}\n```")).unwrap();
        println!("\n已写出：{}", out.display());
        return;
    }
    let result = if mode == "tier2" {
        tracelens_lib::services::deep_analysis::run_tier2(&win_dir, &batch_id, &leads, &platform, |t| {
            println!("[turn #{}] {} {} → {}", t["round"], t["tool"], t["args"], String::from_utf8_lossy(&serde_json::to_vec(&t["resultHead"]).unwrap_or_default()).chars().take(160).collect::<String>());
        })
        .await
    } else {
        tracelens_lib::services::deep_analysis::run_tier1(&win_dir, &batch_id, &leads, &platform).await
    };
    println!("\n== 耗时 {:.1}s ==", started.elapsed().as_secs_f64());
    let report_dir = app_dir.join("reports");
    let _ = std::fs::create_dir_all(&report_dir);
    match result {
        Ok(r) => {
            println!("\n结论：\n{}\n", r["conclusion"].as_str().unwrap_or(""));
            if let Some(turns) = r["turns"].as_array() {
                println!("工具轨迹：{} 轮（textProtocol={}）", turns.len(), r["textProtocol"].as_bool().unwrap_or(false));
            }
            let mut md = String::from("# 分级研判实跑（");
            md.push_str(&mode);
            md.push_str("）\n\n> 批次 ");
            md.push_str(&batch_id);
            md.push_str(" / 平台 ");
            md.push_str(&platform);
            md.push_str(" / 线索 ");
            md.push_str(if leads.is_empty() { "（无）" } else { &leads });
            md.push_str("\n\n## 结论\n\n");
            md.push_str(r["conclusion"].as_str().unwrap_or(""));
            if let Some(turns) = r["turns"].as_array() {
                md.push_str("\n\n## 调查轨迹\n\n| 轮 | 工具 | 参数 | 结果头 |\n|---|---|---|---|\n");
                for t in turns {
                    md.push_str(&format!(
                        "| {} | {} | `{}` | `{}` |\n",
                        t["round"], t["tool"],
                        serde_json::to_string(&t["args"]).unwrap_or_default().chars().take(120).collect::<String>(),
                        t["resultHead"].as_str().unwrap_or("").replace('|', "\\|").chars().take(120).collect::<String>(),
                    ));
                }
            }
            let out = report_dir.join(format!("分级研判_实跑_{mode}.md"));
            std::fs::write(&out, md).unwrap();
            println!("已写出：{}", out.display());
        }
        Err(e) => {
            eprintln!("实跑失败：{e:#}");
            std::process::exit(1);
        }
    }
}
