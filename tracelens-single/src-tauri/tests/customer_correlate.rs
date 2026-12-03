//! 目标管理集成测试：客户 CRUD / 批次归属 / 报告按客户过滤（不依赖 LLM）
//! 直接调 service 层；note.db 落在测试可执行目录（target 下），不污染真实数据

use tracelens_lib::services::customer;

fn uniq(tag: &str) -> String {
    format!("test-customer-{tag}-{}", std::process::id())
}

#[test]
fn customer_crud_and_assignment() {
    let name = uniq("crud");
    let cid = customer::create(&name, "集成测试客户").expect("创建客户");

    // 重名拒绝
    assert!(customer::create(&name, "").is_err(), "重名应报错");

    // 默认列表（不带搜索词）必须包含新客户且排在最前（回归：曾因升序+滚动区"看不见"）
    let first = customer::create(&format!("{name}-new"), "").expect("再建一个");
    let all = customer::list("").expect("默认列表");
    assert!(!all.is_empty());
    assert_eq!(all[0]["id"].as_i64(), Some(first), "新客户应排最前：{all:?}");
    assert!(all.iter().any(|c| c["id"].as_i64() == Some(cid)));

    // 更新
    customer::update(cid, &format!("{name}-2"), "改备注").expect("更新客户");
    let got = customer::get(cid).expect("查客户");
    assert_eq!(got["name"].as_str().unwrap(), &format!("{name}-2"));
    assert_eq!(got["remark"].as_str().unwrap(), "改备注");

    // 搜索
    let hits = customer::list(&format!("{name}-2")).expect("搜索");
    assert!(hits.iter().any(|c| c["id"].as_i64() == Some(cid)));

    // 分配到不存在的批次应报错
    assert!(customer::assign("windows", "nonexistent-batch-id", Some(cid)).is_err());
    // 未知模块报错
    assert!(customer::assign("nope", "x", Some(cid)).is_err());

    // 空客户批次
    assert!(customer::batches_of(cid).expect("batches").is_empty());

    // 删除（级联引用）
    customer::delete(cid).expect("删除客户");
    assert!(customer::get(cid).is_err());
}

#[test]
fn report_export_per_customer_contains_name() {
    // 无批次客户也可导出（空报告 + 客户名）
    let name = uniq("report");
    let cid = customer::create(&name, "").expect("创建客户");
    let r = tracelens_lib::services::report::gather(Some(cid));
    assert_eq!(r["customer"]["name"].as_str().unwrap(), name);
    // 未分配批次 → 各模块为空
    assert!(r["windows"].as_array().unwrap().is_empty());
    assert!(r["middleware"].as_array().unwrap().is_empty());

    // 全局导出（None）不携带客户信息
    let g = tracelens_lib::services::report::gather(None);
    assert!(g["customer"].is_null());

    customer::delete(cid).unwrap();
}

/// 溯源 M4：报告含「攻击溯源」章节（trace 研判历史 → gather/build_html）
#[test]
fn report_contains_trace_section() {
    tracelens_lib::services::note::analysis_save(
        "trace",
        "tracereport0001",
        "溯源 全部 @ 10-22 12:00",
        "test-model",
        "## 攻击类型定性\nT1 RDP 利用攻击：置信度高\n## 总结\n测试结论",
    )
    .expect("写入溯源历史");

    let r = tracelens_lib::services::report::gather(None);
    let html = tracelens_lib::services::report::build_html(&r);
    assert!(html.contains("攻击溯源研判"), "全局报告应有溯源章节");
    assert!(html.contains("T1 RDP 利用攻击"), "应含结论文本");
    assert!(html.contains("test-model"), "应含模型与时间元信息");
    // P2-4：按客户报告仅纳入该客户名下批次的结论——空客户（无批次归属）不再串入他案全局结论
    let name = uniq("trace-report");
    let cid = customer::create(&name, "").expect("创建客户");
    let c = tracelens_lib::services::report::gather(Some(cid));
    assert!(
        !tracelens_lib::services::report::build_html(&c).contains("T1 RDP 利用攻击"),
        "空客户报告不应串入未归属该客户的溯源结论（P2-4 过滤生效）"
    );
    customer::delete(cid).unwrap();
}
