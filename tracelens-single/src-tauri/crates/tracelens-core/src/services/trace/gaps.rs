//! 证据缺口提示 + 采集建议（E7）：每定性类型静态定义 required_evidence 清单；
//! 低/中置信时列出缺口与对应 TL-Collector 采集建议（含命令片段）。纯提示层，不自动编排。

use serde_json::{json, Value};

/// (证据项, 采集建议)。采集建议为 TL-Collector 命令片段或渠道提示。
const REQUIRED: &[(&str, &[(&str, &str)])] = &[
    ("T1", &[
        ("4624/4625 登录审计（Security 渠道）", "raw evtx Security 渠道（默认采集）"),
        ("RDP 连接事件（TerminalServices 1149）", "raw evtx Microsoft-Windows-TerminalServices-RemoteConnectionManager"),
        ("主机侧会话内行为（4688 命令行审计）", "开启「审核进程创建」策略后复采；采集器 win_process 含命令行"),
    ]),
    ("T2", &[
        ("MSSQL ERRORLOG 登录审计", "getlogs.exe（win_mssql 采集器，默认包含）"),
        ("xp_cmdshell 等执行落地的命令行审计", "开启 4688 进程创建审计；补采 Security 渠道"),
    ]),
    ("T3", &[
        ("5145 共享访问审计", "开启「审核详细文件共享」策略后复采 Security 渠道"),
        ("4688 命令行审计（横向工具落地）", "开启「审核进程创建」策略；PowerShell 渠道已默认采集"),
    ]),
    ("T4", &[
        ("中间件 access.log（完整时间窗）", "getlogs / getlogs.exe raw_middleware 步骤（IIS/nginx/tomcat/apache）"),
        ("Web 目录文件 mtime 与 Webshell 初筛", "getlogs --only ln_web（Linux）；Windows 侧比对站点目录"),
        ("dumpio POST 体（上传直接证据）", "Apache 加载 mod_dumpio 后复现期日志；M18 自动抽取"),
        ("内存马触发流量（默认 access log 不可见）", "复现期加固采集：Tomcat AccessLogValve pattern 增 %{自定义头}i 或 Apache 开 dumpio（请求头全量落盘）；注入时刻（inject.jsp 请求）与 JSP 异常栈帧（M18）已默认可见"),
    ]),
    ("T5", &[
        ("勒索信原件（mtime 即加密时刻）", "win_ransom / ln_ransom 采集器（默认包含）"),
        ("卷影删除前兆（vssadmin 7045/4688）", "Security 渠道 + 命令行审计"),
    ]),
    ("T6", &[
        ("浏览器下载记录（投递入口）", "sys_browser 快照采集器（默认包含）"),
        ("远控服务安装/进程痕迹", "7045 新装服务 + sys_process 快照"),
    ]),
    ("L1", &[
        ("SSH 登录成功失败（auth.log/btmp）", "getlogs --only ln_login（默认包含）"),
        ("爆破规模与跨度（完整 auth.log）", "getlogs --full-disk 获取轮转日志 auth.log.*"),
    ]),
    ("L2", &[
        ("Web 目录 mtime / Webshell 初筛", "getlogs --only ln_web"),
        ("中间件 access.log（入口侧）", "getlogs raw_conf 中间件目录；M21 conf 原件"),
    ]),
    ("L3", &[
        ("持久化面（rc/cron/systemd/公钥）", "getlogs --only ln_persist（含隐藏进程差集与 coreutils 摘要）"),
        ("账户变更审计（last/lastlog）", "getlogs --only ln_account"),
    ]),
    ("L4", &[
        ("矿池外联证据（网络连接历史）", "getlogs --only ln_netstat；EDR 批次 dns/net_connect 视图"),
        ("计划任务与定时拉起", "getlogs --only ln_cron"),
    ]),
];

/// 引擎 coverage（analyze 结果内）→ 每类定性缺口清单（仅列缺失项）
pub fn gaps_for(type_id: &str, coverage: &Value) -> Vec<Value> {
    let Some((_, items)) = REQUIRED.iter().find(|(id, _)| *id == type_id) else {
        return Vec::new();
    };
    let has = |k: &str| coverage[k].as_bool().unwrap_or(false);
    let missing = |item: &str| -> bool {
        match type_id {
            "T1" => item.contains("4624/4625") && !has("login_audit")
                || item.contains("TerminalServices") && !has("terminal_rdp")
                || item.contains("4688") && !has("has_4688"),
            "T2" => item.contains("ERRORLOG") && !has("mssql_log"),
            "T3" => item.contains("5145") && !has("has_5145") || item.contains("4688") && !has("has_4688"),
            "T4" => item.contains("access.log") && !has("middleware_log") || item.contains("Web 目录") && !has("linux_web") || item.contains("内存马触发"),
            "T5" => item.contains("勒索信") && !has("ransom"),
            "T6" => item.contains("浏览器下载") && !has("browser_download"),
            "L1" => item.contains("auth.log") && !has("ssh_log"),
            "L2" => item.contains("Web 目录") && !has("linux_web") || item.contains("中间件") && !has("middleware_log"),
            "L3" => item.contains("持久化面") && !has("ln_persist"),
            "L4" => item.contains("netstat") && !has("netstat"),
            _ => false,
        }
    };
    items
        .iter()
        .filter(|(item, _)| missing(item))
        .map(|(item, collector)| json!({ "item": item, "collector": collector }))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gaps_listed_when_coverage_missing() {
        let empty = json!({});
        let g = gaps_for("T3", &empty);
        assert!(!g.is_empty(), "全覆盖缺失时应列出缺口");
        assert!(g.iter().all(|x| !x["collector"].as_str().unwrap_or("").is_empty()), "每条缺口带采集建议");

        let full = json!({
            "has_5145": true, "has_4688": true,
        });
        assert!(gaps_for("T3", &full).is_empty(), "证据齐备则无缺口");

        assert!(gaps_for("T99", &empty).is_empty(), "未知类型无缺口定义");
    }
}
