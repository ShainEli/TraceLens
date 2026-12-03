//! 进程链还原（Windows 快照 / Linux ProcessesInfo 共用）
//! 树构建：按 PPID 挂接父节点；父不在集合（孤儿）与成环节点提升为根，保证全部节点可见
//! 风险标记：中间件进程拉起命令行进程 = 高危（Web 入口执行）；临时目录路径 = 高危；黑客工具名 = 中危

use serde_json::{json, Value};
use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct Node {
    pub pid: i64,
    pub ppid: i64,
    pub label: String, // 进程名（含路径截断展示）
    pub meta: Value,   // 原始记录（path/md5/user/time…）
    pub risk: u8,      // 0 无 / 1 中 / 2 高
    pub risk_note: String,
    pub children: Vec<Node>,
}

impl Drop for Node {
    fn drop(&mut self) {
        // CRS-05：嵌套 Vec<Node> 的默认 Drop 按层递归——深链（万级）析构即栈溢出；
        // 显式栈逐层取走 children（此时 children 已空，各节点 Drop 递归深度恒为 1）
        let mut stack: Vec<Node> = std::mem::take(&mut self.children);
        while let Some(mut n) = stack.pop() {
            stack.append(&mut n.children);
        }
    }
}

/// 中间件/服务入口进程（父）与命令执行程序（子）的组合视为高危
const WEB_PARENTS: &[&str] = &[
    "w3wp", "httpd", "nginx", "php-fpm", "php-cgi", "tomcat", "jboss", "websphere",
    "java", "sqlserver", "mysqld", "memcached", "redis-server", "finebi",
];
const CMD_CHILDREN: &[&str] = &[
    "cmd", "powershell", "pwsh", "certutil", "bitsadmin", "mshta", "wscript", "cscript",
    "rundll32", "regsvr32", "curl", "wget", "bash", "sh", "nc", "python", "perl",
];
/// 已知攻击工具名（中危）
const TOOL_NAMES: &[&str] = &[
    "psexec", "procdump", "mimikatz", "nmap", "masscan", "frpc", "npc", "nps",
    "chisel", "socat", "godzilla", "behinder", "cobaltstrike",
];

fn base_name(path_or_name: &str) -> String {
    let s = path_or_name.rsplit(['\\', '/']).next().unwrap_or(path_or_name);
    s.trim_end_matches(".exe").to_ascii_lowercase()
}

pub fn risk_of(path_or_name: &str, parent_label: &str) -> (u8, String) {
    let name = base_name(path_or_name);
    let lower = path_or_name.to_ascii_lowercase().replace('/', "\\");
    let parent = base_name(parent_label);

    if WEB_PARENTS.contains(&name.as_str()) {
        return (0, String::new()); // 中间件进程本身不算风险
    }
    if WEB_PARENTS.contains(&parent.as_str()) && CMD_CHILDREN.contains(&name.as_str()) {
        return (2, format!("中间件进程 {parent} 拉起命令执行程序 {name}"));
    }
    if lower.contains("\\temp\\") || lower.contains("\\users\\public\\") || lower.starts_with("\\tmp\\") || lower.starts_with("\\var\\tmp\\") || lower.starts_with("\\dev\\shm\\") {
        return (2, "程序位于临时/公共目录（常见落地路径）".into());
    }
    if TOOL_NAMES.iter().any(|t| name.contains(t)) {
        return (1, "进程名命中已知攻击工具特征".into());
    }
    (0, String::new())
}

/// 由扁平节点列表构建森林；返回（根列表, 总节点数）
pub fn build(mut nodes: Vec<Node>) -> (Vec<Node>, usize) {
    let total = nodes.len();
    let mut by_pid: HashMap<i64, usize> = HashMap::new();
    for (i, n) in nodes.iter().enumerate() {
        by_pid.insert(n.pid, i);
    }

    // 计算每个节点的父下标；孤儿（父不在集合 / PID 0 / 自指）标记为根
    let mut parent_idx: Vec<Option<usize>> = nodes
        .iter()
        .map(|n| {
            if n.ppid <= 0 {
                None
            } else {
                by_pid.get(&n.ppid).copied().filter(|&p| p != by_pid[&n.pid])
            }
        })
        .collect();

    // 环检测：三色标记一遍完成（0 未访问/1 当前链上/2 已完成）——
    // CRS-05：逐节点各自起链的老实现是 O(n²)（每节点重建 seen 向量），大快照下秒级卡顿
    let mut state = vec![0u8; nodes.len()];
    for i in 0..nodes.len() {
        if state[i] != 0 {
            continue;
        }
        let mut path: Vec<usize> = Vec::new();
        let mut cur = i;
        loop {
            if state[cur] == 1 {
                // 回到当前链上的节点 = 成环：切断该节点的父引用（链上其余节点成为指向环的尾巴，安全）
                parent_idx[cur] = None;
                break;
            }
            if state[cur] == 2 {
                break; // 汇入已处理完的链
            }
            state[cur] = 1;
            path.push(cur);
            match parent_idx[cur] {
                Some(p) if p != cur => cur = p,
                _ => break,
            }
        }
        for &n in &path {
            state[n] = 2;
        }
    }

    // 父节点的 risk 状态在挂接前算好：子先标记（需要父 label），父不依赖子
    for i in 0..nodes.len() {
        let (r, note) = {
            let parent_label = match parent_idx[i] {
                Some(p) => nodes[p].label.clone(),
                None => String::new(),
            };
            risk_of(&nodes[i].meta["path"].as_str().unwrap_or(&nodes[i].label), &parent_label)
        };
        nodes[i].risk = r;
        nodes[i].risk_note = note;
    }

    // 挂接：先把所有孩子按父分组再移出（避免双重借用）
    let mut children_of: HashMap<usize, Vec<usize>> = HashMap::new();
    for (i, p) in parent_idx.iter().enumerate() {
        if let Some(pi) = p {
            children_of.entry(*pi).or_default().push(i);
        }
    }

    // 组装：显式栈后序（CRS-05：深链递归会栈溢出——assemble/flatten 均改迭代）
    fn assemble(nodes: &[Node], children_of: &HashMap<usize, Vec<usize>>, roots: &[usize]) -> Vec<Node> {
        struct Frame {
            idx: usize,
            acc: Vec<Node>, // 已组装完成的子树
            kid: usize,     // 下一个待处理孩子下标
        }
        let mut forest: Vec<Node> = Vec::new();
        for &r in roots {
            let mut stack: Vec<Frame> = vec![Frame { idx: r, acc: Vec::new(), kid: 0 }];
            while let Some(frame) = stack.last_mut() {
                let kids = children_of.get(&frame.idx).map(|v| v.as_slice()).unwrap_or(&[]);
                if frame.kid < kids.len() {
                    let next = kids[frame.kid];
                    frame.kid += 1;
                    stack.push(Frame { idx: next, acc: Vec::new(), kid: 0 });
                    continue;
                }
                let f = stack.pop().unwrap();
                let mut node = nodes[f.idx].clone();
                node.children = f.acc;
                match stack.last_mut() {
                    Some(p) => p.acc.push(node),
                    None => {
                        forest.push(node);
                        break;
                    }
                }
            }
        }
        forest
    }
    let roots: Vec<usize> = parent_idx.iter().enumerate().filter(|(_, p)| p.is_none()).map(|(i, _)| i).collect();
    let forest = assemble(&nodes, &children_of, &roots);
    (forest, total)
}

/// 树 → 扁平缩进行（前端直接渲染；"- " 层级前缀沿用经典取证表示法；显式栈防深链溢出）
pub fn flatten(node: &Node, depth: usize, out: &mut Vec<Value>) {
    let mut stack: Vec<(&Node, usize)> = vec![(node, depth)];
    while let Some((n, d)) = stack.pop() {
        out.push(json!({
            "depth": d,
            "pid": n.pid,
            "ppid": n.ppid,
            "label": n.label,
            "risk": n.risk,
            "riskNote": n.risk_note,
            "meta": n.meta,
        }));
        for c in n.children.iter().rev() {
            stack.push((c, d + 1));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(pid: i64, ppid: i64, path: &str) -> Node {
        Node {
            pid,
            ppid,
            label: base_name(path),
            meta: json!({ "path": path }),
            risk: 0,
            risk_note: String::new(),
            children: Vec::new(),
        }
    }

    #[test]
    fn tree_orphan_and_total() {
        let (forest, total) = build(vec![n(1, 0, "system"), n(2, 1, "a.exe"), n(3, 99, "orphan.exe")]);
        assert_eq!(total, 3);
        assert_eq!(forest.len(), 2, "孤儿应提升为根");
        assert!(forest.iter().any(|r| r.pid == 1 && r.children.len() == 1));
    }

    #[test]
    fn cycle_promotes_root() {
        let (forest, total) = build(vec![n(1, 2, "a.exe"), n(2, 1, "b.exe")]);
        assert_eq!(total, 2);
        assert!(forest.len() >= 1, "环被切断后不丢节点");
        let mut flat = Vec::new();
        for r in &forest {
            flatten(r, 0, &mut flat);
        }
        assert_eq!(flat.len(), total);
    }

    #[test]
    fn risk_marking() {
        assert_eq!(risk_of("c:\\windows\\w3wp.exe", "").0, 0);
        let (r, note) = risk_of("c:\\windows\\system32\\cmd.exe", "c:\\www\\w3wp.exe");
        assert_eq!(r, 2);
        assert!(note.contains("w3wp"));
        assert_eq!(risk_of("c:\\users\\public\\svctest.exe", "explorer.exe").0, 2);
        assert_eq!(risk_of("/tmp/worker", "/bin/bash").0, 2);
        assert_eq!(risk_of("/dev/shm/worker", "/bin/bash").0, 2);
        assert_eq!(risk_of("c:\\tools\\mimikatz.exe", "explorer.exe").0, 1);
    }

    /// CRS-05：两万层单链不栈溢出（assemble/flatten 曾为递归实现）；节点全部保留
    #[test]
    fn deep_chain_no_stack_overflow() {
        let count = 20_000;
        let mut nodes = Vec::with_capacity(count);
        nodes.push(n(1, 0, "system"));
        for i in 2..=count {
            nodes.push(n(i as i64, (i - 1) as i64, "a.exe"));
        }
        let (forest, total) = build(nodes);
        assert_eq!(total, count);
        assert_eq!(forest.len(), 1);
        let mut flat = Vec::new();
        flatten(&forest[0], 0, &mut flat);
        assert_eq!(flat.len(), count, "扁平化不丢节点");
    }

    /// CRS-05：大快照（五万节点宽树）正常完成——O(n²) 环检测曾在该规模下秒级卡顿
    #[test]
    fn wide_tree_50k_nodes() {
        let count = 50_000;
        let mut nodes = Vec::with_capacity(count);
        nodes.push(n(1, 0, "system"));
        for i in 2..=count {
            nodes.push(n(i as i64, 1, "worker.exe"));
        }
        let (forest, total) = build(nodes);
        assert_eq!(total, count);
        assert_eq!(forest.len(), 1);
        assert_eq!(forest[0].children.len(), count - 1);
    }
}
