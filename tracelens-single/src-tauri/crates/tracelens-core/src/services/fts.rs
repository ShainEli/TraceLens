//! FTS5 模糊搜索加速（C1）：trigram 子串索引。
//! 导入收尾各模块建虚表并填充；查询层 q≥3 字符且批次已建表时走 MATCH（子串语义、大小写不敏感、
//! 支持中文 3 字子串），否则回退原 LIKE 全表扫描——旧批次（无虚表）自动兼容。

/// 返回 FTS MATCH 短语参数；q 不足 3 字符、虚表不存在或异常时返回 None（调用方回退 LIKE）
pub fn phrase(conn: &rusqlite::Connection, q: &str, table: &str) -> Option<String> {
    if q.is_empty() || q.chars().count() < 3 {
        return None;
    }
    let has: bool = conn
        .query_row(
            "SELECT COUNT(*) > 0 FROM sqlite_master WHERE type='table' AND name=?1",
            [table],
            |r| r.get(0),
        )
        .unwrap_or(false);
    if !has {
        return None;
    }
    // trigram 短词语法 "…"（子串语义）；串内引号按 FTS 规则转义为双引号
    Some(format!("\"{}\"", q.replace('"', "\"\"")))
}

/// 用户可控模糊词 → LIKE 模式（P3：转义 % _ \，配套 SQL 端 `ESCAPE '\\'`）。
/// 值本身仍参数化绑定（无注入面），此处只消除用户输入里 %/_ 的通配符语义——
/// 搜「100%」不再命中 100x，搜「a_b」不再命中 axb。FTS MATCH 路径天然无此问题
pub fn like_pattern(q: &str) -> String {
    let mut out = String::with_capacity(q.len() + 2);
    out.push('%');
    for c in q.chars() {
        if matches!(c, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('%');
    out
}

/// FTS 命中行数
pub fn count(conn: &rusqlite::Connection, table: &str, source_table: &str, phrase: &str) -> rusqlite::Result<i64> {
    conn.query_row(
        &format!("SELECT COUNT(*) FROM {source_table} WHERE rowid IN (SELECT rowid FROM {table} WHERE {table} MATCH ?1)"),
        [phrase],
        |r| r.get(0),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// P3：%/_/\ 按字面匹配——配合 SQL 端 ESCAPE '\'，搜「100%」不命中 100x
    #[test]
    fn like_pattern_escapes_wildcards() {
        assert_eq!(like_pattern("100%"), "%100\\%%");
        assert_eq!(like_pattern("a_b"), "%a\\_b%");
        assert_eq!(like_pattern(r"back\slash"), r"%back\\slash%");
        assert_eq!(like_pattern("普通中文"), "%普通中文%");
    }
}
