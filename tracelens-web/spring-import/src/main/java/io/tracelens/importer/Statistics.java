package io.tracelens.importer;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

@Service
@ConditionalOnProperty(name = "TL_WORKBENCH_ENABLED", havingValue = "true")
class Statistics {
    private static final Pattern SUSPICIOUS_CRON = Pattern.compile(
            "(curl|wget).{0,80}(\\|\\s*(ba)?sh|;-|&&)|/tmp/|/dev/shm|bash\\s+-c|nc\\s+-e|python\\s+-c|perl\\s+-e|chmod\\s+\\+x",
            Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE | Pattern.UNICODE_CHARACTER_CLASS);

    private final JdbcTemplate pg;

    Statistics(JdbcTemplate pg) {
        this.pg = pg;
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ, timeout = 25)
    public Map<String, Object> summarize(String module, UUID batch) {
        boolean windows = "windows".equals(module);
        String from = (windows ? " FROM ev_windows" : " FROM ev_linux") + " WHERE batch_id=?";
        // WEB-003：时间范围只计有效时间（time=0 为采集器未给出时间），与单机 TLSC-01 同口径
        var summary = pg.queryForObject("SELECT COUNT(*),COALESCE(MIN(nullif(time,0)),0),COALESCE(MAX(nullif(time,0)),0)" + from,
                (row, i) -> Map.of("total", row.getLong(1), "timeRange", List.of(row.getLong(2), row.getLong(3))), batch);
        var result = new LinkedHashMap<String, Object>();
        result.putAll(summary);
        if (windows) {
            result.put("byFile", rank("source_file", from, "", "2 DESC LIMIT 20", batch));
            result.put("topEventIds", rank("event_id::text", from, "", "2 DESC LIMIT 20", batch));
            result.put("failedLogonIps", rank("ip", from, " AND event_id=4625 AND ip IS NOT NULL", "2 DESC LIMIT 15", batch));
            result.put("topIps", rank("ip", from, " AND ip IS NOT NULL", "2 DESC LIMIT 15", batch));
            result.put("serviceInstalls", rank("summary", from, " AND event_id=7045", "MAX(time) DESC LIMIT 50", batch));
        } else {
            result.put("bySource", rank("source", from, "", "2 DESC LIMIT 20", batch));
            result.put("sshByIp", pg.query("""
                    SELECT ip, SUM(CASE WHEN content LIKE '%Accepted%' THEN 1 ELSE 0 END) AS ok,
                        SUM(CASE WHEN content LIKE '%Failed%' THEN 1 ELSE 0 END) AS fail
                    FROM ev_linux WHERE batch_id=? AND source='UserLoginInfo' AND ip IS NOT NULL
                    GROUP BY ip ORDER BY fail DESC,ok DESC LIMIT 20
                    """, (row, i) -> Map.of("ip", row.getString(1), "ok", row.getLong(2), "fail", row.getLong(3)), batch));
            result.put("webshells", rank("summary", from, " AND source='LinuxFilesinfo' AND kind='Webshell'",
                    "2 DESC LIMIT 100", batch));
            result.put("fileScanKinds", rank("kind", from, " AND source='LinuxFilesinfo'", "2 DESC LIMIT 10", batch));
            result.put("listeners", pg.query("SELECT content,COUNT(*)" + from
                            + " AND source='HostInfo' AND kind='Listen' GROUP BY content LIMIT 50",
                    (row, i) -> count(row.getString(1), row.getLong(2)), batch));
            var cron = pg.query("SELECT path,content" + from
                            + " AND source='CronJobsInfo' AND content <> ''",
                    (row, i) -> new Cron(row.getString(1), row.getString(2)), batch);
            result.put("suspiciousCron", cron.stream()
                    .filter(row -> SUSPICIOUS_CRON.matcher(row.content()).find())
                    .map(row -> {
                        var item = new LinkedHashMap<String, Object>();
                        item.put("path", row.path());
                        item.put("content", row.content().codePoints().limit(200)
                                .collect(StringBuilder::new, StringBuilder::appendCodePoint, StringBuilder::append).toString());
                        return item;
                    }).toList());
            result.put("suspiciousPersist", rank("path", from, " AND source='LnPersist' AND summary LIKE '⚠%'",
                    "2 DESC LIMIT 30", batch));
        }
        return result;
    }

    private record Cron(String path, String content) {}

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ, timeout = 25)
    public Map<String, Object> linuxHost(UUID batch) {
        Map<String, String> values = pg.query("""
                SELECT DISTINCT ON (kind) kind,content FROM ev_linux
                WHERE batch_id=? AND source='HostInfo' AND kind IN ('Hostname','OS','Uptime','IP') ORDER BY kind,id
                """, rows -> {
                    var fields = new LinkedHashMap<String, String>();
                    while (rows.next()) fields.put(rows.getString(1), rows.getString(2));
                    return fields;
                }, batch);
        String hostname = values.get("Hostname");
        if (hostname == null || hostname.isBlank()) {
            hostname = pg.queryForObject("SELECT hostname FROM batches WHERE id=?", String.class, batch);
        } else {
            hostname = hostname.strip();
        }
        var result = new LinkedHashMap<String, Object>();
        result.put("hostname", hostname == null ? "" : hostname);
        result.put("os", values.get("OS"));
        result.put("uptime", values.get("Uptime"));
        String addresses = values.get("IP");
        result.put("ips", addresses == null ? List.of()
                : Arrays.stream(addresses.split(",")).map(String::strip).filter(ip -> !ip.isEmpty()).toList());
        result.put("users", pg.queryForList("""
                SELECT DISTINCT username FROM ev_linux WHERE batch_id=? AND source='AccountAudit' AND username <> ''
                ORDER BY username LIMIT 500
                """, String.class, batch));
        result.put("listen", pg.queryForList("""
                SELECT content FROM (
                  SELECT content FROM ev_linux WHERE batch_id=? AND source='HostInfo' AND kind='Listen' ORDER BY id LIMIT 200
                ) sample WHERE content IS NOT NULL
                """, String.class, batch));
        return result;
    }

    private List<Map<String, Object>> rank(String field, String from, String predicates, String order, UUID batch) {
        return pg.query("SELECT " + field + ",COUNT(*)" + from + predicates
                        + " GROUP BY " + field + " ORDER BY " + order,
                (row, i) -> count(row.getString(1), row.getLong(2)), batch);
    }

    private static Map<String, Object> count(String value, long total) {
        return Map.of("value", value == null ? "" : value, "count", total);
    }
}
