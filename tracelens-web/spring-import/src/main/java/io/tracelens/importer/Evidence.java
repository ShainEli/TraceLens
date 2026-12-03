package io.tracelens.importer;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.HexFormat;
import javax.sql.DataSource;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

@Component
@ConditionalOnProperty(name = "TL_ANALYSIS_ENABLED", havingValue = "true")
class Evidence {
    static final int LIMIT = 96 * 1024;
    private static final String PRIORITY = "21,39,400,600,1102,1149,4104,4624,4625,4672,4688,4697,"
            + "4698,4702,4720,4722,4724,4726,4732,4740,7045";
    private static final String LINUX_PRIORITY = "'AccountAudit','CronJobsInfo','LnPersist','StartUpInfo',"
            + "'authorized_keysFileInfo','CommandHistory','HostInfo','NetworkConnectionInfo','ProcessesInfo',"
            + "'ServiceFilesInfo','LinuxFilesinfo','AuditLog','Syslog'";
    private final DataSource dataSource;
    private final ObjectMapper json;

    Evidence(DataSource dataSource, ObjectMapper json) {
        this.dataSource = dataSource;
        this.json = json;
    }

    record Snapshot(String prompt, String sha256, long eventCount, String storage) {}

    Snapshot read(GovernanceCustody.Target target) throws IOException {
        boolean pg = target.pg();
        String storage = pg ? "pg" : "sqlite";
        String table = pg ? "ev_windows" : "windows_event";
        String scope = pg ? " WHERE batch_id=?" : "";
        try (Connection connection = pg ? dataSource.getConnection() : DriverManager.getConnection(
                "jdbc:sqlite:" + target.local().resolve("win.db").toUri().toASCIIString() + "?mode=ro")) {
            if (pg) {
                connection.setReadOnly(true);
                connection.setTransactionIsolation(Connection.TRANSACTION_REPEATABLE_READ);
            }
            connection.setAutoCommit(false);
            var result = json.createObjectNode();
            result.put("storage", storage);
            long total;
            // WEB-003：与 Linux 同口径——统计无时间行数，时间范围用 nullif 排除 0（此前 Windows 用裸 min 被拉成 0）
            try (var count = connection.prepareStatement("SELECT count(*),"
                    + " count(CASE WHEN time=0 THEN 1 END), min(nullif(time,0)), max(nullif(time,0)) FROM " + table + scope)) {
                if (pg) count.setObject(1, target.uuid());
                count.setQueryTimeout(20);
                try (var rows = count.executeQuery()) {
                    rows.next();
                    total = rows.getLong(1);
                    result.put("eventCount", total).put("unknownTimeCount", rows.getLong(2));
                    result.set("firstTime", json.valueToTree(rows.getObject(3)));
                    result.set("lastTime", json.valueToTree(rows.getObject(4)));
                }
            }
            var counts = result.putArray("topEventIds");
            try (var groups = connection.prepareStatement("SELECT event_id, count(*) FROM " + table + scope
                    + " GROUP BY event_id ORDER BY 2 DESC, event_id LIMIT 20")) {
                if (pg) groups.setObject(1, target.uuid());
                groups.setQueryTimeout(20);
                try (var rows = groups.executeQuery()) {
                    while (rows.next()) {
                        var item = counts.addObject();
                        item.set("eventId", json.valueToTree(rows.getObject(1)));
                        item.put("count", rows.getLong(2));
                    }
                }
            }
            addSamples(connection, target, table, scope, result);
            connection.commit();
            return snapshot(result, total, storage);
        } catch (SQLException error) {
            throw new IOException("Windows evidence unavailable", error);
        }
    }

    Snapshot readLinux(GovernanceCustody.Target target) throws IOException {
        boolean pg = target.pg();
        String storage = pg ? "pg" : "sqlite";
        String table = pg ? "ev_linux" : "linux_event";
        String scope = pg ? " WHERE batch_id=?" : "";
        try (Connection connection = pg ? dataSource.getConnection() : DriverManager.getConnection(
                "jdbc:sqlite:" + target.local().resolve("linux.db").toUri().toASCIIString() + "?mode=ro")) {
            if (pg) {
                connection.setReadOnly(true);
                connection.setTransactionIsolation(Connection.TRANSACTION_REPEATABLE_READ);
            }
            connection.setAutoCommit(false);
            var result = json.createObjectNode().put("module", "linux").put("storage", storage)
                    .put("sourcePathAvailability", pg ? "per-row" : "unregistered");
            long total;
            try (var count = connection.prepareStatement("SELECT count(*),"
                    + " count(CASE WHEN time=0 THEN 1 END), min(nullif(time,0)), max(nullif(time,0)) FROM "
                    + table + scope)) {
                if (pg) count.setObject(1, target.uuid());
                count.setQueryTimeout(20);
                try (var rows = count.executeQuery()) {
                    rows.next();
                    total = rows.getLong(1);
                    if (total == 0) throw new IOException("Linux batch contains no event evidence");
                    result.put("eventCount", total).put("unknownTimeCount", rows.getLong(2));
                    result.set("firstTime", json.valueToTree(rows.getObject(3)));
                    result.set("lastTime", json.valueToTree(rows.getObject(4)));
                }
            }
            var counts = result.putArray("topSources");
            try (var groups = connection.prepareStatement("SELECT substr(source,1,80),count(*) FROM " + table + scope
                    + " GROUP BY source ORDER BY 2 DESC,source LIMIT 20")) {
                if (pg) groups.setObject(1, target.uuid());
                groups.setQueryTimeout(20);
                try (var rows = groups.executeQuery()) {
                    while (rows.next()) counts.addObject().put("source", rows.getString(1)).put("count", rows.getLong(2));
                }
            }
            addLinuxSamples(connection, target, table, scope, result);
            connection.commit();
            return snapshot(result, total, storage);
        } catch (SQLException error) {
            throw new IOException("Linux evidence unavailable", error);
        }
    }

    private Snapshot snapshot(ObjectNode result, long total, String storage) throws IOException {
        byte[] bytes = json.writeValueAsBytes(result);
        if (bytes.length > LIMIT) throw new IOException("Analysis evidence exceeds input limit");
        return new Snapshot(new String(bytes, StandardCharsets.UTF_8), digest(bytes), total, storage);
    }

    private void addLinuxSamples(Connection connection, GovernanceCustody.Target target, String table,
                                 String scope, ObjectNode result) throws SQLException, IOException {
        boolean pg = target.pg();
        String filter = pg ? " AND " : " WHERE ";
        String sourcePath = pg ? "substr(t.source_path,1,400)" : "NULL";
        String user = pg ? "t.username" : "t.user";
        String sql = """
                WITH recent AS (SELECT id FROM %1$s%2$s ORDER BY time DESC,id DESC LIMIT 20),
                sources AS (
                    SELECT id,row_number() OVER(PARTITION BY source ORDER BY time DESC,id DESC) AS seq
                    FROM %1$s%2$s%3$ssource IN (%4$s)
                ), logins AS (
                    SELECT id,row_number() OVER(PARTITION BY
                        CASE WHEN content LIKE '%%Accepted%%' THEN 1 ELSE 0 END ORDER BY time DESC,id DESC) AS seq
                    FROM %1$s%2$s%3$ssource='UserLoginInfo'
                    AND (content LIKE '%%Accepted%%' OR content LIKE '%%Failed%%')
                ), files AS (
                    SELECT id FROM %1$s%2$s%3$ssource='LinuxFilesinfo' AND kind='Webshell'
                    ORDER BY time DESC,id DESC LIMIT 5
                ), chosen AS (
                    SELECT id,min(precedence) AS precedence FROM (
                        SELECT id,0 AS precedence FROM logins WHERE seq<=5
                        UNION ALL SELECT id,0 FROM files
                        UNION ALL SELECT id,1 FROM sources WHERE seq<=4
                        UNION ALL SELECT id,2 FROM recent
                    ) samples GROUP BY id
                )
                SELECT t.id,t.time,substr(t.source,1,80),substr(t.kind,1,60),substr(t.hostname,1,100),
                    substr(%5$s,1,100),substr(t.ip,1,64),substr(t.path,1,300),%6$s,substr(t.summary,1,400)
                FROM chosen JOIN %1$s t ON t.id=chosen.id%7$s
                ORDER BY chosen.precedence,t.time DESC,t.id DESC LIMIT 87
                """.formatted(table, scope, filter, LINUX_PRIORITY, user, sourcePath, pg ? " WHERE t.batch_id=?" : "");
        readSamples(connection, target, sql, 5, result,
                "id", "time", "source", "kind", "hostname", "user", "ip", "path", "sourcePath", "summary");
    }

    private void addSamples(Connection connection, GovernanceCustody.Target target,
                            String table, String scope, ObjectNode result) throws SQLException, IOException {
        boolean pg = target.pg();
        String fields = "t.id,t.record_id,t.event_id,t.time,substr(t.channel,1,100),"
                + "substr(t.source_file,1,300)," + (pg ? "substr(t.source_path,1,400),substr(t.username,1,100)"
                : "NULL,substr(t.user,1,100)") + ",substr(t.ip,1,64),t.login_type,substr(t.summary,1,400)";
        String filter = pg ? " AND " : " WHERE ";
        String sql = "WITH recent AS (SELECT id FROM " + table + scope + " ORDER BY time DESC,id DESC LIMIT 20),"
                + " priority AS (SELECT id,row_number() OVER(PARTITION BY event_id ORDER BY time DESC,id DESC) rank"
                + " FROM " + table + scope + filter + "event_id IN (" + PRIORITY + ")),"
                + " sample AS (SELECT id,0 AS precedence FROM priority WHERE rank<=5 UNION ALL SELECT id,1 FROM recent),"
                + " chosen AS (SELECT id,min(precedence) AS precedence FROM sample GROUP BY id)"
                + " SELECT " + fields + " FROM chosen JOIN " + table + " t ON t.id=chosen.id"
                + (pg ? " WHERE t.batch_id=?" : "") + " ORDER BY chosen.precedence,t.time DESC,t.id DESC LIMIT 125";
        readSamples(connection, target, sql, 3, result, "id", "recordId", "eventId", "time", "channel", "sourceFile",
                "sourcePath", "user", "ip", "loginType", "summary");
    }

    private void readSamples(Connection connection, GovernanceCustody.Target target, String sql,
                             int parameters, ObjectNode result, String... fieldsInOrder)
            throws SQLException, IOException {
        var samples = result.putArray("samples");
        int bytes = json.writeValueAsBytes(result).length;
        boolean truncated = false;
        try (var statement = connection.prepareStatement(sql)) {
            if (target.pg()) for (int index = 1; index <= parameters; index++) statement.setObject(index, target.uuid());
            statement.setQueryTimeout(20);
            try (var rows = statement.executeQuery()) {
                while (rows.next()) {
                    var item = json.createObjectNode();
                    for (int index = 0; index < fieldsInOrder.length; index++) {
                        item.set(fieldsInOrder[index], json.valueToTree(rows.getObject(index + 1)));
                    }
                    bytes += json.writeValueAsBytes(item).length + 1;
                    if (bytes > LIMIT - 64) {
                        truncated = true;
                        break;
                    }
                    samples.add(item);
                }
            }
        }
        result.put("samplesTruncated", truncated);
    }

    private static String digest(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (NoSuchAlgorithmException error) {
            throw new IllegalStateException(error);
        }
    }
}
