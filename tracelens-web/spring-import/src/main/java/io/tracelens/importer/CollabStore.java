package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.UUID;
import org.springframework.beans.factory.InitializingBean;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

@Component
@ConditionalOnExpression("'${TL_COLLAB_PHASE:off}' != 'off'")
class CollabStore implements InitializingBean {
    private static final LinkOption NO_LINKS = LinkOption.NOFOLLOW_LINKS;
    interface Query<T> { T run(Connection connection) throws SQLException; }

    final ObjectMapper json;
    private final Path database;

    CollabStore(ObjectMapper json, @Value("${TL_PILOT_DATA}") Path root) {
        this.json = json;
        this.database = root.toAbsolutePath().normalize().resolve("db/note.db");
    }

    @Override public void afterPropertiesSet() {
        write(connection -> {
            LegacyNamingMigration.migrateSqlite(connection);
            try (var sql = connection.createStatement()) {
                sql.execute("""
                        CREATE TABLE IF NOT EXISTS note (
                          id INTEGER PRIMARY KEY AUTOINCREMENT,
                          victimHost TEXT,attackMachine TEXT,attackMethod TEXT,attackTime TEXT,
                          aiConclusion TEXT,manualConclusion TEXT, owner TEXT, customer_id INTEGER)
                        """);
                sql.execute("""
                        CREATE TABLE IF NOT EXISTS ioc_history (
                          id INTEGER PRIMARY KEY AUTOINCREMENT, ioc TEXT NOT NULL, model_type TEXT,
                          content TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')), owner TEXT)
                        """);
                sql.execute("""
                        CREATE TABLE IF NOT EXISTS collab_operation (
                          id TEXT PRIMARY KEY, actor TEXT NOT NULL, kind TEXT NOT NULL,
                          target TEXT NOT NULL, detail TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)
                        """);
                sql.execute("""
                        CREATE TABLE IF NOT EXISTS trace_record (
                          id TEXT PRIMARY KEY, customer_id INTEGER NOT NULL, actor TEXT NOT NULL,
                          body TEXT NOT NULL, sources TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)
                        """);
                sql.execute("""
                        CREATE TABLE IF NOT EXISTS collab_report (
                          id TEXT PRIMARY KEY, customer_id INTEGER NOT NULL, actor TEXT NOT NULL,
                          body TEXT NOT NULL, sources TEXT NOT NULL, note_ids TEXT NOT NULL,
                          created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)
                        """);
                sql.execute("""
                        CREATE TABLE IF NOT EXISTS ioc_job (
                          id TEXT PRIMARY KEY, actor TEXT NOT NULL, body TEXT NOT NULL,
                          created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)
                        """);
                sql.execute("CREATE TABLE IF NOT EXISTS ioc_history_scope(id INTEGER PRIMARY KEY, customer_id INTEGER NOT NULL)");
                sql.execute("""
                        CREATE TABLE IF NOT EXISTS collab_request (
                          actor TEXT NOT NULL, request_id TEXT NOT NULL, kind TEXT NOT NULL, fingerprint TEXT NOT NULL,
                          response TEXT NOT NULL, PRIMARY KEY(actor,request_id))
                        """);
                sql.execute("""
                        CREATE TABLE IF NOT EXISTS investigation_view (
                          id INTEGER PRIMARY KEY AUTOINCREMENT,
                          name TEXT NOT NULL, remark TEXT,
                          path TEXT NOT NULL, query TEXT NOT NULL DEFAULT '',
                          owner TEXT NOT NULL, customer_id INTEGER,
                          created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')))
                        """);
                // 主机注册表（桌面端 H0 同构）：实体档案命中时经此查主机名。全新部署此前缺这两张表，
                // 导致 entity_profile 有命中即 503（WEB-001）；启动幂等补建根治。
                sql.execute("""
                        CREATE TABLE IF NOT EXISTS host (
                          id INTEGER PRIMARY KEY AUTOINCREMENT,
                          name TEXT NOT NULL UNIQUE, remark TEXT,
                          first_seen INTEGER NOT NULL DEFAULT 0, last_seen INTEGER NOT NULL DEFAULT 0,
                          created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')))
                        """);
                sql.execute("""
                        CREATE TABLE IF NOT EXISTS host_batch (
                          id INTEGER PRIMARY KEY AUTOINCREMENT,
                          host_id INTEGER NOT NULL, module TEXT NOT NULL, batch_id TEXT NOT NULL,
                          UNIQUE(module, batch_id))
                        """);
            }
            return null;
        });
    }

    <T> T read(Query<T> task) {
        try (var connection = connect(true)) {
            connection.setAutoCommit(false);
            T output = task.run(connection);
            connection.commit();
            return output;
        } catch (SQLException error) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Collaboration store unavailable", error);
        }
    }

    synchronized <T> T write(Query<T> task) {
        try (var connection = connect(false)) {
            connection.setAutoCommit(false);
            try {
                T output = task.run(connection);
                connection.commit();
                return output;
            } catch (RuntimeException | SQLException failure) {
                connection.rollback();
                throw failure;
            }
        } catch (SQLException error) {
            if (error.getErrorCode() == 19) throw new ResponseStatusException(HttpStatus.CONFLICT, "Conflicting record", error);
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Collaboration store unavailable", error);
        }
    }

    private Connection connect(boolean readOnly) throws SQLException {
        if (!Files.isDirectory(database.getParent(), NO_LINKS) || !Files.isRegularFile(database, NO_LINKS)) {
            throw new SQLException("Missing collaboration database");
        }
        for (String suffix : new String[]{"-wal", "-shm", "-journal"}) {
            if (Files.isSymbolicLink(database.resolveSibling(database.getFileName() + suffix))) {
                throw new SQLException("Invalid SQLite sidecar");
            }
        }
        Connection connection = DriverManager.getConnection("jdbc:sqlite:" + database.toUri().toASCIIString()
                + (readOnly ? "?mode=ro" : "?mode=rw"));
        try (var sql = connection.createStatement()) {
            sql.execute("PRAGMA busy_timeout=5000");
            sql.execute("PRAGMA trusted_schema=OFF");
            if (readOnly) sql.execute("PRAGMA query_only=ON");
        } catch (SQLException failure) {
            connection.close();
            throw failure;
        }
        return connection;
    }

    static PreparedStatement statement(Connection connection, String sql, Object... values) throws SQLException {
        var statement = connection.prepareStatement(sql);
        try {
            for (int i = 0; i < values.length; i++) statement.setObject(i + 1, values[i]);
            return statement;
        } catch (SQLException error) {
            statement.close();
            throw error;
        }
    }

    static int change(Connection connection, String sql, Object... params) throws SQLException {
        try (var query = statement(connection, sql, params)) { return query.executeUpdate(); }
    }

    ArrayNode rows(Connection connection, String sql, Object... params) throws SQLException {
        var rows = json.createArrayNode();
        try (var query = statement(connection, sql, params); ResultSet result = query.executeQuery()) {
            while (result.next()) {
                var node = rows.addObject();
                for (int i = 1; i <= result.getMetaData().getColumnCount(); i++) {
                    node.set(result.getMetaData().getColumnLabel(i), json.valueToTree(result.getObject(i)));
                }
            }
        }
        return rows;
    }

    long insert(Connection connection, String sql, Object... params) throws SQLException {
        change(connection, sql, params);
        return rows(connection, "SELECT last_insert_rowid() id").get(0).path("id").longValue();
    }

    void audit(Connection connection, String actor, String action, String target, JsonNode detail) throws SQLException {
        change(connection, "INSERT INTO collab_operation(id,actor,kind,target,detail) VALUES (?,?,?,?,?)",
                UUID.randomUUID().toString(), actor, action, target, detail.toString());
    }

    ObjectNode object(String stored) {
        try {
            return (ObjectNode) json.readTree(stored);
        } catch (java.io.IOException error) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Malformed collaboration record", error);
        }
    }
}
