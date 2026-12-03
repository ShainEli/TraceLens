package io.tracelens.importer;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.Set;
import java.util.UUID;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

@Service
@ConditionalOnProperty(name = "TL_WORKBENCH_ENABLED", havingValue = "true")
class Projection {
    private final JdbcTemplate pg;

    Projection(JdbcTemplate pg) {
        this.pg = pg;
    }

    // The existing Rust readers own the reporting semantics. Only the scoped PG snapshot is
    // projected into this private, disposable SQLite directory.
    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ, timeout = 25)
    public void materialize(String module, UUID batch, Path scratch) throws SQLException {
        materialize(module, batch, scratch, false);
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ, timeout = 25)
    public long materializeMiddlewareAnalysis(UUID batch, Path scratch) throws SQLException {
        if (!Boolean.TRUE.equals(pg.queryForObject("""
                SELECT EXISTS (SELECT 1 FROM batch_events WHERE batch_id=? AND module='middleware' AND status='ready')
                """, Boolean.class, batch))) {
            throw new SQLException("Middleware batch is not ready");
        }
        long errorTotal = pg.queryForObject("SELECT count(*) FROM ev_middleware_errors WHERE batch_id=?", Long.class, batch);
        materialize("middleware", batch, scratch, true);
        return errorTotal;
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ, timeout = 25)
    public void materializeDatabaseAnalysis(UUID batch, Path scratch) throws SQLException {
        if (!Boolean.TRUE.equals(pg.queryForObject("""
                SELECT EXISTS (SELECT 1 FROM batch_events WHERE batch_id=? AND module='database' AND status='ready')
                """, Boolean.class, batch))) {
            throw new SQLException("Database log batch is not ready");
        }
        materialize("database", batch, scratch, false);
    }

    private void materialize(String module, UUID batch, Path scratch, boolean boundErrors) throws SQLException {
        boolean middleware = "middleware".equals(module);
        if (!middleware && !"database".equals(module)) throw new IllegalArgumentException("Unsupported evidence projection");
        Path file = scratch.resolve(middleware ? "log.db" : "db.db");
        try (var sqlite = DriverManager.getConnection("jdbc:sqlite:" + file)) {
            try (var setup = sqlite.createStatement()) {
                setup.execute("PRAGMA journal_mode=OFF");
                if (middleware) {
                    setup.execute("""
                            CREATE TABLE MiddlewareAccessLog (
                              id INTEGER PRIMARY KEY, 时间 INTEGER, 源IP TEXT, 源端口 INTEGER, 方法 TEXT,
                              URI BLOB, 状态码 INTEGER, 请求大小 INTEGER, 响应大小 INTEGER, 响应耗时 INTEGER,
                              Refer BLOB, UserAgent BLOB, 中间件类型 TEXT, XFF BLOB)
                            """);
                    setup.execute("""
                            CREATE TABLE MiddlewareErrorEvent (
                              id INTEGER PRIMARY KEY,file TEXT,line_no INTEGER,kind TEXT,ip TEXT,content TEXT)
                            """);
                } else {
                    setup.execute("""
                            CREATE TABLE database_event (
                              id INTEGER PRIMARY KEY,source TEXT,kind TEXT,time INTEGER,ip TEXT,
                              hostname TEXT,user TEXT,program TEXT,service TEXT,content TEXT,summary TEXT)
                            """);
                }
            }
            sqlite.setAutoCommit(false);
            if (middleware) {
                copy(batch, sqlite, """
                        SELECT id,time,source_ip,source_port,method,uri,status,request_size,response_size,response_time,
                               referer,user_agent,middleware_type,xff FROM ev_middleware WHERE batch_id=? ORDER BY id
                        """, "INSERT INTO MiddlewareAccessLog VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", Set.of(6, 11, 12, 14));
                copy(batch, sqlite, """
                        SELECT id,file,line_no,kind,ip,content FROM ev_middleware_errors WHERE batch_id=? ORDER BY id
                        """ + (boundErrors ? " LIMIT 3000" : ""),
                        "INSERT INTO MiddlewareErrorEvent VALUES (?,?,?,?,?,?)", Set.of());
            } else {
                copy(batch, sqlite, """
                        SELECT id,source,kind,time,ip,hostname,username,program,service,content,summary
                        FROM ev_database WHERE batch_id=? ORDER BY id
                        """, "INSERT INTO database_event VALUES (?,?,?,?,?,?,?,?,?,?,?)", Set.of());
            }
            sqlite.commit();
        }
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ, timeout = 25)
    public void materializeHostEvents(String module, UUID batch, Path file) throws SQLException {
        boolean windows = "windows".equals(module);
        if (!windows && !"linux".equals(module)) throw new IllegalArgumentException("Unsupported event projection");
        try (var sqlite = DriverManager.getConnection("jdbc:sqlite:" + file)) {
            try (var setup = sqlite.createStatement()) {
                setup.execute("PRAGMA journal_mode=OFF");
                setup.execute(windows ? """
                        CREATE TABLE windows_event (
                          id INTEGER PRIMARY KEY,time INTEGER,event_id INTEGER,provider TEXT,source_file TEXT,
                          summary TEXT,user TEXT,ip TEXT,login_type INTEGER,data_json TEXT)
                        """ : """
                        CREATE TABLE linux_event (
                          id INTEGER PRIMARY KEY,time INTEGER,source TEXT,path TEXT,content TEXT,summary TEXT,user TEXT,
                          kind TEXT,ip TEXT)
                        """);
            }
            sqlite.setAutoCommit(false);
            if (windows) {
                copy(batch, sqlite, """
                        SELECT id,time,event_id,provider,source_file,summary,username,ip,login_type,data_json::text FROM ev_windows
                        WHERE batch_id=? ORDER BY id
                        """, "INSERT INTO windows_event VALUES (?,?,?,?,?,?,?,?,?,?)", Set.of());
            } else {
                copy(batch, sqlite, """
                        SELECT id,time,source,path,content,summary,username,kind,ip FROM ev_linux
                        WHERE batch_id=? ORDER BY id
                        """, "INSERT INTO linux_event VALUES (?,?,?,?,?,?,?,?,?)", Set.of());
            }
            sqlite.commit();
        }
    }

    private void copy(UUID batch, Connection sqlite, String query, String insert, Set<Integer> blobs) throws SQLException {
        try (var output = sqlite.prepareStatement(insert)) {
            pg.query(connection -> {
                var select = connection.prepareStatement(query);
                select.setFetchSize(1024);
                select.setObject(1, batch);
                return select;
            }, result -> {
                int columns = result.getMetaData().getColumnCount();
                int pending = 0;
                while (result.next()) {
                    for (int column = 1; column <= columns; ++column) {
                        Object value = result.getObject(column);
                        if (blobs.contains(column) && value instanceof String text) {
                            output.setBytes(column, text.getBytes(StandardCharsets.UTF_8));
                        } else {
                            output.setObject(column, value);
                        }
                    }
                    output.addBatch();
                    if (++pending == 1024) {
                        output.executeBatch();
                        pending = 0;
                    }
                }
                if (pending != 0) output.executeBatch();
                return null;
            });
        }
    }
}
