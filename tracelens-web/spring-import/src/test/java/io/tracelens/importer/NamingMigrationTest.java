package io.tracelens.importer;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class NamingMigrationTest {
    @TempDir Path root;

    @Test
    void sqliteLegacyCollaborationTablesMigrateAndRemainIdempotent() throws Exception {
        Path database = root.resolve("db/note.db");
        Files.createDirectories(database.getParent());
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + database);
             var sql = connection.createStatement()) {
            sql.execute("CREATE TABLE stage4_operation(id TEXT PRIMARY KEY,actor TEXT,kind TEXT,target TEXT,detail TEXT,created_at TEXT)");
            sql.execute("INSERT INTO stage4_operation VALUES('operation-1','alice','create','customer','{}','now')");
            sql.execute("CREATE TABLE stage4_trace_record(id TEXT PRIMARY KEY,customer_id INTEGER,actor TEXT,body TEXT,sources TEXT,created_at TEXT)");
            sql.execute("INSERT INTO stage4_trace_record VALUES('trace-1',61,'alice','trace','[]','now')");
            sql.execute("CREATE TABLE stage4_report(id TEXT PRIMARY KEY,customer_id INTEGER,actor TEXT,body TEXT,sources TEXT,note_ids TEXT,created_at TEXT)");
            sql.execute("INSERT INTO stage4_report VALUES('report-1',61,'alice','report','[]','[]','now')");
            sql.execute("CREATE TABLE stage4_ioc_job(id TEXT PRIMARY KEY,actor TEXT,body TEXT,created_at TEXT)");
            sql.execute("INSERT INTO stage4_ioc_job VALUES('ioc-1','alice','{}','now')");
            sql.execute("CREATE TABLE stage4_ioc_history_scope(id INTEGER PRIMARY KEY,customer_id INTEGER NOT NULL)");
            sql.execute("INSERT INTO stage4_ioc_history_scope VALUES(7,61)");
            sql.execute("CREATE TABLE stage4_request(actor TEXT,request_id TEXT,kind TEXT,fingerprint TEXT,response TEXT,PRIMARY KEY(actor,request_id))");
            sql.execute("INSERT INTO stage4_request VALUES('alice','request-1','create','hash','{}')");
        }

        new CollabStore(new ObjectMapper(), root).afterPropertiesSet();

        Map<String, String> expected = Map.of(
                "collab_operation", "operation-1",
                "trace_record", "trace-1",
                "collab_report", "report-1",
                "ioc_job", "ioc-1");
        for (var entry : expected.entrySet()) {
            assertTrue(sqliteTableExists(database, entry.getKey()), entry.getKey());
            assertEquals(entry.getValue(), sqliteScalar(database,
                    "SELECT id FROM " + entry.getKey() + " LIMIT 1"));
        }
        assertTrue(sqliteTableExists(database, "collab_request"));
        assertEquals("request-1", sqliteScalar(database, "SELECT request_id FROM collab_request"));
        assertTrue(sqliteTableExists(database, "ioc_history_scope"));
        assertEquals("7", sqliteScalar(database, "SELECT id FROM ioc_history_scope"));
        assertDoesNotThrow(() -> new CollabStore(new ObjectMapper(), root).afterPropertiesSet());
        assertEquals("1", sqliteScalar(database, "SELECT count(*) FROM collab_operation"));
    }

    @Test
    void sqliteMigrationRejectsSimultaneousLegacyAndCurrentTables() throws Exception {
        Path database = root.resolve("db/note.db");
        Files.createDirectories(database.getParent());
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + database);
             var sql = connection.createStatement()) {
            sql.execute("CREATE TABLE stage4_operation(id TEXT PRIMARY KEY)");
            sql.execute("CREATE TABLE collab_operation(id TEXT PRIMARY KEY)");
        }
        assertThrows(RuntimeException.class,
                () -> new CollabStore(new ObjectMapper(), root).afterPropertiesSet());
    }

    @Test
    void cachedLegacyMarkersMigrateWithoutFetchingTheBatchAgain() throws Exception {
        UUID id = UUID.randomUUID();
        Path cacheRoot = root.resolve("cache");
        Path target = cacheRoot.resolve("windows").resolve(id.toString());
        Files.createDirectories(target);
        Files.writeString(target.resolve(".stage3-archive.sha256"), "controlled-digest");
        Files.writeString(target.resolve(".stage4-verified-members"), "evidence/fixture.txt=abc123\n");
        Storage storage = mock(Storage.class);
        Cache cache = new Cache(storage, cacheRoot, "evidence");

        Path resolved = cache.batch("windows", id, id + "/batch.zip", () -> {});

        assertEquals(target.toRealPath(), resolved);
        assertTrue(Files.isRegularFile(target.resolve(".archive.sha256")));
        assertTrue(Files.isRegularFile(target.resolve(".verified-members")));
        assertEquals("abc123", Cache.memberHashes(target).getProperty("evidence/fixture.txt"));
        verifyNoInteractions(storage);
    }

    @Test
    void legacyReportDirectoryMovesToTheCurrentLocation() throws Exception {
        Path legacy = root.resolve("stage4-reports");
        Files.createDirectories(legacy);
        Files.writeString(legacy.resolve("incident.html"), "controlled-report");

        new Reports(null, null, null, null, null, null, null, root.resolve("reports"));

        assertTrue(Files.isRegularFile(root.resolve("reports/incident.html")));
        assertEquals("controlled-report", Files.readString(root.resolve("reports/incident.html")));
        assertFalse(Files.exists(legacy));
    }

    @Test
    @EnabledIfEnvironmentVariable(named = "TL_IMPORT_TEST_JDBC", matches = ".+")
    void postgresLegacyNamesMigrateBeforeTheNewSchemaAndRemainIdempotent() throws Exception {
        String schema = "naming_test_" + UUID.randomUUID().toString().replace("-", "");
        var admin = new DriverManagerDataSource(System.getenv("TL_IMPORT_TEST_JDBC"),
                System.getenv("SPRING_DATASOURCE_USERNAME"), System.getenv("SPRING_DATASOURCE_PASSWORD"));
        try (Connection connection = admin.getConnection(); var sql = connection.createStatement()) {
            sql.execute("CREATE SCHEMA " + schema);
        }
        var isolated = new DriverManagerDataSource(System.getenv("TL_IMPORT_TEST_JDBC"),
                System.getenv("SPRING_DATASOURCE_USERNAME"), System.getenv("SPRING_DATASOURCE_PASSWORD"));
        isolated.setSchema(schema);
        try {
            try (Connection connection = isolated.getConnection(); var sql = connection.createStatement()) {
                sql.execute("CREATE TABLE stage5_models(platform_id TEXT PRIMARY KEY,name TEXT NOT NULL,model TEXT NOT NULL,enabled BOOLEAN NOT NULL DEFAULT TRUE,revision BIGINT NOT NULL DEFAULT 1)");
                sql.execute("INSERT INTO stage5_models VALUES('controlled','Controlled','model',TRUE,3)");
                sql.execute("CREATE TABLE stage3_batch_governance(module TEXT,batch_key TEXT,revision BIGINT,patch JSONB,state TEXT,custody JSONB,risk_request UUID,risk_until TIMESTAMPTZ,PRIMARY KEY(module,batch_key))");
                sql.execute("INSERT INTO stage3_batch_governance VALUES('windows','controlled',2,'{}','active','{}',NULL,NULL)");
                sql.execute("CREATE TABLE stage6_setting(key TEXT PRIMARY KEY,value JSONB NOT NULL,revision BIGINT NOT NULL)");
                sql.execute("INSERT INTO stage6_setting VALUES('auto_risk','{\"enabled\":true}',4)");
            }
            ObjectProvider<Mode> analysis = mock(ObjectProvider.class);
            when(analysis.getIfAvailable()).thenReturn(new Mode("candidate", "A", true, true,
                    "windows", "write", "evidence", "reports", true, true, true));
            ObjectProvider<CustomerMode> customer = mock(ObjectProvider.class);
            when(customer.getIfAvailable()).thenReturn(new CustomerMode("candidate", "A", true, true,
                    "write", "evidence", "reports", true));

            new PilotSchema(isolated, "off", "off", analysis, customer).afterPropertiesSet();

            assertEquals("controlled", pgScalar(isolated, "SELECT platform_id FROM analysis_models"));
            assertEquals("controlled", pgScalar(isolated, "SELECT batch_key FROM batch_governance"));
            assertEquals("4", pgScalar(isolated, "SELECT revision FROM app_setting WHERE key='auto_risk'"));
            assertFalse(pgScalar(isolated, "SELECT to_regclass('stage5_models')").contains("stage5_models"));
            assertDoesNotThrow(() -> new PilotSchema(isolated, "off", "off", analysis, customer).afterPropertiesSet());
            assertEquals("1", pgScalar(isolated, "SELECT count(*) FROM analysis_models WHERE platform_id='controlled'"));
        } finally {
            try (Connection connection = admin.getConnection(); var sql = connection.createStatement()) {
                sql.execute("DROP SCHEMA IF EXISTS " + schema + " CASCADE");
            }
        }
    }

    @Test
    @EnabledIfEnvironmentVariable(named = "TL_IMPORT_TEST_JDBC", matches = ".+")
    void everyLegacyPostgresTableAndConstraintMigratesWithDataAndRollbackSupport() throws Exception {
        String schema = "naming_full_" + UUID.randomUUID().toString().replace("-", "");
        var admin = new DriverManagerDataSource(System.getenv("TL_IMPORT_TEST_JDBC"),
                System.getenv("SPRING_DATASOURCE_USERNAME"), System.getenv("SPRING_DATASOURCE_PASSWORD"));
        try (Connection connection = admin.getConnection(); var sql = connection.createStatement()) {
            sql.execute("CREATE SCHEMA " + schema);
        }
        var isolated = new DriverManagerDataSource(System.getenv("TL_IMPORT_TEST_JDBC"),
                System.getenv("SPRING_DATASOURCE_USERNAME"), System.getenv("SPRING_DATASOURCE_PASSWORD"));
        isolated.setSchema(schema);
        Map<String, String> tables = new LinkedHashMap<>();
        tables.put("stage3_batch_governance", "batch_governance");
        tables.put("stage3_governance_request", "governance_request");
        tables.put("stage3_middleware_rule_revision", "middleware_rule_revision");
        tables.put("stage3_middleware_rules", "middleware_rules");
        tables.put("stage3_export_artifacts", "export_artifacts");
        tables.put("stage5_models", "analysis_models");
        tables.put("stage5_windows_runs", "windows_analysis_runs");
        tables.put("stage5_linux_runs", "linux_analysis_runs");
        tables.put("stage5_edr_runs", "edr_analysis_runs");
        tables.put("stage5_middleware_runs", "middleware_analysis_runs");
        tables.put("stage5_database_runs", "database_analysis_runs");
        tables.put("stage5_customer_runs", "customer_analysis_runs");
        tables.put("stage5_customer_session", "customer_analysis_session");
        tables.put("stage6_setting", "app_setting");
        try {
            try (Connection connection = isolated.getConnection(); var sql = connection.createStatement()) {
                connection.setAutoCommit(false);
                for (String legacy : tables.keySet()) {
                    sql.execute("CREATE TABLE " + legacy + "(id TEXT PRIMARY KEY)");
                    sql.execute("INSERT INTO " + legacy + " VALUES('controlled')");
                }
                sql.execute("CREATE SCHEMA stage3_retained");
                LegacyNamingMigration.migratePostgres(connection);
                for (var entry : tables.entrySet()) {
                    assertEquals("controlled", scalar(connection, "SELECT id FROM " + entry.getValue()));
                    assertEquals("", scalar(connection, "SELECT to_regclass('" + entry.getKey() + "')"));
                }
                assertEquals("retained", scalar(connection,
                        "SELECT schema_name FROM information_schema.schemata WHERE schema_name='retained'"));
                assertEquals("", scalar(connection,
                        "SELECT conname FROM pg_constraint WHERE connamespace=CAST(current_schema() AS regnamespace) "
                                + "AND (conname LIKE 'stage3_%' OR conname LIKE 'stage5_%' OR conname LIKE 'stage6_%') LIMIT 1"));
                LegacyNamingMigration.migratePostgres(connection);
                connection.rollback();
            }
        } finally {
            try (Connection connection = admin.getConnection(); var sql = connection.createStatement()) {
                sql.execute("DROP SCHEMA IF EXISTS " + schema + " CASCADE");
            }
        }
    }

    private static String scalar(Connection connection, String query) throws SQLException {
        try (var sql = connection.createStatement(); var rows = sql.executeQuery(query)) {
            return rows.next() ? value(rows.getString(1)) : "";
        }
    }

    private static boolean sqliteTableExists(Path database, String table) throws SQLException {
        return !sqliteScalar(database, "SELECT name FROM sqlite_master WHERE type='table' AND name='" + table + "'").isEmpty();
    }

    private static String sqliteScalar(Path database, String query) throws SQLException {
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + database);
             var sql = connection.createStatement(); var rows = sql.executeQuery(query)) {
            return rows.next() ? value(rows.getString(1)) : "";
        }
    }

    private static String value(String value) {
        return value == null ? "" : value;
    }

    private static String pgScalar(DriverManagerDataSource source, String query) throws SQLException {
        try (Connection connection = source.getConnection(); var sql = connection.createStatement();
             var rows = sql.executeQuery(query)) {
            return rows.next() ? value(rows.getString(1)) : "";
        }
    }
}
