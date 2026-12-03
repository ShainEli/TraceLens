package io.tracelens.importer;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.LinkedHashMap;
import java.util.Map;

final class LegacyNamingMigration {
    static final String ARCHIVE_RECEIPT = ".archive.sha256";
    static final String VERIFIED_MEMBERS = ".verified-members";
    private static final LinkOption NO_LINKS = LinkOption.NOFOLLOW_LINKS;
    private static final String LEGACY_ARCHIVE_RECEIPT = ".stage3-archive.sha256";
    private static final String LEGACY_VERIFIED_MEMBERS = ".stage4-verified-members";

    private static final Map<String, String> POSTGRES_TABLES = new LinkedHashMap<>();
    private static final Map<String, String> POSTGRES_INDEXES = new LinkedHashMap<>();
    private static final Map<String, String> POSTGRES_CONSTRAINT_PREFIXES = new LinkedHashMap<>();
    private static final Map<String, String> SQLITE_TABLES = new LinkedHashMap<>();

    static {
        POSTGRES_TABLES.put("stage3_batch_governance", "batch_governance");
        POSTGRES_TABLES.put("stage3_governance_request", "governance_request");
        POSTGRES_TABLES.put("stage3_middleware_rule_revision", "middleware_rule_revision");
        POSTGRES_TABLES.put("stage3_middleware_rules", "middleware_rules");
        POSTGRES_TABLES.put("stage3_export_artifacts", "export_artifacts");
        POSTGRES_TABLES.put("stage5_models", "analysis_models");
        POSTGRES_TABLES.put("stage5_windows_runs", "windows_analysis_runs");
        POSTGRES_TABLES.put("stage5_linux_runs", "linux_analysis_runs");
        POSTGRES_TABLES.put("stage5_edr_runs", "edr_analysis_runs");
        POSTGRES_TABLES.put("stage5_middleware_runs", "middleware_analysis_runs");
        POSTGRES_TABLES.put("stage5_database_runs", "database_analysis_runs");
        POSTGRES_TABLES.put("stage5_customer_runs", "customer_analysis_runs");
        POSTGRES_TABLES.put("stage5_customer_session", "customer_analysis_session");
        POSTGRES_TABLES.put("stage6_setting", "app_setting");

        POSTGRES_INDEXES.put("stage3_export_artifacts_expiry", "export_artifacts_expiry");
        POSTGRES_INDEXES.put("idx_stage5_windows_active", "idx_windows_analysis_active");
        POSTGRES_INDEXES.put("idx_stage5_linux_active", "idx_linux_analysis_active");
        POSTGRES_INDEXES.put("idx_stage5_edr_active", "idx_edr_analysis_active");
        POSTGRES_INDEXES.put("idx_stage5_middleware_active", "idx_middleware_analysis_active");
        POSTGRES_INDEXES.put("idx_stage5_database_active", "idx_database_analysis_active");
        POSTGRES_INDEXES.put("idx_stage5_customer_active", "idx_customer_analysis_active");
        POSTGRES_INDEXES.put("idx_stage5_customer_recent", "idx_customer_analysis_recent");

        POSTGRES_TABLES.forEach((legacy, current) -> POSTGRES_CONSTRAINT_PREFIXES.put(legacy, current));

        SQLITE_TABLES.put("stage4_operation", "collab_operation");
        SQLITE_TABLES.put("stage4_trace_record", "trace_record");
        SQLITE_TABLES.put("stage4_report", "collab_report");
        SQLITE_TABLES.put("stage4_ioc_job", "ioc_job");
        SQLITE_TABLES.put("stage4_ioc_history_scope", "ioc_history_scope");
        SQLITE_TABLES.put("stage4_request", "collab_request");
    }

    private LegacyNamingMigration() {}

    static void migratePostgres(Connection connection) throws SQLException {
        renamePostgresSchema(connection, "stage3_retained", "retained");
        for (var entry : POSTGRES_TABLES.entrySet()) {
            renamePostgresRelation(connection, "TABLE", entry.getKey(), entry.getValue());
        }
        renamePostgresConstraints(connection);
        for (var entry : POSTGRES_INDEXES.entrySet()) {
            renamePostgresRelation(connection, "INDEX", entry.getKey(), entry.getValue());
        }
    }

    static void migrateSqlite(Connection connection) throws SQLException {
        for (var entry : SQLITE_TABLES.entrySet()) {
            String legacy = entry.getKey();
            String current = entry.getValue();
            if (!sqliteTableExists(connection, legacy)) continue;
            if (sqliteTableExists(connection, current)) throw collision(current);
            try (var sql = connection.createStatement()) {
                sql.execute("ALTER TABLE " + legacy + " RENAME TO " + current);
            }
        }
    }

    static void migrateCacheMarkers(Path directory) throws IOException {
        if (!Files.isDirectory(directory, NO_LINKS)) return;
        moveMarker(directory, LEGACY_ARCHIVE_RECEIPT, ARCHIVE_RECEIPT);
        moveMarker(directory, LEGACY_VERIFIED_MEMBERS, VERIFIED_MEMBERS);
    }

    static boolean reservedArchiveEntry(String name) {
        return ARCHIVE_RECEIPT.equals(name) || VERIFIED_MEMBERS.equals(name)
                || LEGACY_ARCHIVE_RECEIPT.equals(name) || LEGACY_VERIFIED_MEMBERS.equals(name);
    }

    static Path prepareReportDirectory(Path directory) throws IOException {
        Path legacy = directory.resolveSibling("stage4-reports");
        if (Files.exists(legacy, NO_LINKS)) {
            if (!Files.isDirectory(legacy, NO_LINKS)) throw new IOException("Invalid legacy report directory");
            if (Files.exists(directory, NO_LINKS)) throw new IOException("Both legacy and current report directories exist");
            Files.move(legacy, directory, StandardCopyOption.ATOMIC_MOVE);
        }
        return Files.createDirectories(directory).toRealPath();
    }

    private static void moveMarker(Path directory, String legacy, String current) throws IOException {
        Path source = directory.resolve(legacy);
        if (!Files.exists(source, NO_LINKS)) return;
        if (!Files.isRegularFile(source, NO_LINKS)) throw new IOException("Invalid legacy cache marker");
        Path target = directory.resolve(current);
        if (Files.exists(target, NO_LINKS)) throw new IOException("Both legacy and current cache markers exist");
        Files.move(source, target, StandardCopyOption.ATOMIC_MOVE);
    }

    private static void renamePostgresSchema(Connection connection, String legacy, String current) throws SQLException {
        boolean oldExists = postgresSchemaExists(connection, legacy);
        if (!oldExists) return;
        if (postgresSchemaExists(connection, current)) throw collision(current);
        try (var sql = connection.createStatement()) {
            sql.execute("ALTER SCHEMA " + legacy + " RENAME TO " + current);
        }
    }

    private static void renamePostgresRelation(Connection connection, String kind,
                                               String legacy, String current) throws SQLException {
        if (!postgresRelationExists(connection, legacy)) return;
        if (postgresRelationExists(connection, current)) throw collision(current);
        try (var sql = connection.createStatement()) {
            sql.execute("ALTER " + kind + " " + legacy + " RENAME TO " + current);
        }
    }

    private static void renamePostgresConstraints(Connection connection) throws SQLException {
        var constraints = new LinkedHashMap<String, String>();
        try (var sql = connection.createStatement(); var rows = sql.executeQuery(
                "SELECT conname, conrelid::regclass::text FROM pg_constraint WHERE connamespace=CAST(current_schema() AS regnamespace)")) {
            while (rows.next()) constraints.put(rows.getString(1), rows.getString(2));
        }
        for (var constraint : constraints.entrySet()) {
            String legacy = constraint.getKey();
            String current = renamedConstraint(legacy);
            if (current.equals(legacy)) continue;
            String table = constraint.getValue();
            if (postgresConstraintExists(connection, table, current)) throw collision(current);
            try (var sql = connection.createStatement()) {
                sql.execute("ALTER TABLE " + table + " RENAME CONSTRAINT " + legacy + " TO " + current);
            }
        }
    }

    private static String renamedConstraint(String name) {
        for (var entry : POSTGRES_CONSTRAINT_PREFIXES.entrySet()) {
            if (name.startsWith(entry.getKey())) return entry.getValue() + name.substring(entry.getKey().length());
        }
        return name;
    }

    private static boolean postgresSchemaExists(Connection connection, String schema) throws SQLException {
        try (var sql = connection.prepareStatement(
                "SELECT EXISTS(SELECT 1 FROM information_schema.schemata WHERE schema_name=?)")) {
            sql.setString(1, schema);
            try (var rows = sql.executeQuery()) {
                rows.next();
                return rows.getBoolean(1);
            }
        }
    }

    private static boolean postgresRelationExists(Connection connection, String name) throws SQLException {
        try (var sql = connection.prepareStatement("SELECT to_regclass(?)")) {
            sql.setString(1, name);
            try (var rows = sql.executeQuery()) {
                rows.next();
                return rows.getString(1) != null;
            }
        }
    }

    private static boolean postgresConstraintExists(Connection connection, String table,
                                                    String name) throws SQLException {
        try (var sql = connection.prepareStatement(
                "SELECT EXISTS(SELECT 1 FROM pg_constraint WHERE conname=? AND conrelid=CAST(? AS regclass))")) {
            sql.setString(1, name);
            sql.setString(2, table);
            try (var rows = sql.executeQuery()) {
                rows.next();
                return rows.getBoolean(1);
            }
        }
    }

    private static boolean sqliteTableExists(Connection connection, String table) throws SQLException {
        try (var sql = connection.prepareStatement(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?)")) {
            sql.setString(1, table);
            try (var rows = sql.executeQuery()) {
                rows.next();
                return rows.getBoolean(1);
            }
        }
    }

    private static SQLException collision(String name) {
        return new SQLException("Legacy and current database objects both exist: " + name);
    }
}
