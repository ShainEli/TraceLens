package io.tracelens.importer;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.SQLException;
import java.util.HexFormat;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.dao.DataAccessException;
import org.springframework.stereotype.Component;

@Component
@ConditionalOnProperty(name = {"TL_ANALYSIS_ENABLED", "TL_WORKBENCH_ENABLED"}, havingValue = "true")
class DatabaseEvidence {
    private final Workbench workbench;
    private final Projection projection;
    private final ObjectMapper json;

    DatabaseEvidence(Workbench workbench, Projection projection, ObjectMapper json) {
        this.workbench = workbench;
        this.projection = projection;
        this.json = json;
    }

    Evidence.Snapshot read(GovernanceCustody.Target target) throws IOException {
        if (!target.pg()) return read(target.local(), "sqlite");
        var scratch = Files.createTempDirectory("tracelens-database-analysis-");
        try {
            projection.materializeDatabaseAnalysis(target.uuid(), scratch);
            return read(scratch, "pg");
        } catch (SQLException | DataAccessException error) {
            throw new IOException("Database log evidence projection unavailable", error);
        } finally {
            Cache.cleanup(scratch);
        }
    }

    private Evidence.Snapshot read(Path directory, String storage) throws IOException {
        for (String suffix : new String[]{"-wal", "-shm", "-journal"}) {
            if (Files.exists(directory.resolve("db.db" + suffix), LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("Database evidence snapshot has unresolved SQLite sidecars");
            }
        }
        var response = workbench.run("database", directory, "analysis_evidence", json.createObjectNode());
        var data = response.path("data");
        String markdown = data.path("markdown").textValue();
        long count = data.path("rowCount").asLong(-1);
        if (!"ready".equals(response.path("status").asText()) || markdown == null || markdown.isBlank() || count <= 0) {
            throw new IOException("Database log batch evidence unavailable");
        }
        byte[] bytes = markdown.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > Evidence.LIMIT) throw new IOException("Database evidence exceeds byte limit");
        try {
            return new Evidence.Snapshot(markdown, HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(bytes)), count, storage);
        } catch (NoSuchAlgorithmException error) {
            throw new IllegalStateException(error);
        }
    }
}
