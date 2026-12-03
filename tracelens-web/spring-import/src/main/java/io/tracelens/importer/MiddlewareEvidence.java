package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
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
class MiddlewareEvidence {
    private final Workbench workbench;
    private final Projection projection;
    private final ObjectMapper json;

    MiddlewareEvidence(Workbench workbench, Projection projection, ObjectMapper json) {
        this.workbench = workbench;
        this.projection = projection;
        this.json = json;
    }

    Evidence.Snapshot read(GovernanceCustody.Target target) throws IOException {
        if (!target.pg()) return read(target.local(), json.createObjectNode(), "sqlite");
        var scratch = Files.createTempDirectory("tracelens-middleware-analysis-");
        try {
            long errors = projection.materializeMiddlewareAnalysis(target.uuid(), scratch);
            return read(scratch, json.createObjectNode().put("errorTotal", errors), "pg");
        } catch (SQLException | DataAccessException error) {
            throw new IOException("Middleware evidence projection unavailable", error);
        } finally {
            Cache.cleanup(scratch);
        }
    }

    private Evidence.Snapshot read(Path directory, JsonNode args, String storage) throws IOException {
        for (String suffix : new String[]{"-wal", "-shm", "-journal"}) {
            if (Files.exists(directory.resolve("log.db" + suffix), java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("Middleware evidence snapshot has unresolved SQLite sidecars");
            }
        }
        var response = workbench.run("middleware", directory, "analysis_evidence", args);
        var result = response.path("data");
        String markdown = result.path("markdown").textValue();
        long access = result.path("access").asLong(-1);
        long errors = result.path("errors").asLong(-1);
        if (!"ready".equals(response.path("status").asText()) || markdown == null || markdown.isBlank()
                || access < 0 || errors < 0 || access + errors <= 0) {
            throw new IOException("Middleware batch evidence unavailable");
        }
        byte[] bytes = markdown.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > Evidence.LIMIT) throw new IOException("Middleware evidence exceeds byte limit");
        try {
            return new Evidence.Snapshot(markdown, HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(bytes)), access + errors, storage);
        } catch (NoSuchAlgorithmException error) {
            throw new IllegalStateException(error);
        }
    }
}
