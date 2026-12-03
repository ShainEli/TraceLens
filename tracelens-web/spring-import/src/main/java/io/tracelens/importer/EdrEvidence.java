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
@ConditionalOnProperty(name = "TL_ANALYSIS_ENABLED", havingValue = "true")
class EdrEvidence {
    private final Workbench workbench;
    private final EdrProjection projection;
    private final ObjectMapper json;

    EdrEvidence(Workbench workbench, EdrProjection projection, ObjectMapper json) {
        this.workbench = workbench;
        this.projection = projection;
        this.json = json;
    }

    Evidence.Snapshot read(GovernanceCustody.Target target) throws IOException {
        if (!target.pg()) return read(target.local(), json.createObjectNode(), "sqlite");
        var scratch = Files.createTempDirectory("tracelens-edr-analysis-");
        try {
            var counts = projection.materializeAnalysis(target.uuid(), scratch);
            return read(scratch, json.createObjectNode().set("tableCounts", counts), "pg");
        } catch (SQLException | DataAccessException error) {
            throw new IOException("EDR analysis projection unavailable", error);
        } finally {
            Cache.cleanup(scratch);
        }
    }

    private Evidence.Snapshot read(Path directory, JsonNode arguments, String storage) throws IOException {
        var response = workbench.run("edr", directory, "analysis_evidence", arguments);
        var result = response.path("data");
        String markdown = result.path("markdown").textValue();
        var rowCount = result.path("rowCount");
        if (!"ready".equals(response.path("status").asText()) || markdown == null || markdown.isBlank()
                || !rowCount.isIntegralNumber() || !rowCount.canConvertToLong() || rowCount.longValue() <= 0) {
            throw new IOException("EDR analysis evidence unavailable");
        }
        byte[] bytes = markdown.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > Evidence.LIMIT) throw new IOException("EDR analysis evidence exceeds byte limit");
        try {
            return new Evidence.Snapshot(markdown, HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(bytes)), rowCount.longValue(), storage);
        } catch (NoSuchAlgorithmException error) {
            throw new IllegalStateException(error);
        }
    }
}
