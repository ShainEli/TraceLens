package io.tracelens.importer;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.web.server.ResponseStatusException;
import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class ImportContractTest {
    @Test void invalidDataJsonBecomesNull() {
        var mapper = new ObjectMapper();
        assertNull(BatchImportService.dataJson(mapper, "invalid"));
        assertNull(BatchImportService.dataJson(mapper, "{} {}"));
        assertNull(BatchImportService.dataJson(mapper, " "));
        assertEquals("{\"n\":3}", BatchImportService.dataJson(mapper, "{\"n\":3}"));
    }

    @Test void onlyExistingRelativeFilesAreAccepted(@TempDir Path dir) throws Exception {
        Files.writeString(dir.resolve("row"), "");
        assertEquals(dir.resolve("row").toRealPath(), BatchImportService.regularFile(dir, "row"));
        for (var invalid : List.of("../row", "evidence/../row", "C:/data", "/absolute", "a\\row", "absent")) {
            assertThrows(java.io.IOException.class, () -> BatchImportService.regularFile(dir, invalid));
        }
    }

    @Test void longDiagnosticDoesNotHideFollowingRecord() throws Exception {
        var input = ("a".repeat(4097) + "\nshort\nlast").getBytes(StandardCharsets.UTF_8);
        var lines = new ArrayList<String>();
        ParserRunner.lines(new ByteArrayInputStream(input), lines::add);
        assertEquals(List.of("short", "last"), lines);
    }

    @Test void internalEndpointRequiresCorrectTokenBeforeTaskLookup() {
        var endpoint = new ImportController(null, null, null, null, null, null, "test-only");
        var failure = assertThrows(ResponseStatusException.class, () -> endpoint.upload(
                UUID.randomUUID(), "Bearer wrong", new ImportController.Request("row", "worker")));
        assertEquals(401, failure.getStatusCode().value());
    }

    @Test void windowsQueriesRejectMissingOrIncorrectTokenBeforeServiceAccess() throws Exception {
        String path = "/internal/windows/" + UUID.randomUUID() + "/events";
        var mvc = org.springframework.test.web.servlet.setup.MockMvcBuilders.standaloneSetup(
                new ImportController(null, null, null, null, null, null, "test-only")).build();
        mvc.perform(get("/internal/windows/batches")).andExpect(status().isUnauthorized());
        mvc.perform(get(path + "/1").header("Authorization", "Bearer wrong")).andExpect(status().isUnauthorized());
        mvc.perform(post(path).header("Authorization", "Bearer wrong").contentType("application/json")
                .content("{\"page\":1,\"perPage\":10}")).andExpect(status().isUnauthorized());
    }

    @Test void linuxUploadRequiresBearerBeforeLookup() throws Exception {
        var mvc = org.springframework.test.web.servlet.setup.MockMvcBuilders.standaloneSetup(
                new ImportController(null, null, null, null, null, null, "test-only")).build();
        String path = "/internal/linux/" + UUID.randomUUID();
        String body = "{\"source\":\"result.linux\",\"claim\":\"replica\"}";
        mvc.perform(post(path).contentType("application/json").content(body)).andExpect(status().isUnauthorized());
        mvc.perform(post(path).header("Authorization", "Bearer wrong").contentType("application/json").content(body))
                .andExpect(status().isUnauthorized());
    }

    @Test void middlewareUploadRequiresBearerAndDispatchesTheClaim() throws Exception {
        var id = UUID.randomUUID();
        var request = new ImportController.Request(id + "/site.log", "replica");
        var calls = new ArrayList<ImportController.Request>();
        var importer = new BatchImportService(null, null, new ObjectMapper(), Path.of("."), "") {
            @Override com.fasterxml.jackson.databind.JsonNode run(BatchImportService.Module module, UUID taskId,
                                                                  ImportController.Request actual) {
                assertEquals("middleware", module.key);
                assertEquals(id, taskId);
                calls.add(actual);
                return null;
            }
        };
        var mvc = org.springframework.test.web.servlet.setup.MockMvcBuilders.standaloneSetup(
                new ImportController(importer, null, null, null, null, null, "test-only")).build();
        String path = "/internal/middleware/" + id;
        String body = new ObjectMapper().writeValueAsString(request);
        mvc.perform(post(path).contentType("application/json").content(body)).andExpect(status().isUnauthorized());
        mvc.perform(post(path).header("Authorization", "Bearer wrong").contentType("application/json").content(body))
                .andExpect(status().isUnauthorized());
        mvc.perform(post(path).header("Authorization", "Bearer test-only").contentType("application/json").content(body))
                .andExpect(status().isNoContent());
        assertEquals(List.of(request), calls);
    }

    @Test void edrUploadRequiresBearerAndDispatchesTheClaim() throws Exception {
        var id = UUID.randomUUID();
        var request = new ImportController.Request(id + "/edr.db", "replica");
        var calls = new ArrayList<ImportController.Request>();
        var importer = new BatchImportService(null, null, new ObjectMapper(), Path.of("."), "") {
            @Override com.fasterxml.jackson.databind.JsonNode run(BatchImportService.Module module, UUID taskId,
                                                                  ImportController.Request actual) {
                assertEquals("edr", module.key);
                assertEquals(id, taskId);
                calls.add(actual);
                return null;
            }
        };
        var mvc = org.springframework.test.web.servlet.setup.MockMvcBuilders.standaloneSetup(
                new ImportController(importer, null, null, null, null, null, "test-only")).build();
        String path = "/internal/edr/" + id;
        String body = new ObjectMapper().writeValueAsString(request);
        mvc.perform(post(path).contentType("application/json").content(body)).andExpect(status().isUnauthorized());
        mvc.perform(post(path).header("Authorization", "Bearer test-only").contentType("application/json").content(body))
                .andExpect(status().isNoContent());
        assertEquals(List.of(request), calls);
    }

    @Test void linuxQueriesRequireBearerBeforeServiceAccess() throws Exception {
        var mvc = org.springframework.test.web.servlet.setup.MockMvcBuilders.standaloneSetup(
                new ImportController(null, null, null, null, null, null, "test-only")).build();
        mvc.perform(get("/internal/linux/batches")).andExpect(status().isUnauthorized());
        mvc.perform(post("/internal/linux/" + UUID.randomUUID() + "/events")
                .header("Authorization", "Bearer wrong").contentType("application/json")
                .content("{\"page\":1,\"perPage\":10}")).andExpect(status().isUnauthorized());
    }

    @Test void middlewareQueriesRequireBearerBeforeServiceAccess() throws Exception {
        var mvc = org.springframework.test.web.servlet.setup.MockMvcBuilders.standaloneSetup(
                new ImportController(null, null, null, null, null, null, "test-only")).build();
        mvc.perform(get("/internal/middleware/batches")).andExpect(status().isUnauthorized());
        String path = "/internal/middleware/" + UUID.randomUUID();
        for (var endpoint : List.of("/events", "/errors")) {
            mvc.perform(post(path + endpoint).header("Authorization", "Bearer wrong")
                    .contentType("application/json").content("{\"page\":1,\"perPage\":10}"))
                    .andExpect(status().isUnauthorized());
        }
    }

    @Test void databaseQueriesRequireBearerBeforeServiceAccess() throws Exception {
        var mvc = org.springframework.test.web.servlet.setup.MockMvcBuilders.standaloneSetup(
                new ImportController(null, null, null, null, null, null, "test-only")).build();
        mvc.perform(get("/internal/database/batches")).andExpect(status().isUnauthorized());
        mvc.perform(post("/internal/database/" + UUID.randomUUID() + "/events")
                .header("Authorization", "Bearer wrong").contentType("application/json")
                .content("{\"page\":1,\"perPage\":10}")).andExpect(status().isUnauthorized());
    }

    @Test void endpointReturnsOnlyFixedCategoriesForEvidenceBearingErrors() throws Exception {
        var importer = new BatchImportService(null, null, new ObjectMapper(), Path.of("."), "") {
            @Override com.fasterxml.jackson.databind.JsonNode run(BatchImportService.Module module, UUID id, ImportController.Request request) throws Exception {
                if ("db".equals(request.source())) {
                    throw new org.springframework.jdbc.BadSqlGrammarException("test", "PRIVATE-EVIDENCE",
                            new java.sql.SQLException("PRIVATE-EVIDENCE"));
                }
                throw new java.io.IOException("PRIVATE-EVIDENCE");
            }
        };
        var mvc = org.springframework.test.web.servlet.setup.MockMvcBuilders.standaloneSetup(
                new ImportController(importer, null, null, null, null, null, "test")).build();
        for (var source : List.of("db", "file")) {
            var response = mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders
                    .post("/internal/windows/" + UUID.randomUUID()).header("Authorization", "Bearer test")
                    .contentType("application/json").content("{\"source\":\"" + source + "\",\"claim\":\"replica\"}"))
                    .andReturn().getResponse();
            assertEquals("db".equals(source) ? 500 : 422, response.getStatus());
            assertEquals("db".equals(source) ? "DATABASE_ERROR" : "INVALID_ARTIFACT", response.getContentAsString());
        }
    }
}
