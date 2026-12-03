package io.tracelens.importer;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.DriverManager;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.ArgumentMatchers;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.transaction.TransactionStatus;
import org.springframework.transaction.support.TransactionCallback;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

/**
 * Customer multi-host evidence must read legacy local SQLite batches, keep archived and ready
 * PostgreSQL members readable, and never present a bounded sample as the evidence total.
 */
class CustomerEvidenceTest {
    private static final long CUSTOMER = 61L;
    private static final String LEGACY = "analysis-fixture-customer-a-windows";
    private static final String POSTGRES = "analysis-fixture-customer-a-pg";
    private static final String LOCAL_MARKER = "synthetic legacy marker";
    private static final String PG_MARKER = "archived pg marker";

    private final ObjectMapper json = new ObjectMapper();

    @Test
    void legacyLocalSqliteMemberIsAvailableEvidence(@TempDir Path dir) throws Exception {
        Path database = windowsDatabase(dir, 3);
        byte[] frozen = Files.readAllBytes(database);
        var custody = mock(GovernanceCustody.class);
        when(custody.target("windows", LEGACY)).thenReturn(localTarget(dir));
        var evidence = new CustomerEvidence(new Readers(null), custody, json);

        var snapshot = evidence.read(customer(LEGACY), "", "");
        JsonNode source = source(snapshot.coverage(), LEGACY);

        assertEquals("available", source.path("status").asText());
        assertEquals("sqlite", snapshot.storage());
        assertEquals("sqlite", source.path("storage").asText());
        assertFalse(source.path("truncated").asBoolean());
        assertEquals(3, source.path("sampledRows").asInt());
        assertEquals(3, source.path("totalRows").asInt());
        assertTrue(snapshot.prompt().contains(LEGACY));
        assertTrue(snapshot.prompt().contains(LOCAL_MARKER));
        assertEquals(3L, snapshot.eventCount());
        assertArrayEquals(frozen, Files.readAllBytes(database));
    }

    @Test
    void truncatedMemberReportsTheSampleWithoutClaimingItIsTheTotal(@TempDir Path dir) throws Exception {
        windowsDatabase(dir, CustomerEvidence.MEMBER_LINES + 1);
        var custody = mock(GovernanceCustody.class);
        when(custody.target("windows", LEGACY)).thenReturn(localTarget(dir));
        var evidence = new CustomerEvidence(new Readers(null), custody, json);

        var snapshot = evidence.read(customer(LEGACY), "", "");
        JsonNode source = source(snapshot.coverage(), LEGACY);

        assertEquals(CustomerEvidence.MEMBER_LINES, source.path("sampledRows").asInt());
        assertAll(
                () -> assertTrue(source.path("truncated").asBoolean()),
                () -> assertTrue(source.path("totalRows").isNull(),
                        "truncated samples must not be published as the evidence total"));
        assertEquals(CustomerEvidence.MEMBER_LINES, snapshot.eventCount());
    }

    @Test
    void archivedPgMemberStaysReadableBesideLegacySqlite(@TempDir Path dir) throws Exception {
        windowsDatabase(dir, 2);
        var readers = new Readers(null);
        var custodian = mock(Readers.class);
        when(custodian.timeline(any(), any(), anyInt())).thenAnswer(call -> {
            Readers.Batch batch = call.getArgument(0);
            if (batch.pgId() != null) return new Readers.Timeline(List.of(row(7)), false);
            return readers.timeline(call.getArgument(0), call.getArgument(1), call.getArgument(2));
        });
        var custody = mock(GovernanceCustody.class);
        when(custody.target("windows", LEGACY)).thenReturn(localTarget(dir));
        when(custody.target("windows", POSTGRES)).thenReturn(new GovernanceCustody.Target(
                UUID.randomUUID(), true, "tl-batch/archive.zip", "archived", null, json.createObjectNode()));

        var snapshot = new CustomerEvidence(custodian, custody, json).read(customer(LEGACY, POSTGRES), "", "");
        JsonNode archived = source(snapshot.coverage(), POSTGRES);
        JsonNode legacy = source(snapshot.coverage(), LEGACY);

        assertEquals("available", archived.path("status").asText());
        assertEquals("mixed", snapshot.storage());
        assertEquals("pg", archived.path("storage").asText());
        assertEquals(1, archived.path("totalRows").asInt());
        assertEquals("available", legacy.path("status").asText());
        assertEquals("sqlite", legacy.path("storage").asText());
        assertTrue(snapshot.prompt().contains(PG_MARKER));
    }

    @Test
    void readyPgMemberIsAvailable() throws Exception {
        var custodian = mock(Readers.class);
        when(custodian.timeline(any(), any(), anyInt())).thenReturn(new Readers.Timeline(List.of(row(9)), false));
        var custody = mock(GovernanceCustody.class);
        when(custody.target("windows", POSTGRES)).thenReturn(new GovernanceCustody.Target(
                UUID.randomUUID(), true, "tl-batch/archive.zip", "ready", null, json.createObjectNode()));

        var snapshot = new CustomerEvidence(custodian, custody, json).read(customer(POSTGRES), "", "");
        JsonNode source = source(snapshot.coverage(), POSTGRES);

        assertEquals("available", source.path("status").asText());
        assertEquals("pg", snapshot.storage());
        assertEquals("pg", source.path("storage").asText());
        assertEquals(1, source.path("totalRows").asInt());
        assertTrue(snapshot.prompt().contains(PG_MARKER));
    }

    @Test
    void unresolvedMemberFailsHonestlyInsteadOfLabellingTheSessionPg() {
        var custodian = mock(Readers.class);
        var custody = mock(GovernanceCustody.class);
        when(custody.target("windows", POSTGRES))
                .thenThrow(new ResponseStatusException(HttpStatus.CONFLICT, "Batch is not ready"));

        var evidence = new CustomerEvidence(custodian, custody, json);
        var failure = assertThrows(IOException.class, () -> evidence.read(customer(POSTGRES), "", ""));

        assertEquals("Customer session evidence has no resolvable storage", failure.getMessage());
        verifyNoInteractions(custodian);
    }

    @Test
    void unresolvedMemberBesideReadableMemberKeepsTheResolvedStorage(@TempDir Path dir) throws Exception {
        windowsDatabase(dir, 2);
        var custody = mock(GovernanceCustody.class);
        when(custody.target("windows", LEGACY)).thenReturn(localTarget(dir));
        when(custody.target("windows", POSTGRES))
                .thenThrow(new ResponseStatusException(HttpStatus.CONFLICT, "Batch is not ready"));

        var snapshot = new CustomerEvidence(new Readers(null), custody, json)
                .read(customer(LEGACY, POSTGRES), "", "");
        JsonNode legacy = source(snapshot.coverage(), LEGACY);
        JsonNode unresolved = source(snapshot.coverage(), POSTGRES);

        assertEquals("sqlite", snapshot.storage());
        assertEquals("available", legacy.path("status").asText());
        assertEquals("unavailable", unresolved.path("status").asText());
        assertTrue(unresolved.path("storage").isNull(), "an unresolved member must not claim a storage");
        assertTrue(unresolved.path("totalRows").isNull());
    }

    @Test
    void mixedEvidenceStorageReachesTheSavedRunAudit(@TempDir Path dir) throws Exception {
        windowsDatabase(dir, 2);
        var readers = new Readers(null);
        var custodian = mock(Readers.class);
        when(custodian.timeline(any(), any(), anyInt())).thenAnswer(call -> {
            Readers.Batch batch = call.getArgument(0);
            if (batch.pgId() != null) return new Readers.Timeline(List.of(row(7)), false);
            return readers.timeline(call.getArgument(0), call.getArgument(1), call.getArgument(2));
        });
        var custody = mock(GovernanceCustody.class);
        when(custody.target("windows", LEGACY)).thenReturn(localTarget(dir));
        when(custody.target("windows", POSTGRES)).thenReturn(new GovernanceCustody.Target(
                UUID.randomUUID(), true, "tl-batch/archive.zip", "archived", null, json.createObjectNode()));
        var customer = customer(LEGACY, POSTGRES);
        var snapshot = new CustomerEvidence(custodian, custody, json).read(customer, "", "");
        assertEquals("mixed", snapshot.storage());

        var pg = mock(JdbcTemplate.class);
        var tx = mock(TransactionTemplate.class);
        when(tx.execute(ArgumentMatchers.<TransactionCallback<Object>>any())).thenAnswer(call -> {
            TransactionCallback<?> callback = call.getArgument(0);
            return callback.doInTransaction(mock(TransactionStatus.class));
        });
        var updates = new ArrayList<List<Object>>();
        when(pg.update(anyString(), any(), any(), any(), any())).thenAnswer(call -> {
            updates.add(flattened(call.getArguments()));
            return 1;
        });
        var session = mock(CustomerSession.class);
        when(session.nextRound(CUSTOMER)).thenReturn(4L);
        var scope = mock(CustomerScope.class);
        when(scope.snapshot("alice", CUSTOMER)).thenReturn(customer);
        var mode = mock(CustomerMode.class);
        when(mode.replica()).thenReturn("A");
        var runs = new CustomerRuns(pg, tx, json, null, mock(CustomerModel.class), mode, scope, session);
        var run = new CustomerRuns.Run("alice", CUSTOMER,
                new CustomerModel.Platform("fast", "Fast", "fast", true, 1L), UUID.randomUUID(), UUID.randomUUID(),
                Instant.now().getEpochSecond() + 300, "fusion", "", customer);
        when(pg.query(anyString(), ArgumentMatchers.<RowMapper<CustomerRuns.Live>>any(), any(), any(), any()))
                .thenReturn(List.of(new CustomerRuns.Live("running", null, "A", run.fence(), 1L, 1L, null,
                        true, 1L, Instant.now().getEpochSecond() + 8, "fusion", members(customer).toString(), "")));
        var report = new CustomerModel.Result("合成多主机结论", "Fast", "fast", 1L,
                snapshot.sha256(), snapshot.eventCount(), snapshot.storage(), snapshot.coverage(),
                json.createArrayNode(), false);

        var saved = ReflectionTestUtils.<ObjectNode>invokeMethod(runs, "save", run, report, json.createArrayNode());

        assertNotNull(saved);
        assertEquals(4L, saved.path("sessionRound").asLong());
        assertEquals("sqlite", source(saved.path("coverage"), LEGACY).path("storage").asText());
        assertEquals("pg", source(saved.path("coverage"), POSTGRES).path("storage").asText());
        String audit = null;
        for (List<Object> update : updates) {
            if (update.size() == 5 && "customer_analysis_run".equals(update.get(2))) audit = (String) update.get(4);
        }
        assertNotNull(audit, "the succeeded run must be audited");
        JsonNode detail = json.readTree(audit);
        assertEquals("mixed", detail.path("storage").asText());
        assertEquals(snapshot.eventCount(), detail.path("eventCount").asLong());
        assertEquals(snapshot.sha256(), detail.path("inputSha256").asText());
    }

    @Test
    void unknownStorageIsRejectedBeforeAnythingIsSaved() throws Exception {
        var customer = customer(LEGACY);
        var pg = mock(JdbcTemplate.class);
        var tx = mock(TransactionTemplate.class);
        var session = mock(CustomerSession.class);
        var scope = mock(CustomerScope.class);
        var mode = mock(CustomerMode.class);
        when(mode.replica()).thenReturn("A");
        var runs = new CustomerRuns(pg, tx, json, null, mock(CustomerModel.class), mode, scope, session);
        var run = new CustomerRuns.Run("alice", CUSTOMER,
                new CustomerModel.Platform("fast", "Fast", "fast", true, 1L), UUID.randomUUID(), UUID.randomUUID(),
                Instant.now().getEpochSecond() + 300, "fusion", "", customer);
        var coverage = json.createObjectNode();
        coverage.putArray("sources");
        var report = new CustomerModel.Result("合成多主机结论", "Fast", "fast", 1L, "c".repeat(64), 2,
                "unknown", coverage, json.createArrayNode(), false);

        var stopped = assertThrows(RuntimeException.class,
                () -> ReflectionTestUtils.invokeMethod(runs, "save", run, report, json.createArrayNode()));

        assertEquals("invalid_result", stopped.getMessage());
        verifyNoInteractions(pg);
    }

    private static List<Object> flattened(Object[] arguments) {
        var values = new ArrayList<Object>();
        for (Object argument : arguments) {
            if (argument instanceof Object[] nested) Collections.addAll(values, nested);
            else values.add(argument);
        }
        return values;
    }

    private ArrayNode members(CustomerScope.Customer customer) {
        var values = json.createArrayNode();
        customer.members().forEach(member -> values.addArray().add(member.module()).add(member.id()));
        return values;
    }

    private GovernanceCustody.Target localTarget(Path dir) {
        return new GovernanceCustody.Target(null, false, null, null, dir,
                json.createObjectNode().put("hostname", "HOST-A"));
    }

    private Path windowsDatabase(Path dir, int rows) throws Exception {
        Path database = dir.resolve("win.db");
        try (var connection = DriverManager.getConnection("jdbc:sqlite:" + database);
             var sql = connection.createStatement()) {
            sql.executeUpdate("""
                    CREATE TABLE windows_event (id INTEGER PRIMARY KEY,time INTEGER,event_id INTEGER,
                        ip TEXT,user TEXT,summary TEXT)
                    """);
        }
        try (var connection = DriverManager.getConnection("jdbc:sqlite:" + database);
             var insert = connection.prepareStatement("INSERT INTO windows_event VALUES (?,?,?,?,?,?)")) {
            for (int index = 1; index <= rows; index++) {
                insert.setInt(1, index);
                insert.setLong(2, 1700000000L + index);
                insert.setInt(3, 4625);
                insert.setString(4, "192.0.2.11");
                insert.setString(5, "alpha");
                insert.setString(6, LOCAL_MARKER + " #" + index);
                insert.addBatch();
            }
            insert.executeBatch();
        }
        return database;
    }

    private static Readers.Row row(long id) {
        return new Readers.Row(id, "windows_event", 1700000000L + id, "登录失败", "", "192.0.2.21",
                PG_MARKER, "[" + id + "] " + PG_MARKER, "192.0.2.21", "alice", null);
    }

    private static JsonNode source(JsonNode coverage, String batchId) {
        for (JsonNode source : coverage.path("sources")) {
            if (batchId.equals(source.path("batchId").asText())) return source;
        }
        fail("Coverage is missing member " + batchId);
        return null;
    }

    private static CustomerScope.Customer customer(String... ids) {
        var members = new LinkedHashSet<CustomerScope.Key>();
        for (String id : ids) members.add(new CustomerScope.Key("windows", id));
        return new CustomerScope.Customer(CUSTOMER, new PilotIdentity.Actor("alice", "responder"), Set.copyOf(members));
    }
}