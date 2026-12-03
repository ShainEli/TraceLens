package io.tracelens.importer;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentMatchers;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.transaction.TransactionStatus;
import org.springframework.transaction.support.TransactionCallback;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

/**
 * Focused fence guards for the customer run registry. A run is created before its member snapshot
 * is pinned, so pre-pin checks must not read evidence membership, while every in-flight check must
 * re-read the complete initial customer snapshot instead of trusting the start-time copy.
 */
class CustomerRunsTest {
    private static final long CUSTOMER = 61L;
    private static final String ACTOR = "alice";

    private final ObjectMapper json = new ObjectMapper();
    private final CustomerScope scope = mock(CustomerScope.class);
    private final CustomerModel model = mock(CustomerModel.class);
    private final JdbcTemplate pg = mock(JdbcTemplate.class);
    private final TransactionTemplate tx = mock(TransactionTemplate.class);
    private final CustomerRuns runs = runs();

    private CustomerRuns runs() {
        var mode = mock(CustomerMode.class);
        when(mode.replica()).thenReturn("A");
        return new CustomerRuns(pg, tx, json, null, model, mode, scope, null);
    }

    @Test
    void prePinRunningRunPassesGuard() {
        var customer = customer("windows", UUID.randomUUID().toString());
        var run = run(customer);

        assertDoesNotThrow(() -> runs.checkPinned(run, live(run, null)));
        verifyNoInteractions(scope);
    }

    @Test
    void inFlightAccessRechecksInitialSnapshot() {
        var customer = customer("windows", UUID.randomUUID().toString());
        var run = run(customer);

        runs.requireAccess(run, false);

        verify(model).authorize(ACTOR, CUSTOMER, true, false);
        verify(scope).recheck(ACTOR, customer);
    }

    @Test
    void inFlightAccessStopsWhenInitialSnapshotChanged() {
        var customer = customer("windows", UUID.randomUUID().toString());
        var run = run(customer);
        doThrow(CustomerScope.forbidden()).when(scope).recheck(ACTOR, customer);

        var stopped = assertThrows(RuntimeException.class, () -> runs.requireAccess(run, false));
        assertEquals("access_changed", stopped.getMessage());
    }

    @Test
    void pinnedRunStopsWhenMemberLeftTheCustomer() {
        var pinned = customer("windows", UUID.randomUUID().toString());
        var run = run(pinned);
        when(scope.snapshot(ACTOR, CUSTOMER)).thenReturn(customer("windows", UUID.randomUUID().toString()));

        var stopped = assertThrows(RuntimeException.class,
                () -> runs.checkPinned(run, live(run, sources(pinned).toString())));
        assertEquals("access_changed", stopped.getMessage());
    }

    @Test
    void statePrePinSkipsPinnedAuthorization() {
        var run = run(customer("windows", UUID.randomUUID().toString()));
        onlyRow(live(run, null));

        ObjectNode state = runs.state(ACTOR, CUSTOMER, run.id(), "agent");

        assertEquals("running", state.path("state").asText());
        verifyNoInteractions(scope);
    }

    @Test
    void stateRejectsMemberMovedAfterPin() {
        var pinned = customer("windows", UUID.randomUUID().toString());
        var run = run(pinned);
        onlyRow(live(run, sources(pinned).toString()));
        when(scope.snapshot(ACTOR, CUSTOMER)).thenReturn(customer("windows", UUID.randomUUID().toString()));

        var denied = assertThrows(ResponseStatusException.class, () -> runs.state(ACTOR, CUSTOMER, run.id(), "agent"));

        assertEquals(HttpStatus.FORBIDDEN, denied.getStatusCode());
    }

    @Test
    void cancelPrePinSkipsPinnedAuthorization() {
        var run = run(customer("windows", UUID.randomUUID().toString()));
        onlyRow(live(run, null));
        transactional();
        when(pg.update(anyString(), any(), any(), any())).thenReturn(1);

        assertDoesNotThrow(() -> runs.cancel(ACTOR, CUSTOMER, run.id(), "agent"));

        verifyNoInteractions(scope);
        verify(pg).update(anyString(), any(), any(), any());
    }

    @Test
    void cancelRejectsMemberMovedAfterPin() {
        var pinned = customer("windows", UUID.randomUUID().toString());
        var run = run(pinned);
        onlyRow(live(run, sources(pinned).toString()));
        transactional();
        when(scope.snapshot(ACTOR, CUSTOMER)).thenReturn(customer("windows", UUID.randomUUID().toString()));

        assertThrows(ResponseStatusException.class, () -> runs.cancel(ACTOR, CUSTOMER, run.id(), "agent"));

        verify(pg, never()).update(anyString(), any(), any(), any());
    }

    @Test
    void savedSessionMembersRejectMissingSnapshot() {
        assertThrows(ResponseStatusException.class, () -> runs.authorizeSavedMembers(ACTOR, CUSTOMER, null));
    }

    @Test
    void savedSessionMembersRejectEmptySnapshot() {
        assertThrows(ResponseStatusException.class, () -> runs.authorizeSavedMembers(ACTOR, CUSTOMER, json.createArrayNode()));
    }

    @Test
    void savedSessionMembersStopWhenMemberMoved() {
        var saved = customer("windows", UUID.randomUUID().toString());
        when(scope.snapshot(ACTOR, CUSTOMER)).thenReturn(customer("windows", UUID.randomUUID().toString()));

        assertThrows(ResponseStatusException.class, () -> runs.authorizeSavedMembers(ACTOR, CUSTOMER, sources(saved)));
    }

    @Test
    void savedSessionMembersPassWhileStillAssigned() {
        var saved = customer("windows", UUID.randomUUID().toString());
        when(scope.snapshot(ACTOR, CUSTOMER)).thenReturn(saved);

        assertDoesNotThrow(() -> runs.authorizeSavedMembers(ACTOR, CUSTOMER, sources(saved)));
    }

    @Test
    void sessionRejectsMovedMembersBeforeReturningContent() {
        var sessions = mock(PilotSessions.class);
        var session = mock(CustomerSession.class);
        when(sessions.access("token")).thenReturn(new PilotSessions.Access(ACTOR, Instant.now().getEpochSecond() + 60));
        when(session.load(CUSTOMER)).thenReturn(savedSession(customer("windows", UUID.randomUUID().toString())));
        when(scope.snapshot(ACTOR, CUSTOMER)).thenReturn(customer("windows", UUID.randomUUID().toString()));
        var controller = new CustomerController(sessions, mock(CustomerMode.class), model, runs, session,
                null, scope, json);

        assertThrows(ResponseStatusException.class, () -> controller.session("token", CUSTOMER));
    }

    @Test
    void sessionReturnsSavedContentWhileMembersUnchanged() {
        var pinned = customer("windows", UUID.randomUUID().toString());
        var sessions = mock(PilotSessions.class);
        var session = mock(CustomerSession.class);
        when(sessions.access("token")).thenReturn(new PilotSessions.Access(ACTOR, Instant.now().getEpochSecond() + 60));
        when(session.load(CUSTOMER)).thenReturn(savedSession(pinned));
        when(scope.snapshot(ACTOR, CUSTOMER)).thenReturn(pinned);
        var controller = new CustomerController(sessions, mock(CustomerMode.class), model, runs, session,
                null, scope, json);

        var response = (ObjectNode) controller.session("token", CUSTOMER);

        assertEquals("合成结论", response.path("conclusion").asText());
    }

    @Test
    void historyKeepsRevokedRowsAsUnreadableMetadata() {
        var pinned = customer("windows", UUID.randomUUID().toString());
        when(scope.snapshot(ACTOR, CUSTOMER)).thenReturn(customer("windows", UUID.randomUUID().toString()));
        historyRows(historyEntry("revoked-history", "fusion"), sources(pinned));

        ObjectNode listed = runs.history(ACTOR, CUSTOMER, "fusion");

        var items = (ArrayNode) listed.path("items");
        assertEquals(1, items.size());
        ObjectNode row = (ObjectNode) items.get(0);
        assertEquals("revoked-history", row.path("id").asText());
        assertEquals(CUSTOMER, row.path("customerId").asLong());
        assertFalse(row.path("readable").asBoolean(true));
        assertEquals("members_changed", row.path("revokedReason").asText());
        assertFalse(row.has("markdown"));
        verify(model, times(2)).authorize(ACTOR, CUSTOMER, false, false);
    }

    @Test
    void historyReturnsReadableRowsWithoutRevocation() {
        var pinned = customer("windows", UUID.randomUUID().toString());
        when(scope.snapshot(ACTOR, CUSTOMER)).thenReturn(pinned);
        historyRows(historyEntry("live-history", "agent"), sources(pinned));

        ObjectNode listed = runs.history(ACTOR, CUSTOMER, "agent");

        var items = (ArrayNode) listed.path("items");
        assertEquals(1, items.size());
        ObjectNode row = (ObjectNode) items.get(0);
        assertTrue(row.path("readable").asBoolean(false));
        assertFalse(row.has("revokedReason"));
        assertFalse(row.has("markdown"));
    }

    private ObjectNode historyEntry(String id, String mode) {
        return json.createObjectNode().put("id", id).put("customerId", CUSTOMER).put("platformName", "Fast")
                .put("model", "fast").put("createdAt", 1L).put("mode", mode).put("sessionRound", 1L);
    }

    @SuppressWarnings("unchecked")
    private void historyRows(ObjectNode response, ArrayNode sources) {
        when(pg.query(anyString(), ArgumentMatchers.<RowMapper<CustomerRuns.Historical>>any(), any(), any(), any()))
                .thenReturn(List.of(new CustomerRuns.Historical(response, sources.toString())));
    }

    private ObjectNode savedSession(CustomerScope.Customer customer) {
        var saved = json.createObjectNode().put("customerId", CUSTOMER).put("conclusion", "合成结论").put("sessionRound", 3L);
        saved.set("members", sources(customer));
        saved.set("turns", json.createArrayNode());
        return saved;
    }

    private static CustomerScope.Customer customer(String module, String id) {
        return new CustomerScope.Customer(CUSTOMER, new PilotIdentity.Actor(ACTOR, "responder"),
                Set.of(new CustomerScope.Key(module, id)));
    }

    private static CustomerRuns.Run run(CustomerScope.Customer customer) {
        return new CustomerRuns.Run(ACTOR, CUSTOMER, new CustomerModel.Platform("fast", "Fast", "fast", true, 1L),
                UUID.randomUUID(), UUID.randomUUID(), Instant.now().getEpochSecond() + 300, "agent", "", customer);
    }

    private static CustomerRuns.Live live(CustomerRuns.Run run, String sourceBatches) {
        return new CustomerRuns.Live("running", null, "A", run.fence(), 1L, null, null, true, 1L,
                Instant.now().getEpochSecond() + 8, "agent", sourceBatches, "");
    }

    private ArrayNode sources(CustomerScope.Customer customer) {
        var member = customer.members().iterator().next();
        var pair = json.createArrayNode();
        pair.add(member.module()).add(member.id());
        return json.createArrayNode().add(pair);
    }

    private void onlyRow(CustomerRuns.Live row) {
        when(pg.query(anyString(), ArgumentMatchers.<RowMapper<CustomerRuns.Live>>any(), any(), any(), any()))
                .thenReturn(List.of(row));
    }

    @SuppressWarnings("unchecked")
    private void transactional() {
        when(tx.execute(ArgumentMatchers.<TransactionCallback<Object>>any())).thenAnswer(call -> {
            TransactionCallback<Object> callback = call.getArgument(0);
            return callback.doInTransaction(mock(TransactionStatus.class));
        });
    }
}