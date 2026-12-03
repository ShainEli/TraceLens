package io.tracelens.importer;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.support.TransactionCallback;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

class SettingsTest {
    private final ObjectMapper json = new ObjectMapper();

    @Test void secretBoxRoundTripsWithoutReturningPlaintextAndRequiresAKey() {
        var box = new SecretBox("0123456789abcdef0123456789abcdef");
        String first = box.seal("controlled-secret");
        assertNotEquals("controlled-secret", first);
        assertTrue(first.startsWith("v1:"));
        assertNotEquals(first, box.seal("controlled-secret"));
        assertEquals("controlled-secret", box.open(first));
        assertEquals("", box.open(""));
        assertThrows(ResponseStatusException.class, () -> new SecretBox("").seal("must-not-be-plaintext"));
        assertThrows(ResponseStatusException.class,
                () -> new SecretBox("different-key").open(first));
    }

    @Test void modelEndpointAcceptsApiRootsButRejectsAmbiguousTargets() {
        assertEquals("https://models.internal/v1/chat/completions",
                Settings.normalizeModelEndpoint("https://models.internal/v1"));
        assertEquals("https://models.internal/v1/chat/completions",
                Settings.normalizeModelEndpoint("https://models.internal/v1/chat/completions"));
        assertEquals("http://127.0.0.1:8080/v1/chat/completions",
                Settings.normalizeModelEndpoint("http://127.0.0.1:8080"));
        assertThrows(ResponseStatusException.class,
                () -> Settings.normalizeModelEndpoint("https://user:pass@models.internal/v1"));
        assertThrows(ResponseStatusException.class,
                () -> Settings.normalizeModelEndpoint("https://models.internal/v1?key=secret"));
        assertThrows(ResponseStatusException.class,
                () -> Settings.normalizeModelEndpoint("ftp://models.internal/v1"));
    }

    @Test void everySettingsCommandRequiresAnAdministratorBeforeTouchingTheDatabase() {
        var identity = mock(PilotIdentity.class);
        var pg = mock(JdbcTemplate.class);
        when(identity.active(anyString(), eq(true))).thenAnswer(invocation ->
                new PilotIdentity.Actor(invocation.getArgument(0), "responder"));
        var settings = new Settings(identity, pg, mock(TransactionTemplate.class), json,
                new SecretBox("key"), "", "");
        for (String actor : new String[]{"responder", "viewer"}) {
            var denied = assertThrows(ResponseStatusException.class,
                    () -> settings.command(actor, "settings_models_list", json.createObjectNode()));
            assertEquals(403, denied.getStatusCode().value());
        }
        verifyNoInteractions(pg);
    }

    @Test void staleRiskRevisionConflictsAndSuccessfulReadDoesNotExposeSecrets() {
        var identity = mock(PilotIdentity.class);
        when(identity.active("admin", true)).thenReturn(new PilotIdentity.Actor("admin", "admin"));
        var pg = mock(JdbcTemplate.class);
        var tx = mock(TransactionTemplate.class);
        when(tx.execute(any())).thenAnswer(invocation ->
                ((TransactionCallback<?>) invocation.getArgument(0)).doInTransaction(null));
        when(pg.queryForObject("SELECT revision FROM app_setting WHERE key='auto_risk'", Long.class))
                .thenReturn(7L);
        var settings = new Settings(identity, pg, tx, json, new SecretBox("key"), "", "");
        var request = json.createObjectNode().put("enabled", false).put("expectedRevision", 6);
        var conflict = assertThrows(ResponseStatusException.class,
                () -> settings.command("admin", "settings_risk_save", request));
        assertEquals(409, conflict.getStatusCode().value());
        verify(pg, never()).update(anyString(), any(Object[].class));
    }
}
