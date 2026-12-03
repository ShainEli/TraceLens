package io.tracelens.importer;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.web.server.ResponseStatusException;

import static io.tracelens.importer.BatchImportService.Module.LINUX;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class UploadControllerTest {
    @Test void linuxEndpointRejectsWindowsUploadBeforeStorageAndScopesLegacyLookup() {
        var identity = mock(PilotIdentity.class);
        var sessions = mock(PilotSessions.class);
        var storage = mock(Storage.class);
        var queue = mock(Queue.class);
        var pg = mock(JdbcTemplate.class);
        var controller = new UploadController(identity, sessions, storage, queue, pg, new ObjectMapper());
        when(sessions.subject("token", "access")).thenReturn("alice");
        when(identity.active("alice", false)).thenReturn(new PilotIdentity.Actor("alice", "responder"));
        when(queue.module()).thenReturn(LINUX);
        when(queue.servedKeys()).thenReturn(new String[]{"linux"});

        var file = new MockMultipartFile("file", "RDP.json", "application/json", new byte[]{1});
        assertEquals(400, assertThrows(ResponseStatusException.class,
                () -> controller.upload("Bearer token", "some-upload-key-01", "windows", file)).getStatusCode().value());
        verifyNoInteractions(storage);

        UUID id = UUID.randomUUID();
        when(queue.status(id)).thenReturn(Optional.empty());
        when(pg.query(contains("kind='upload' AND module = ANY(?)"),
                org.mockito.ArgumentMatchers.<RowMapper<Map<String, Object>>>any(), eq(id), eq(new String[]{"linux"})))
                .thenReturn(List.of());
        assertEquals(404, assertThrows(ResponseStatusException.class,
                () -> controller.status(id, "Bearer token")).getStatusCode().value());
        verify(pg).query(contains("kind='upload' AND module = ANY(?)"),
                org.mockito.ArgumentMatchers.<RowMapper<Map<String, Object>>>any(), eq(id), eq(new String[]{"linux"}));
    }
}
