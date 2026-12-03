package io.tracelens.importer;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.support.TransactionTemplate;

class ModelRuntimeTest {
    private final ObjectMapper json = new ObjectMapper();
    private final List<HttpServer> servers = new CopyOnWriteArrayList<>();

    @AfterEach void cleanup() {
        servers.forEach(server -> server.stop(0));
    }

    @Test void requestConnectionSelectsEndpointAndAuthorizationPerRun() throws Exception {
        var calls = new CopyOnWriteArrayList<String>();
        var first = endpoint("first-model", calls);
        var second = endpoint("second-model", calls);
        var mode = new Mode("candidate", "A", true, true, "windows",
                "write", "evidence", "reports", true, true, true);
        var transport = new Transport(json, second, "default-secret", mode);
        try {
            String answer = transport.run("first-model", "run-custom", "synthetic evidence", piece -> { }, () -> { },
                    new ModelConnection(java.net.URI.create(first), "custom-secret"));
            assertEquals("first-model", answer);
            assertEquals("second-model", transport.run("second-model", "run-default", "synthetic evidence",
                    piece -> { }, () -> { }));
            assertEquals(2, calls.size());
            assertTrue(calls.get(0).contains("Bearer custom-secret"));
            assertTrue(calls.get(0).contains("\"model\":\"first-model\""));
            assertTrue(calls.get(1).contains("Bearer default-secret"));
            assertTrue(calls.get(1).contains("\"model\":\"second-model\""));
        } finally {
            transport.close();
        }
    }

    @Test void settingsDecryptsConnectionOnlyForTheMatchingRevision() {
        var identity = mock(PilotIdentity.class);
        var pg = mock(JdbcTemplate.class);
        String endpoint = "http://127.0.0.1:29001/v1/chat/completions";
        String ciphertext = new SecretBox("runtime-key").seal("runtime-secret");
        when(pg.queryForList(anyString(), eq("custom"))).thenReturn(List.of(Map.of(
                "base_url", endpoint, "secret_ciphertext", ciphertext, "revision", 7L)));
        var settings = new Settings(identity, pg, mock(TransactionTemplate.class), json,
                new SecretBox("runtime-key"), "http://127.0.0.1:29002/v1/chat/completions", "default");
        var connection = settings.modelConnection("custom", 7);
        assertEquals(endpoint, connection.endpoint().toString());
        assertEquals("runtime-secret", connection.secret());
        assertThrows(org.springframework.web.server.ResponseStatusException.class,
                () -> settings.modelConnection("custom", 8));
    }

    private String endpoint(String model, List<String> calls) throws Exception {
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/v1/chat/completions", exchange -> {
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            calls.add(exchange.getRequestHeaders().getFirst("Authorization") + "\n" + body);
            var frame = json.createObjectNode();
            frame.putArray("choices").addObject().putObject("delta").put("content", model);
            byte[] bytes = ("data: " + json.writeValueAsString(frame) + "\n\ndata: [DONE]\n\n")
                    .getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "text/event-stream");
            exchange.sendResponseHeaders(200, bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.close();
        });
        server.start();
        servers.add(server);
        return "http://127.0.0.1:" + server.getAddress().getPort() + "/v1/chat/completions";
    }
}
