package io.tracelens.importer;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * The customer session must publish the storage mix the evidence actually resolved, not a fixed
 * label. These tests drive the real {@link CustomerModel#analyze} against a loopback model
 * endpoint so the storage value is carried from evidence through both the fusion and agent paths.
 */
class CustomerModelTest {
    private static final long CUSTOMER = 61L;
    private static final String LEGACY = "analysis-fixture-customer-a-windows";
    private static final String POSTGRES = "analysis-fixture-customer-a-pg";
    private static final String ANSWER = "## 结论\n混合存储证据已核对，未发现跨主机可疑关联。";

    private final ObjectMapper json = new ObjectMapper();
    private final AtomicInteger requests = new AtomicInteger();
    private final List<String> bodies = new CopyOnWriteArrayList<>();
    private HttpServer server;

    @AfterEach
    void stopServer() {
        if (server != null) server.stop(0);
    }

    @Test
    void fusionSuccessCarriesTheMixedStorageResolvedByEvidence() throws Exception {
        var wiring = wiring(startServer(true));
        var pinned = new ArrayList<List<String[]>>();
        var streamed = new StringBuilder();
        try {
            var outcome = wiring.model().analyze("alice", wiring.customer(), wiring.platform(), "run-fusion-1",
                    "fusion", "", "", streamed::append, turn -> { }, () -> { }, pinned::add);

            var result = assertInstanceOf(CustomerModel.Result.class, outcome);
            assertAll(
                    () -> assertEquals("mixed", result.storage(),
                            "the saved run must publish the storage mix the evidence resolved"),
                    () -> assertFalse(result.llmError()),
                    () -> assertTrue(result.markdown().contains("混合存储")),
                    () -> assertTrue(streamed.toString().contains("混合存储")),
                    () -> assertEquals(1, requests.get(), "a compliant answer must not trigger a re-ask"),
                    () -> assertEquals(2, pinned.get(0).size()),
                    () -> assertTrue(bodies.get(0).contains("\"stream\":true")),
                    () -> assertTrue(bodies.get(0).contains("\"model\":\"fast\"")));
        } finally {
            wiring.model().close();
        }
    }

    @Test
    void agentSuccessCarriesTheMixedStorageResolvedByEvidence() throws Exception {
        var wiring = wiring(startServer(false));
        var pinned = new ArrayList<List<String[]>>();
        try {
            var outcome = wiring.model().analyze("alice", wiring.customer(), wiring.platform(), "run-agent-1",
                    "agent", "", "", piece -> { }, turn -> { }, () -> { }, pinned::add);

            var result = assertInstanceOf(CustomerModel.Result.class, outcome);
            assertAll(
                    () -> assertEquals("mixed", result.storage(),
                            "the saved run must publish the storage mix the evidence resolved"),
                    () -> assertFalse(result.llmError()),
                    () -> assertTrue(result.markdown().contains("混合存储")),
                    () -> assertEquals(1, requests.get(), "a compliant answer must not trigger a re-ask"),
                    () -> assertEquals(2, pinned.get(0).size()),
                    () -> assertTrue(bodies.get(0).contains("\"stream\":false")),
                    () -> assertTrue(bodies.get(0).contains("\"tools\"")));
        } finally {
            wiring.model().close();
        }
    }

    @Test
    void unresolvableEvidenceStopsBeforeAnyModelRequest() throws Exception {
        var wiring = wiring(startServer(false));
        when(wiring.evidence().read(any(), any(), any()))
                .thenThrow(new IOException("Customer session evidence has no resolvable storage"));
        try {
            var failure = assertThrows(IOException.class,
                    () -> wiring.model().analyze("alice", wiring.customer(), wiring.platform(), "run-failed-1",
                            "fusion", "", "", piece -> { }, turn -> { }, () -> { }, sources -> { }));

            assertEquals("Customer session evidence has no resolvable storage", failure.getMessage());
            assertEquals(0, requests.get(), "a failed evidence read must not reach the model");
        } finally {
            wiring.model().close();
        }
    }

    private record Wiring(CustomerModel model, CustomerEvidence evidence,
                          CustomerModel.Platform platform, CustomerScope.Customer customer) {}

    private Wiring wiring(String endpoint) throws IOException {
        var actor = new PilotIdentity.Actor("alice", "responder");
        var identity = mock(PilotIdentity.class);
        when(identity.active("alice", false)).thenReturn(actor);
        var scope = mock(CustomerScope.class);
        var evidence = mock(CustomerEvidence.class);
        when(evidence.read(any(), any(), any())).thenReturn(snapshot());
        var tools = mock(CustomerTools.class);
        when(tools.specs()).thenReturn(json.createArrayNode());
        var mode = new CustomerMode("candidate", "A", true, true, "read-only", "off", "off", false);
        var model = new CustomerModel(identity, scope, evidence, tools, mode, mock(JdbcTemplate.class),
                mock(TransactionTemplate.class), json, endpoint, "");
        var members = new LinkedHashSet<CustomerScope.Key>();
        members.add(new CustomerScope.Key("windows", LEGACY));
        members.add(new CustomerScope.Key("windows", POSTGRES));
        var customer = new CustomerScope.Customer(CUSTOMER, actor, Set.copyOf(members));
        return new Wiring(model, evidence, new CustomerModel.Platform("fast", "Fast", "fast", true, 1L), customer);
    }

    private CustomerEvidence.Snapshot snapshot() {
        var coverage = json.createObjectNode();
        var sources = coverage.putArray("sources");
        sources.addObject().put("module", "windows").put("batchId", LEGACY).put("status", "available")
                .put("storage", "sqlite").put("totalRows", 2);
        sources.addObject().put("module", "windows").put("batchId", POSTGRES).put("status", "available")
                .put("storage", "pg").put("totalRows", 1);
        coverage.put("edrMissing", true);
        return new CustomerEvidence.Snapshot(
                "【多主机会话证据】\n[E001] windows/" + LEGACY + " 登录失败\n", "b".repeat(64), 2, "mixed",
                coverage, json.createArrayNode(), true,
                List.of(new String[]{"windows", LEGACY}, new String[]{"windows", POSTGRES}));
    }

    private String startServer(boolean fusion) throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/v1/chat/completions", exchange -> {
            requests.incrementAndGet();
            bodies.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            try {
                if (fusion) {
                    var frame = json.createObjectNode();
                    frame.putArray("choices").addObject().putObject("delta").put("content", ANSWER);
                    respond(exchange, "text/event-stream",
                            "data: " + json.writeValueAsString(frame) + "\n\ndata: [DONE]\n\n");
                } else {
                    var reply = json.createObjectNode();
                    reply.putArray("choices").addObject().putObject("message")
                            .put("role", "assistant").put("content", ANSWER);
                    respond(exchange, "application/json", json.writeValueAsString(reply));
                }
            } catch (IOException failed) {
                exchange.close();
            }
        });
        server.start();
        return "http://127.0.0.1:" + server.getAddress().getPort() + "/v1/chat/completions";
    }

    private static void respond(HttpExchange exchange, String type, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().add("Content-Type", type);
        exchange.sendResponseHeaders(200, bytes.length);
        try (var output = exchange.getResponseBody()) {
            output.write(bytes);
        }
    }
}