package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.support.TransactionCallback;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class InvestigationViewsTest {
    @TempDir Path root;
    private final ObjectMapper json = new ObjectMapper();
    private CollabStore store;
    private InvestigationViews views;
    private PilotIdentity identity;
    private CollabScope access;
    private Catalog catalog;

    @BeforeEach
    void setup() throws Exception {
        Files.createDirectories(root.resolve("db"));
        try (var ignored = java.sql.DriverManager.getConnection("jdbc:sqlite:" + root.resolve("db/note.db"))) {
            // 建出空库文件：CollabStore.connect 要求 note.db 已存在。
        }
        store = new CollabStore(json, root);
        store.afterPropertiesSet();
        identity = mock(PilotIdentity.class);
        access = mock(CollabScope.class);
        catalog = mock(Catalog.class);
        JdbcTemplate pg = mock(JdbcTemplate.class);
        TransactionTemplate tx = mock(TransactionTemplate.class);
        when(tx.execute(any())).thenAnswer(inv -> inv.getArgument(0, TransactionCallback.class).doInTransaction(null));
        when(identity.active(anyString(), anyBoolean())).thenAnswer(inv -> {
            String name = inv.getArgument(0);
            String role = name.equals("admin") ? "admin" : name.equals("viewer") ? "viewer" : "responder";
            return new PilotIdentity.Actor(name, role);
        });
        when(access.customers(any())).thenAnswer(inv -> {
            PilotIdentity.Actor actor = inv.getArgument(0);
            if (actor.isAdmin()) return null;
            return actor.username().equals("outsider") ? Set.of() : Set.of(1L);
        });
        Catalog.Scope scope = mock(Catalog.Scope.class);
        when(scope.allows(any())).thenReturn(true);
        when(catalog.scope(anyString(), any())).thenReturn(scope);
        when(catalog.visible(any())).thenReturn(true);
        views = new InvestigationViews(new CollabMode("reports", "candidate"), store, access, catalog, identity, pg, tx);
        // customer/batch_ref 由部署引导工具/迁移创建（CollabStore 不自建）；测试里按同构 DDL 补建。
        store.write(c -> {
            CollabStore.change(c, "CREATE TABLE IF NOT EXISTS customer (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, remark TEXT, created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')))");
            CollabStore.change(c, "CREATE TABLE IF NOT EXISTS batch_ref (id INTEGER PRIMARY KEY AUTOINCREMENT, module TEXT NOT NULL, batch_id TEXT NOT NULL, customer_id INTEGER NOT NULL, created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')), UNIQUE(module, batch_id))");
            CollabStore.change(c, "INSERT INTO customer(name) VALUES('cust')");
            return null;
        });
    }

    private ObjectNode args(String... pairs) {
        ObjectNode node = json.createObjectNode();
        for (int i = 0; i < pairs.length; i += 2) node.put(pairs[i], pairs[i + 1]);
        return node;
    }

    private ObjectNode idArgs(long id) {
        ObjectNode node = json.createObjectNode();
        node.put("id", id);
        return node;
    }

    private long save(String user, String name, String path, String query, Long customer) {
        ObjectNode a = args("name", name, "path", path, "query", query);
        if (customer != null) a.put("customerId", customer);
        JsonNode r = (JsonNode) views.command(user, "view_save", a);
        return r.path("id").longValue();
    }

    @Test
    void startupCreatesViewAndHostRegistryTables() throws Exception {
        Path db = root.resolve("db/note.db");
        try (var c = java.sql.DriverManager.getConnection("jdbc:sqlite:" + db);
             var ps = c.prepareStatement("SELECT name FROM sqlite_master WHERE type='table' AND name=?")) {
            for (String table : new String[]{"investigation_view", "host", "host_batch"}) {
                ps.setString(1, table);
                try (var rs = ps.executeQuery()) {
                    assertTrue(rs.next(), table + " should exist");
                }
            }
        }
    }

    @Test
    void privateViewVisibleToOwnerAndAdminButNotOutsider() {
        long id = save("responder", "mine", "/windows/", "batch=b1&tab=events", null);
        assertEquals(1, ((JsonNode) views.command("responder", "view_list", args())).size());
        assertEquals(1, ((JsonNode) views.command("admin", "view_list", args())).size());
        assertEquals(0, ((JsonNode) views.command("outsider", "view_list", args())).size());
        assertEquals(id, ((JsonNode) views.command("responder", "view_get", idArgs(id))).path("id").longValue());
        assertThrows(ResponseStatusException.class, () -> views.command("outsider", "view_get", idArgs(id)));
    }

    @Test
    void viewerCannotSaveButCanReadGrantedCustomerView() {
        long id = save("responder", "shared", "/linux/", "batch=b1", 1L);
        assertThrows(ResponseStatusException.class, () -> save("viewer", "nope", "/windows/", "batch=b1", null));
        assertEquals(1, ((JsonNode) views.command("viewer", "view_list", args())).size());
        assertEquals(id, ((JsonNode) views.command("viewer", "view_get", idArgs(id))).path("id").longValue());
    }

    @Test
    void changingOwnershipRequiresCreatorOrAdmin() {
        long id = save("responder", "mine", "/windows/", "batch=b1", null);
        ObjectNode edit = idArgs(id);
        edit.put("customerId", 1L);
        assertThrows(ResponseStatusException.class, () -> views.command("responder2", "view_update", edit));
        ObjectNode own = idArgs(id);
        own.put("customerId", 1L);
        views.command("responder", "view_update", own);
        ObjectNode byCustomer = json.createObjectNode();
        byCustomer.put("customerId", 1L);
        assertEquals(1, ((JsonNode) views.command("responder", "view_list", byCustomer)).size());
    }

    @Test
    void replayReturnsSameResponseAndConflictingArgsRejected() {
        ObjectNode a = args("name", "v", "path", "/windows/", "query", "batch=b1", "requestId", "11111111-1111-1111-1111-111111111111");
        long first = ((JsonNode) views.command("responder", "view_save", a)).path("id").longValue();
        long again = ((JsonNode) views.command("responder", "view_save", a)).path("id").longValue();
        assertEquals(first, again);
        assertEquals(1, ((JsonNode) views.command("responder", "view_list", args())).size());
        a.put("name", "different");
        assertThrows(ResponseStatusException.class, () -> views.command("responder", "view_save", a));
    }

    @Test
    void deleteRemovesView() {
        long id = save("responder", "gone", "/windows/", "batch=b1", null);
        views.command("responder", "view_delete", idArgs(id));
        assertEquals(0, ((JsonNode) views.command("responder", "view_list", args())).size());
    }

    @Test
    void sharedContractFixtureMatchesValidation() throws Exception {
        Path fixture = Path.of("..", "tests", "fixtures", "investigation-view.json");
        if (!Files.exists(fixture)) fixture = Path.of("tests", "fixtures", "investigation-view.json");
        JsonNode cases = json.readTree(fixture.toFile()).path("cases");
        assertTrue(cases.isArray() && cases.size() > 0, "fixture cases present");
        int index = 0;
        for (JsonNode c : cases) {
            String path = c.path("path").asText();
            String query = c.path("query").asText();
            boolean valid = c.path("valid").asBoolean();
            ObjectNode a = args("name", "case" + index, "path", path, "query", query);
            if (valid) {
                assertDoesNotThrow(() -> views.command("admin", "view_save", a), "case " + index + " " + path + "?" + query);
            } else {
                assertThrows(ResponseStatusException.class, () -> views.command("admin", "view_save", a),
                        "case " + index + " " + path + "?" + query);
            }
            index++;
        }
    }
}
