package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

@Service
@ConditionalOnExpression("'${TL_COLLAB_PHASE:off}' != 'off'")
class Movement {
    private record Inbound(String ip, String protocol, long count, long first, long last) {}
    private record EdgeKey(long source, long destination, String protocol) {}
    private record Host(String name, ArrayNode batches) {}
    private final CollabMode mode;
    private final CollabScope access;
    private final CollabStore store;
    private final Catalog catalog;
    private final Workbench workbench;
    private final JdbcTemplate pg;

    Movement(CollabMode mode, CollabScope access, CollabStore store,
                   Catalog catalog, Workbench workbench, JdbcTemplate pg) {
        this.mode = mode;
        this.access = access;
        this.store = store;
        this.catalog = catalog;
        this.workbench = workbench;
        this.pg = pg;
    }

    Object graph(String username, JsonNode args) {
        mode.require("collaboration");
        var selected = access.snapshot(username, Customers.requiredId(args, "customerId"));
        List<String> modules = List.of("linux", "windows");
        var authorization = catalog.scope(username, modules);
        var inventory = catalog.inventory(authorization, modules, selected.members(), 75);
        if (inventory.partial()) throw Customers.error(HttpStatus.SERVICE_UNAVAILABLE);
        var localHosts = store.read(c -> store.rows(c, """
                SELECT h.id,h.name,b.module,b.batch_id FROM host h JOIN host_batch b ON b.host_id=h.id ORDER BY h.id
                """));
        var names = new HashMap<Catalog.Key, JsonNode>();
        for (var row : localHosts) {
            var key = new Catalog.Key(row.path("module").asText(),
                    Workbench.identity(row.path("batch_id").asText()));
            if (selected.members().contains(key)) names.put(key, row);
        }
        var hosts = new LinkedHashMap<Long, Host>();
        var owners = new HashMap<String, java.util.LinkedHashSet<Long>>();
        var batchToHost = new LinkedHashMap<Catalog.Batch, Long>();
        for (var batch : inventory.batches()) {
            var known = names.get(batch.key());
            if (known == null) continue;
            long id = known.path("id").longValue();
            var host = hosts.computeIfAbsent(id, ignored -> new Host(known.path("name").asText(), store.json.createArrayNode()));
            host.batches().addObject().put("module", batch.key().module()).put("batchId", batch.originalId()).put("name", batch.name());
            batchToHost.put(batch, id);
            JsonNode addresses = batch.metadata().path("hostIps");
            if (!addresses.isArray()) {
                var summary = store.json.valueToTree(workbench.read(batch.key().module(), "host_summary", batch.originalId(),
                        store.json.createObjectNode()));
                addresses = summary.path("ips");
            }
            for (var ip : addresses) if (ip.isTextual() && ip.asText().length() <= 64) {
                owners.computeIfAbsent(ip.asText(), ignored -> new java.util.LinkedHashSet<>()).add(id);
            }
        }
        var edges = new LinkedHashMap<EdgeKey, ObjectNode>();
        boolean partial = false;
        for (var entry : batchToHost.entrySet()) {
            var batch = entry.getKey();
            try {
                for (var inbound : inbound(batch)) {
                    for (long source : owners.getOrDefault(inbound.ip(), new java.util.LinkedHashSet<>())) {
                        long destination = entry.getValue();
                        if (source == destination) continue;
                        var key = new EdgeKey(source, destination, inbound.protocol());
                        var edge = edges.computeIfAbsent(key, ignored -> {
                            var created = store.json.createObjectNode()
                                    .put("src", hosts.get(source).name()).put("dst", hosts.get(destination).name())
                                    .put("proto", inbound.protocol()).put("count", 0)
                                    .put("firstSeen", inbound.first()).put("lastSeen", inbound.last());
                            created.putArray("batches");
                            return created;
                        });
                        edge.put("count", edge.path("count").longValue() + inbound.count());
                        edge.put("firstSeen", Math.min(edge.path("firstSeen").longValue(), inbound.first()));
                        edge.put("lastSeen", Math.max(edge.path("lastSeen").longValue(), inbound.last()));
                        ((ArrayNode) edge.path("batches")).add(batch.originalId());
                    }
                }
            } catch (SQLException | org.springframework.dao.DataAccessException unavailable) {
                partial = true;
            }
        }
        var nodes = store.json.createArrayNode();
        hosts.forEach((id, h) -> nodes.addObject().put("id", id).put("name", h.name()).set("batches", h.batches()));
        var reply = store.json.createObjectNode().put("partial", partial);
        reply.set("nodes", nodes);
        reply.set("edges", store.json.valueToTree(edges.values()));
        catalog.recheck(username, authorization, inventory.batches());
        access.recheck(username, selected);
        return reply;
    }

    private List<Inbound> inbound(Catalog.Batch batch) throws SQLException {
        boolean windows = "windows".equals(batch.key().module());
        boolean pgSource = batch.pg() != null;
        var result = new ArrayList<Inbound>();
        if (windows) {
            String like = pgSource ? "ILIKE" : "LIKE";
            result.addAll(feed(batch, "rdp", "event_id=4624 AND login_type IN (7,10)"));
            result.addAll(feed(batch, "smb", "(summary " + like + " '%ADMIN$%' OR CAST(data_json AS TEXT) " + like + " '%ADMIN$%')"));
            result.addAll(feed(batch, "mssql", "provider " + like + " '%MSSQL%'"));
        } else {
            result.addAll(feed(batch, "ssh", "source='UserLoginInfo' AND (content LIKE '%Accepted%' OR content LIKE '%成功%')"));
        }
        return result;
    }

    private List<Inbound> feed(Catalog.Batch batch, String protocol, String predicate) throws SQLException {
        String module = batch.key().module();
        boolean window = "windows".equals(module);
        boolean published = batch.pg() != null;
        String table = published ? (window ? "ev_windows" : "ev_linux") : (window ? "windows_event" : "linux_event");
        String sql = "SELECT ip,count(*),min(time),max(time) FROM " + table + " WHERE ip<>'' AND "
                + (published ? "batch_id=? AND " : "") + predicate + " GROUP BY ip ORDER BY ip LIMIT 2000";
        if (published) {
            return pg.query(sql, (row, i) -> new Inbound(row.getString(1), protocol, row.getLong(2), row.getLong(3), row.getLong(4)),
                    batch.pg());
        }
        var db = batch.directory().resolve(BatchPackage.database(module));
        try (var connection = DriverManager.getConnection("jdbc:sqlite:" + db.toUri().toASCIIString() + "?mode=ro");
             var command = connection.createStatement()) {
            command.execute("PRAGMA query_only=ON");
            command.execute("PRAGMA trusted_schema=OFF");
            var result = new ArrayList<Inbound>();
            try (var rows = command.executeQuery(sql)) {
                while (rows.next()) result.add(new Inbound(rows.getString(1), protocol, rows.getLong(2), rows.getLong(3), rows.getLong(4)));
            }
            return result;
        }
    }
}
