package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

@Component
@ConditionalOnExpression("'${TL_CROSS_PHASE:off}' != 'off'")
class Catalog {
    static final List<String> MODULES = List.of("middleware", "windows", "linux", "database", "edr");
    private static final LinkOption NO_LINKS = LinkOption.NOFOLLOW_LINKS;
    private final JdbcTemplate pg;
    private final PilotIdentity identity;
    private final Governance governance;
    private final ObjectMapper json;
    private final Path data;

    record Key(String module, String id) {}
    record Scope(PilotIdentity.Actor actor, Map<String, PilotIdentity.Scope> modules) {
        boolean allows(Key key) {
            var access = modules.get(key.module());
            return access != null && access.allows(key.id());
        }
    }
    record Batch(Key key, String originalId, String name, UUID pg, Path directory, String archive, JsonNode metadata) {
        Readers.Batch reader() { return new Readers.Batch(key.module(), pg, pg == null ? directory : null); }
    }
    record Inventory(List<Batch> batches, boolean partial) {}
    private record Published(UUID id, String name, String object, JsonNode meta, boolean ready) {}

    Catalog(JdbcTemplate pg, PilotIdentity identity, Governance governance, ObjectMapper json,
                  @Value("${TL_PILOT_DATA}") Path root) {
        this.pg = pg;
        this.identity = identity;
        this.governance = governance;
        this.json = json;
        this.data = root.toAbsolutePath().normalize().resolve("data");
    }

    Scope scope(String username, List<String> modules) {
        var actor = identity.active(username, false);
        var snapshots = new HashMap<String, PilotIdentity.Scope>();
        for (String module : modules) snapshots.put(module, identity.scope(actor, module));
        return new Scope(actor, Map.copyOf(snapshots));
    }

    boolean visible(Key key) { return governance.visible(key.module(), key.id()); }

    void recheck(String username, Scope initial, List<Batch> used) {
        if (!initial.equals(scope(username, List.copyOf(initial.modules().keySet())))
                || used.stream().anyMatch(batch -> !visible(batch.key()))) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        }
    }

    Inventory inventory(Scope scope, List<String> modules, Set<Key> requested, int limit) {
        var result = new ArrayList<Batch>();
        boolean partial = false;
        for (String module : modules) {
            Set<Key> explicit = requested == null ? null : requested.stream()
                    .filter(key -> module.equals(key.module()) && scope.allows(key)).collect(Collectors.toSet());
            if ((explicit != null && explicit.isEmpty()) || (!scope.actor().isAdmin() && scope.modules().get(module).batchIds().isEmpty())) {
                continue;
            }
            var found = find(scope, module, explicit, limit + 1);
            result.addAll(found.batches());
            partial |= found.partial();
        }
        result.sort(java.util.Comparator.comparing((Batch b) -> b.key().module()).thenComparing(b -> b.key().id()));
        return new Inventory(List.copyOf(result.subList(0, Math.min(limit, result.size()))), partial || result.size() > limit);
    }

    Batch required(Scope scope, Key key) {
        if (!scope.allows(key)) throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        return find(scope, key.module(), Set.of(key), 3).batches().stream().findFirst()
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
    }

    private Inventory find(Scope scope, String module, Set<Key> requested, int limit) {
        Set<String> selected = requested == null ? null : requested.stream().map(Key::id).collect(Collectors.toSet());
        Set<String> permitted = selected != null ? selected
                : scope.actor().isAdmin() ? null : scope.modules().get(module).batchIds();
        UUID[] ids = permitted == null ? null : permitted.stream()
                .map(Workbench::identity).map(GovernanceCustody::uuid).filter(java.util.Objects::nonNull)
                .toArray(UUID[]::new);
        List<Published> rows;
        if (ids != null && ids.length == 0) {
            rows = List.of();
        } else {
            rows = pg.query(connection -> {
                var query = connection.prepareStatement("""
                        SELECT b.id,b.name,b.object_key,b.meta::text,COALESCE(e.status='ready',false)
                        FROM batches b LEFT JOIN batch_events e ON e.batch_id=b.id AND e.module=b.module
                        WHERE b.module=? AND b.status IN ('ready','archived') AND
                        NOT EXISTS (SELECT 1 FROM batch_governance g
                          WHERE g.module=b.module AND g.batch_key=b.id::text AND g.state<>'active')
                        """ + (ids == null ? "" : " AND b.id=ANY(?) ") + " ORDER BY b.id LIMIT ?");
                query.setString(1, module);
                if (ids != null) query.setArray(2, connection.createArrayOf("uuid", ids));
                query.setInt(ids == null ? 2 : 3, limit);
                return query;
            }, (row, index) -> new Published(row.getObject(1, UUID.class), row.getString(2), row.getString(3),
                    metadata(row.getString(4)), row.getBoolean(5)));
        }
        var published = new HashMap<String, Published>();
        for (var row : rows) published.put(row.id().toString(), row);
        var local = new HashMap<String, List<Path>>();
        Path root = data.resolve(switch (module) {
            case "middleware" -> "web";
            case "database" -> "db";
            default -> module;
        });
        try {
            if (Files.isDirectory(data, NO_LINKS) && Files.isDirectory(root, NO_LINKS)) {
                try (var entries = Files.list(root)) {
                    var candidates = entries.filter(dir -> {
                        String original = dir.getFileName().toString();
                        return validId(original) && scope.allows(new Key(module, Workbench.identity(original)))
                                && (selected == null || selected.contains(Workbench.identity(original)));
                    }).sorted().limit(limit * 2L + 1).toList();
                    for (Path dir : candidates) {
                        if (!Files.isDirectory(dir, NO_LINKS)) continue;
                        String key = Workbench.identity(dir.getFileName().toString());
                        if (!visible(new Key(module, key))) continue;
                        local.computeIfAbsent(key, unused -> new ArrayList<>()).add(dir);
                    }
                }
            }
            var result = new ArrayList<Batch>();
            for (var row : rows) {
                String id = row.id().toString();
                List<Path> matching = local.getOrDefault(id, List.of());
                Path dir = matching.size() == 1 ? matching.get(0) : null;
                if (row.ready()) {
                    result.add(new Batch(new Key(module, id), id, row.name(), row.id(), dir, row.object(), row.meta()));
                }
            }
            for (var entry : local.entrySet()) {
                var row = published.get(entry.getKey());
                if (row == null && GovernanceCustody.uuid(entry.getKey()) != null) {
                    var id = GovernanceCustody.uuid(entry.getKey());
                    var existing = pg.query("""
                            SELECT b.id,b.name,b.object_key,b.meta::text,COALESCE(e.status='ready',false)
                            FROM batches b LEFT JOIN batch_events e ON e.batch_id=b.id AND e.module=b.module
                            WHERE b.id=? AND b.module=?
                            """, (record, index) -> new Published(record.getObject(1, UUID.class), record.getString(2),
                            record.getString(3), metadata(record.getString(4)), record.getBoolean(5)), id, module);
                    if (!existing.isEmpty()) row = existing.get(0);
                }
                if (row != null && (row.ready() || "spring".equals(row.meta().path("importer").asText()))) continue;
                if (entry.getValue().size() > 1) throw new ResponseStatusException(HttpStatus.CONFLICT, "Ambiguous local batch ID");
                Path dir = entry.getValue().get(0);
                Path meta = dir.resolve("meta.json"), db = dir.resolve(BatchPackage.database(module));
                if (!Files.isRegularFile(meta, NO_LINKS) || !Files.isRegularFile(db, NO_LINKS)) continue;
                for (String suffix : List.of("-wal", "-shm", "-journal")) {
                    if (Files.isSymbolicLink(dir.resolve(db.getFileName() + suffix))) {
                        throw new IOException("Unsafe SQLite sidecar");
                    }
                }
                var metadata = metadata(Files.size(meta) <= 1024L * 1024 ? Files.readString(meta) : "{}");
                String id = dir.getFileName().toString();
                if ("spring".equals(metadata.path("importer").asText())) continue;
                result.add(new Batch(new Key(module, entry.getKey()), id, metadata.path("name").asText(id),
                        null, dir, null, metadata));
            }
            return new Inventory(List.copyOf(result), rows.size() >= limit || local.size() >= limit);
        } catch (IOException failure) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Batch inventory unavailable", failure);
        }
    }

    static boolean validId(String value) { return value != null && value.matches("[A-Za-z0-9-]{1,64}"); }

    private JsonNode metadata(String value) {
        try {
            var meta = json.readTree(value);
            return meta != null && meta.isObject() ? meta : json.createObjectNode();
        } catch (IOException error) {
            return json.createObjectNode();
        }
    }
}
