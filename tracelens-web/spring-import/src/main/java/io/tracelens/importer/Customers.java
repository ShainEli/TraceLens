package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

@Service
@ConditionalOnExpression("'${TL_COLLAB_PHASE:off}' != 'off'")
class Customers {
    private static final List<String> NOTE_FIELDS = List.of("victimHost", "attackMachine", "attackMethod",
            "attackTime", "aiConclusion", "manualConclusion");
    private static final String NOTES = "SELECT id,victimHost,attackMachine,attackMethod,attackTime,aiConclusion,manualConclusion,owner,customer_id customerId FROM note";
    private final CollabMode mode;
    private final CollabStore store;
    private final CollabScope access;
    private final Catalog catalog;
    private final PilotIdentity identity;
    private final JdbcTemplate pg;
    private final TransactionTemplate tx;

    Customers(CollabMode mode, CollabStore store, CollabScope access, Catalog catalog,
                    PilotIdentity identity, JdbcTemplate pg, TransactionTemplate tx) {
        this.mode = mode;
        this.store = store;
        this.access = access;
        this.catalog = catalog;
        this.identity = identity;
        this.pg = pg;
        this.tx = tx;
    }

    Object command(String username, String command, JsonNode args) {
        mode.require("collaboration");
        return switch (command) {
            case "customer_list" -> customers(username, args);
            case "customer_batches" -> batches(username, requiredId(args, "customerId"));
            case "customer_assignable" -> assignable(username, args);
            case "get_notes", "get_notes_by_time", "get_note_count" -> {
                var notes = notes(username, args, "get_notes_by_time".equals(command));
                yield "get_note_count".equals(command) ? notes.size() : notes;
            }
            default -> mutation(username, command, args);
        };
    }

    private Object customers(String username, JsonNode args) {
        var actor = identity.active(username, false);
        Set<Long> allowed = access.customers(actor);
        String q = text(args, "q", 100, "").toLowerCase(java.util.Locale.ROOT);
        if (allowed != null && allowed.isEmpty()) {
            access.recheckActor(actor, allowed);
            return store.json.createArrayNode();
        }
        String permitted = allowed == null ? "" : " WHERE id IN ("
                + String.join(",", java.util.Collections.nCopies(allowed.size(), "?")) + ")";
        var rows = store.read(c -> store.rows(c, "SELECT id,name,remark,created_at createdAt FROM customer"
                + permitted + " ORDER BY id LIMIT 1001", allowed == null ? new Object[0] : allowed.toArray()));
        var result = store.json.createArrayNode();
        for (var row : rows) {
            if ((allowed == null || allowed.contains(row.path("id").longValue()))
                    && row.path("name").asText().toLowerCase(java.util.Locale.ROOT).contains(q)) result.add(row);
        }
        access.recheckActor(actor, allowed);
        return result;
    }

    private Object batches(String username, long id) {
        var snapshot = access.snapshot(username, id);
        var scope = catalog.scope(username, Catalog.MODULES);
        var found = catalog.inventory(scope, Catalog.MODULES, snapshot.members(), 100);
        if (found.partial()) throw error(HttpStatus.SERVICE_UNAVAILABLE);
        var result = store.json.createArrayNode();
        for (var batch : found.batches()) {
            result.addObject().put("batchId", batch.originalId()).put("id", batch.originalId())
                    .put("module", batch.key().module()).put("name", batch.name()).put("storage", batch.pg() == null ? "sqlite" : "pg");
        }
        access.recheck(username, snapshot);
        return result;
    }

    private Object assignable(String username, JsonNode args) {
        if (!identity.active(username, false).isAdmin()) throw CollabScope.forbidden();
        List<String> modules = args.path("module").isTextual() ? List.of(module(args)) : Catalog.MODULES;
        var scope = catalog.scope(username, modules);
        var found = catalog.inventory(scope, modules, null, 100);
        if (found.partial()) throw error(HttpStatus.SERVICE_UNAVAILABLE);
        var refs = store.read(c -> store.rows(c, "SELECT module,batch_id,customer_id FROM batch_ref"));
        var assigned = new java.util.HashMap<Catalog.Key, Long>();
        for (var ref : refs) assigned.put(new Catalog.Key(ref.path("module").asText(),
                Workbench.identity(ref.path("batch_id").asText())), ref.path("customer_id").longValue());
        var result = store.json.createArrayNode();
        for (var batch : found.batches()) {
            var row = result.addObject().put("module", batch.key().module()).put("batchId", batch.originalId())
                    .put("id", batch.originalId()).put("name", batch.name());
            var owner = assigned.get(batch.key());
            if (owner == null) row.putNull("customerId"); else row.put("customerId", owner);
        }
        if (!identity.active(username, false).isAdmin()) throw CollabScope.forbidden();
        return result;
    }

    ArrayNode notes(String username, JsonNode args, boolean byTime) {
        var actor = identity.active(username, false);
        Set<Long> allowed = access.customers(actor);
        Long customer = optionalId(args, "customerId");
        if (customer != null) access.authorize(actor, customer);
        var result = store.read(c -> notes(c, actor, allowed, customer, byTime));
        access.recheckActor(actor, allowed);
        if (customer != null) access.authorize(actor, customer);
        return result;
    }

    ArrayNode notes(Connection c, PilotIdentity.Actor actor, Set<Long> allowed, Long customer, boolean byTime) throws SQLException {
        String order = byTime ? " ORDER BY attackTime,id LIMIT 1001" : " ORDER BY id LIMIT 1001";
        if (customer != null) return store.rows(c, NOTES + " WHERE customer_id=?" + order, customer);
        if (allowed == null) return store.rows(c, NOTES + order);
        var parameters = new java.util.ArrayList<Object>();
        parameters.add(actor.username());
        parameters.addAll(allowed);
        String grants = allowed.isEmpty() ? "" : " OR customer_id IN (SELECT id FROM customer WHERE id IN ("
                + String.join(",", java.util.Collections.nCopies(allowed.size(), "?")) + "))";
        return store.rows(c, NOTES + " WHERE (customer_id IS NULL AND owner=?)" + grants + order, parameters.toArray());
    }

    private Object mutation(String username, String command, JsonNode args) {
        mode.write();
        boolean administrator = command.startsWith("customer_") || command.startsWith("batch_assign_");
        String request = uuidOrFresh(args.path("requestId"));
        String fingerprint = digest(args.toString());
        return tx.execute(status -> {
            var actor = identity.active(username, true);
            if (!CollabScope.writeRole(actor) || (administrator && !actor.isAdmin())) throw CollabScope.forbidden();
            var grants = access.customers(actor);
            return store.write(c -> {
                var prior = store.rows(c, "SELECT kind,fingerprint,response FROM collab_request WHERE actor=? AND request_id=?",
                        username, request);
                if (!prior.isEmpty()) {
                    var entry = prior.get(0);
                    if (!command.equals(entry.path("kind").asText()) || !fingerprint.equals(entry.path("fingerprint").asText())) {
                        throw error(HttpStatus.CONFLICT);
                    }
                    // Mutable record permissions may have changed since a prior note request.
                    if (!administrator) verifyNoteReplay(c, actor, grants, command, args, entry);
                    return store.object(entry.path("response").asText());
                }
                ObjectNode response = administrator ? customerWrite(c, actor, command, args)
                        : noteWrite(c, actor, grants, command, args);
                var audit = store.json.createObjectNode().put("requestId", request);
                if (response.has("id")) audit.set("id", response.path("id"));
                if (args.has("customerId")) audit.set("customerId", args.path("customerId"));
                store.audit(c, username, command, response.path("id").asText(), audit);
                CollabStore.change(c, "INSERT INTO collab_request VALUES(?,?,?,?,?)",
                        username, request, command, fingerprint, response.toString());
                // The SQLite operation and primary audit commit together. The PG
                // actor row remains locked across the local commit.
                return response;
            });
        });
    }

    private ObjectNode customerWrite(Connection c, PilotIdentity.Actor actor, String command, JsonNode args) throws SQLException {
        if (command.equals("customer_create")) {
            long id = store.insert(c, "INSERT INTO customer(name,remark) VALUES(?,?)",
                    requiredText(args, "name", 150), text(args, "remark", 500, ""));
            return store.json.createObjectNode().put("id", id);
        }
        if (command.equals("customer_update")) {
            long id = requiredId(args, "id");
            requireCustomer(c, id);
            CollabStore.change(c, "UPDATE customer SET name=?,remark=? WHERE id=?",
                    requiredText(args, "name", 150), text(args, "remark", 500, ""), id);
            return ok().put("id", id);
        }
        if (command.equals("customer_delete")) {
            long id = requiredId(args, "id");
            pg.query("SELECT pg_advisory_xact_lock(hashtextextended(?,0))", row -> {}, "collaboration-customer:" + id);
            requireCustomer(c, id);
            if (!store.rows(c, """
                    SELECT 1 FROM batch_ref WHERE customer_id=? UNION ALL SELECT 1 FROM note WHERE customer_id=?
                    UNION ALL SELECT 1 FROM investigation_view WHERE customer_id=? LIMIT 1
                    """, id, id, id).isEmpty() || Boolean.TRUE.equals(pg.queryForObject(
                    "SELECT EXISTS(SELECT 1 FROM user_customers WHERE customer_id=?)", Boolean.class, id))) {
                throw new ResponseStatusException(HttpStatus.CONFLICT, "Customer still has linked records or grants");
            }
            CollabStore.change(c, "DELETE FROM customer WHERE id=?", id);
            return ok().put("id", id);
        }
        if (!List.of("batch_assign_customer", "batch_assign_customer_bulk").contains(command)) throw error(HttpStatus.NOT_FOUND);
        Long customer = optionalId(args, "customerId");
        if (customer != null) requireCustomer(c, customer);
        var items = "batch_assign_customer_bulk".equals(command) ? args.path("items") : store.json.createArrayNode().add(args);
        if (!items.isArray() || items.isEmpty() || items.size() > 100) throw error(HttpStatus.BAD_REQUEST);
        var scope = catalog.scope(actor.username(), Catalog.MODULES);
        var unique = new LinkedHashSet<Catalog.Key>();
        for (var item : items) {
            String module = module(item), batch = requiredText(item, "batchId", 64);
            if (!Catalog.validId(batch)) throw error(HttpStatus.BAD_REQUEST);
            unique.add(new Catalog.Key(module, Workbench.identity(batch)));
        }
        var batches = unique.stream().map(key -> catalog.required(scope, key)).toList();
        for (var batch : batches) {
            var key = batch.key();
            for (var related : store.rows(c, "SELECT batch_id FROM batch_ref WHERE module=?", key.module())) {
                String known = related.path("batch_id").asText();
                if (key.id().equals(Workbench.identity(known))) {
                    CollabStore.change(c, "DELETE FROM batch_ref WHERE module=? AND batch_id=?", key.module(), known);
                }
            }
            if (customer != null) CollabStore.change(c, "INSERT INTO batch_ref(module,batch_id,customer_id) VALUES(?,?,?)",
                    key.module(), batch.originalId(), customer);
            store.audit(c, actor.username(), "batch_ownership_changed", key.module() + "/" + key.id(),
                    store.json.createObjectNode().set("customerId", store.json.valueToTree(customer)));
        }
        if (command.endsWith("bulk")) {
            var reply = store.json.createObjectNode().put("ok", unique.size());
            reply.putArray("errors");
            return reply;
        }
        return ok();
    }

    private ObjectNode noteWrite(Connection c, PilotIdentity.Actor actor, Set<Long> allowed, String command, JsonNode args) throws SQLException {
        if (!List.of("add_note", "update_note", "delete_note").contains(command)) throw error(HttpStatus.NOT_FOUND);
        Long id = command.equals("add_note") ? null : requiredId(args, "id");
        JsonNode input = args.path("data");
        if (id != null) {
            JsonNode prior = existingNote(c, actor, allowed, id);
            if ("delete_note".equals(command)) {
                CollabStore.change(c, "DELETE FROM note WHERE id=?", id);
                return ok().put("id", id);
            }
            // Preserve the original ownership on edits. Explicitly replacing an
            // existing note's scope would transfer its prior contents.
            Long oldCustomer = optionalId(prior, "customerId");
            if (input.has("customerId") && !java.util.Objects.equals(oldCustomer, optionalId(input, "customerId"))) {
                throw CollabScope.forbidden();
            }
        }
        if (!input.isObject()) throw error(HttpStatus.BAD_REQUEST);
        var fields = new java.util.ArrayList<Object>();
        for (String field : NOTE_FIELDS) fields.add(text(input, field, 12_000, ""));
        if (id == null) {
            Long desired = optionalId(input, "customerId");
            if (desired != null) {
                if (allowed != null && !allowed.contains(desired)) throw CollabScope.forbidden();
                requireCustomer(c, desired);
            }
            fields.add(actor.username());
            fields.add(desired);
            id = store.insert(c, """
                    INSERT INTO note(victimHost,attackMachine,attackMethod,attackTime,aiConclusion,manualConclusion,owner,customer_id)
                    VALUES (?,?,?,?,?,?,?,?)
                    """, fields.toArray());
        } else {
            fields.add(id);
            CollabStore.change(c, """
                    UPDATE note SET victimHost=?,attackMachine=?,attackMethod=?,attackTime=?,aiConclusion=?,manualConclusion=? WHERE id=?
                    """, fields.toArray());
        }
        return ok().put("id", id);
    }

    private void verifyNoteReplay(Connection c, PilotIdentity.Actor actor, Set<Long> allowed, String command,
                                  JsonNode args, JsonNode prior) throws SQLException {
        if ("delete_note".equals(command)) return;
        if ("add_note".equals(command)) {
            existingNote(c, actor, allowed, store.object(prior.path("response").asText()).path("id").longValue());
        } else {
            existingNote(c, actor, allowed, requiredId(args, "id"));
        }
    }

    private JsonNode existingNote(Connection c, PilotIdentity.Actor actor, Set<Long> allowed, long id) throws SQLException {
        var rows = store.rows(c, NOTES + " WHERE id=?", id);
        if (rows.isEmpty()) throw CollabScope.forbidden();
        var record = rows.get(0);
        Long customer = optionalId(record, "customerId");
        if (allowed != null && (customer == null ? !actor.username().equals(record.path("owner").asText())
                : !allowed.contains(customer))) throw CollabScope.forbidden();
        if (customer != null) requireCustomer(c, customer);
        return record;
    }

    private void requireCustomer(Connection c, long id) throws SQLException {
        if (store.rows(c, "SELECT id FROM customer WHERE id=?", id).isEmpty()) throw error(HttpStatus.NOT_FOUND);
    }

    private ObjectNode ok() { return store.json.createObjectNode().put("ok", true); }

    static String module(JsonNode node) {
        String value = requiredText(node, "module", 20);
        if (!Catalog.MODULES.contains(value)) throw error(HttpStatus.BAD_REQUEST);
        return value;
    }

    static Long optionalId(JsonNode node, String key) {
        var value = node.path(key);
        if (value.isMissingNode() || value.isNull()) return null;
        if (!value.isIntegralNumber() || !value.canConvertToLong() || value.longValue() <= 0) throw error(HttpStatus.BAD_REQUEST);
        return value.longValue();
    }

    static long requiredId(JsonNode node, String key) {
        Long id = optionalId(node, key);
        if (id == null) throw error(HttpStatus.BAD_REQUEST);
        return id;
    }

    static String text(JsonNode node, String key, int limit, String fallback) {
        var value = node.path(key);
        if (value.isNull() || value.isMissingNode()) return fallback;
        if (!value.isTextual() || value.asText().length() > limit || value.asText().indexOf(0) >= 0) throw error(HttpStatus.BAD_REQUEST);
        return value.asText();
    }

    static String requiredText(JsonNode node, String key, int limit) {
        String value = text(node, key, limit, "").strip();
        if (value.isEmpty()) throw error(HttpStatus.BAD_REQUEST);
        return value;
    }

    static String uuidOrFresh(JsonNode input) {
        if (input.isMissingNode() || input.isNull()) return UUID.randomUUID().toString();
        String value = input.textValue();
        if (value == null || !value.matches("[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")) throw error(HttpStatus.BAD_REQUEST);
        return UUID.fromString(value).toString();
    }

    static String digest(String input) {
        try {
            return Storage.copy(new java.io.ByteArrayInputStream(input.getBytes(StandardCharsets.UTF_8)),
                    java.io.OutputStream.nullOutputStream(), 1024L * 1024).sha();
        } catch (java.io.IOException error) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Oversized operation", error);
        }
    }

    static ResponseStatusException error(HttpStatus code) { return new ResponseStatusException(code); }
}
