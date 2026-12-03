package io.tracelens.importer;

import java.util.LinkedHashSet;
import java.util.Set;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

@Component
@ConditionalOnExpression("'${TL_COLLAB_PHASE:off}' != 'off'")
class CollabScope {
    record Customer(long id, PilotIdentity.Actor actor, Set<Catalog.Key> members) {}
    private final PilotIdentity identity;
    private final JdbcTemplate pg;
    private final CollabStore store;
    private final Catalog catalog;

    CollabScope(PilotIdentity identity, JdbcTemplate pg, CollabStore store, Catalog catalog) {
        this.identity = identity;
        this.pg = pg;
        this.store = store;
        this.catalog = catalog;
    }

    Set<Long> customers(PilotIdentity.Actor actor) {
        if (actor.isAdmin()) return null;
        return Set.copyOf(pg.queryForList("SELECT customer_id FROM user_customers WHERE username=?", Long.class, actor.username()));
    }

    Customer snapshot(String username, long id) {
        var actor = identity.active(username, false);
        authorize(actor, id);
        var rows = store.read(c -> store.rows(c, """
                SELECT r.module,r.batch_id FROM batch_ref r JOIN customer c ON c.id=r.customer_id
                WHERE c.id=? ORDER BY r.module,r.batch_id
                """, id));
        var members = new LinkedHashSet<Catalog.Key>();
        for (var row : rows) {
            String module = row.path("module").asText(), batch = row.path("batch_id").asText();
            if (!Catalog.MODULES.contains(module) || !Catalog.validId(batch)) continue;
            var key = new Catalog.Key(module, Workbench.identity(batch));
            if (catalog.visible(key)) members.add(key);
        }
        return new Customer(id, actor, Set.copyOf(members));
    }

    void authorize(PilotIdentity.Actor actor, long id) {
        var allowed = customers(actor);
        if (id <= 0 || (allowed != null && !allowed.contains(id))) throw forbidden();
        if (store.read(c -> store.rows(c, "SELECT id FROM customer WHERE id=?", id)).isEmpty()) {
            throw new ResponseStatusException(actor.isAdmin() ? HttpStatus.NOT_FOUND : HttpStatus.FORBIDDEN);
        }
    }

    void recheck(String username, Customer initial) {
        if (!initial.equals(snapshot(username, initial.id()))) throw forbidden();
    }

    void recheckActor(PilotIdentity.Actor actor, Set<Long> prior) {
        var current = identity.active(actor.username(), false);
        if (!actor.equals(current) || !java.util.Objects.equals(prior, customers(current))) throw forbidden();
    }

    static boolean writeRole(PilotIdentity.Actor actor) {
        return actor.isAdmin() || "responder".equals(actor.role());
    }

    static ResponseStatusException forbidden() { return new ResponseStatusException(HttpStatus.FORBIDDEN); }
}
