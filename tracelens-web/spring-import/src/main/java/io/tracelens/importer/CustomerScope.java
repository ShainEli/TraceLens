package io.tracelens.importer;

import java.util.LinkedHashSet;
import java.util.Set;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

/**
 * Customer membership for the multi-host session pilot. Members are the customer's explicitly
 * assigned batches (note.db batch_ref, read through PilotIdentity) across the five log modules,
 * filtered to batches that are still governance-visible. Derived batches are never self-granted:
 * only explicit assignment confers access, matching the desktop web-scoped session contract.
 */
@Component
@ConditionalOnProperty(name = "TL_CUSTOMER_ANALYSIS_ENABLED", havingValue = "true")
class CustomerScope {
    record Key(String module, String id) {}
    record Customer(long id, PilotIdentity.Actor actor, Set<Key> members) {}

    private final PilotIdentity identity;
    private final JdbcTemplate pg;
    private final Governance governance;

    CustomerScope(PilotIdentity identity, JdbcTemplate pg, Governance governance) {
        this.identity = identity;
        this.pg = pg;
        this.governance = governance;
    }

    Set<Long> customers(PilotIdentity.Actor actor) {
        if (actor.isAdmin()) return null;
        return Set.copyOf(pg.queryForList("SELECT customer_id FROM user_customers WHERE username=?",
                Long.class, actor.username()));
    }

    Customer snapshot(String username, long id) {
        var actor = identity.active(username, false);
        authorize(actor, id);
        var members = new LinkedHashSet<Key>();
        for (var row : identity.customerRefs(id)) {
            String module = row[0], batch = row[1];
            if (!Catalog.MODULES.contains(module) || !Catalog.validId(batch)) continue;
            var key = new Key(module, Workbench.identity(batch));
            if (governance.visible(key.module(), key.id())) members.add(key);
        }
        return new Customer(id, actor, Set.copyOf(members));
    }

    void authorize(PilotIdentity.Actor actor, long id) {
        var allowed = customers(actor);
        if (id <= 0 || (allowed != null && !allowed.contains(id))) throw forbidden();
        if (!identity.customerExists(id)) {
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
