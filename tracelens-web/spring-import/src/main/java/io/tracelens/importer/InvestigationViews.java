package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

/**
 * 调查视图：把一次调查现场（页面 + 批次 + 筛选/页签/时间窗，即分享链接的路径与查询串）存成有归属的视图。
 * 归属沿用应急笔记模型——仅本人（customer_id 为空）或归属某客户；写需 responder/admin，改归属仅创建者与管理员。
 * 视图只存导航意图（路径 + 查询串），不存事件结果、证据正文或研判结论；打开时权限仍由服务端逐次校验。
 */
@Service
@ConditionalOnExpression("'${TL_COLLAB_PHASE:off}' != 'off'")
class InvestigationViews {
    // 合法路由集合；MODULE_BY_PATH 仅含工作台路径->模块，跨模块页不在其中（无单一批次）。
    private static final Set<String> ROUTES = Set.of(
            "/windows/", "/linux/", "/middleware/", "/database/", "/edr/",
            "/search/", "/timeline/", "/collaboration/");
    private static final Map<String, String> MODULE_BY_PATH = Map.of(
            "/windows/", "windows", "/linux/", "linux", "/middleware/", "middleware",
            "/database/", "database", "/edr/", "edr");
    // 查询参数白名单（各页 normalize 的并集）；view/next/expired 是导航元参数，不属于现场。
    private static final Set<String> PARAM_KEYS = Set.of(
            "batch", "tab", "mode", "page", "perPage", "q", "ip", "user", "sourceIp", "method",
            "status", "keyword", "source", "kind", "sourceFile", "eventId", "timeStart", "timeEnd", "timeMode",
            "modules", "module", "edr", "table", "focus", "anchor", "window", "value", "ioc");
    private static final Set<String> NUMERIC_KEYS = Set.of(
            "page", "perPage", "status", "eventId", "timeStart", "timeEnd", "anchor", "window");
    private static final Set<String> TIME_MODES = Set.of("all", "include_undated", "undated");
    private static final String VIEWS = "SELECT id,name,remark,path,query,owner,customer_id customerId,created_at createdAt FROM investigation_view";

    private final CollabMode mode;
    private final CollabStore store;
    private final CollabScope access;
    private final Catalog catalog;
    private final PilotIdentity identity;
    private final JdbcTemplate pg;
    private final TransactionTemplate tx;

    InvestigationViews(CollabMode mode, CollabStore store, CollabScope access, Catalog catalog,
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
            case "view_list" -> list(username, args);
            case "view_get" -> get(username, Customers.requiredId(args, "id"));
            default -> mutation(username, command, args);
        };
    }

    private ArrayNode list(String username, JsonNode args) {
        var actor = identity.active(username, false);
        Set<Long> allowed = access.customers(actor);
        Long customer = Customers.optionalId(args, "customerId");
        if (customer != null) access.authorize(actor, customer);
        var result = store.read(c -> list(c, actor, allowed, customer));
        access.recheckActor(actor, allowed);
        if (customer != null) access.authorize(actor, customer);
        return result;
    }

    private ArrayNode list(Connection c, PilotIdentity.Actor actor, Set<Long> allowed, Long customer) throws SQLException {
        String order = " ORDER BY id DESC LIMIT 1001";
        if (customer != null) return store.rows(c, VIEWS + " WHERE customer_id=?" + order, customer);
        if (allowed == null) return store.rows(c, VIEWS + order);
        var parameters = new ArrayList<Object>();
        parameters.add(actor.username());
        parameters.addAll(allowed);
        String grants = allowed.isEmpty() ? "" : " OR customer_id IN ("
                + String.join(",", java.util.Collections.nCopies(allowed.size(), "?")) + ")";
        return store.rows(c, VIEWS + " WHERE (customer_id IS NULL AND owner=?)" + grants + order, parameters.toArray());
    }

    private ObjectNode get(String username, long id) {
        var actor = identity.active(username, false);
        Set<Long> allowed = access.customers(actor);
        var result = store.read(c -> existingView(c, actor, allowed, id));
        access.recheckActor(actor, allowed);
        return result;
    }

    private Object mutation(String username, String command, JsonNode args) {
        mode.write();
        if (!List.of("view_save", "view_update", "view_delete").contains(command)) throw Customers.error(HttpStatus.NOT_FOUND);
        String request = Customers.uuidOrFresh(args.path("requestId"));
        String fingerprint = Customers.digest(args.toString());
        return tx.execute(status -> {
            var actor = identity.active(username, true);
            if (!CollabScope.writeRole(actor)) throw CollabScope.forbidden();
            var grants = access.customers(actor);
            return store.write(c -> {
                var prior = store.rows(c, "SELECT kind,fingerprint,response FROM collab_request WHERE actor=? AND request_id=?",
                        username, request);
                if (!prior.isEmpty()) {
                    var entry = prior.get(0);
                    if (!command.equals(entry.path("kind").asText()) || !fingerprint.equals(entry.path("fingerprint").asText())) {
                        throw Customers.error(HttpStatus.CONFLICT);
                    }
                    if (!"view_delete".equals(command)) {
                        long replayId = "view_save".equals(command)
                                ? store.object(entry.path("response").asText()).path("id").longValue()
                                : Customers.requiredId(args, "id");
                        existingView(c, actor, grants, replayId);
                    }
                    return store.object(entry.path("response").asText());
                }
                ObjectNode response = switch (command) {
                    case "view_save" -> save(c, actor, grants, args);
                    case "view_update" -> update(c, actor, grants, args);
                    default -> delete(c, actor, grants, args);
                };
                var audit = store.json.createObjectNode().put("requestId", request);
                if (response.has("id")) audit.set("id", response.path("id"));
                if (args.has("customerId")) audit.set("customerId", args.path("customerId"));
                store.audit(c, username, command, response.path("id").asText(), audit);
                CollabStore.change(c, "INSERT INTO collab_request VALUES(?,?,?,?,?)",
                        username, request, command, fingerprint, response.toString());
                return response;
            });
        });
    }

    private ObjectNode save(Connection c, PilotIdentity.Actor actor, Set<Long> allowed, JsonNode args) throws SQLException {
        String name = Customers.requiredText(args, "name", 150);
        String remark = Customers.text(args, "remark", 500, "");
        String path = normalizePath(Customers.requiredText(args, "path", 64));
        String query = Customers.text(args, "query", 4096, "");
        validateTarget(actor.username(), path, query);
        Long customer = Customers.optionalId(args, "customerId");
        if (customer != null) {
            if (allowed != null && !allowed.contains(customer)) throw CollabScope.forbidden();
            requireCustomer(c, customer);
        }
        long id = store.insert(c, "INSERT INTO investigation_view(name,remark,path,query,owner,customer_id) VALUES(?,?,?,?,?,?)",
                name, remark, path, query, actor.username(), customer);
        return ok().put("id", id);
    }

    private ObjectNode update(Connection c, PilotIdentity.Actor actor, Set<Long> allowed, JsonNode args) throws SQLException {
        long id = Customers.requiredId(args, "id");
        ObjectNode prior = existingView(c, actor, allowed, id);
        String name = args.has("name") ? Customers.requiredText(args, "name", 150) : prior.path("name").asText();
        String remark = args.has("remark") ? Customers.text(args, "remark", 500, "") : prior.path("remark").asText("");
        String path = args.has("path") ? normalizePath(Customers.requiredText(args, "path", 64)) : prior.path("path").asText();
        String query = args.has("query") ? Customers.text(args, "query", 4096, "") : prior.path("query").asText("");
        if (args.has("path") || args.has("query")) validateTarget(actor.username(), path, query);
        // 改归属仅创建者与管理员；其余编辑沿用笔记的归属校验（existingView 已校验）。
        Long oldCustomer = Customers.optionalId(prior, "customerId");
        Long newCustomer = args.has("customerId") ? Customers.optionalId(args, "customerId") : oldCustomer;
        if (!java.util.Objects.equals(oldCustomer, newCustomer)) {
            boolean creator = actor.username().equals(prior.path("owner").asText());
            if (!creator && !actor.isAdmin()) throw CollabScope.forbidden();
            if (newCustomer != null) {
                if (allowed != null && !allowed.contains(newCustomer)) throw CollabScope.forbidden();
                requireCustomer(c, newCustomer);
            }
        }
        CollabStore.change(c, "UPDATE investigation_view SET name=?,remark=?,path=?,query=?,customer_id=? WHERE id=?",
                name, remark, path, query, newCustomer, id);
        return ok().put("id", id);
    }

    private ObjectNode delete(Connection c, PilotIdentity.Actor actor, Set<Long> allowed, JsonNode args) throws SQLException {
        long id = Customers.requiredId(args, "id");
        existingView(c, actor, allowed, id);
        CollabStore.change(c, "DELETE FROM investigation_view WHERE id=?", id);
        return ok().put("id", id);
    }

    private ObjectNode existingView(Connection c, PilotIdentity.Actor actor, Set<Long> allowed, long id) throws SQLException {
        var rows = store.rows(c, VIEWS + " WHERE id=?", id);
        if (rows.isEmpty()) throw CollabScope.forbidden();
        ObjectNode record = (ObjectNode) rows.get(0);
        Long customer = Customers.optionalId(record, "customerId");
        if (allowed != null && (customer == null ? !actor.username().equals(record.path("owner").asText())
                : !allowed.contains(customer))) throw CollabScope.forbidden();
        if (customer != null) requireCustomer(c, customer);
        return record;
    }

    private void requireCustomer(Connection c, long id) throws SQLException {
        if (store.rows(c, "SELECT id FROM customer WHERE id=?", id).isEmpty()) throw Customers.error(HttpStatus.NOT_FOUND);
    }

    private String normalizePath(String path) {
        String normalized = path.endsWith("/") ? path : path + "/";
        if (!ROUTES.contains(normalized)) throw Customers.error(HttpStatus.BAD_REQUEST);
        return normalized;
    }

    /** 校验链接：路由白名单、参数白名单与长度、数值范围；带 batch 时须对保存者可见。 */
    private void validateTarget(String username, String path, String query) {
        if (query.indexOf('\u0000') >= 0 || query.codePoints().anyMatch(Character::isISOControl)) {
            throw Customers.error(HttpStatus.BAD_REQUEST);
        }
        var params = new LinkedHashMap<String, String>();
        if (!query.isEmpty()) {
            for (String pair : query.split("&")) {
                int eq = pair.indexOf('=');
                String key = decode(eq < 0 ? pair : pair.substring(0, eq));
                String value = decode(eq < 0 ? "" : pair.substring(eq + 1));
                if (!PARAM_KEYS.contains(key) || value.length() > 2048
                        || value.codePoints().anyMatch(Character::isISOControl)) {
                    throw Customers.error(HttpStatus.BAD_REQUEST);
                }
                if (NUMERIC_KEYS.contains(key) && !value.isEmpty() && !value.matches("\\d{1,13}")) {
                    throw Customers.error(HttpStatus.BAD_REQUEST);
                }
                if ("timeMode".equals(key) && !value.isEmpty() && !TIME_MODES.contains(value)) {
                    throw Customers.error(HttpStatus.BAD_REQUEST);
                }
                params.put(key, value);
            }
        }
        String batch = params.get("batch");
        if (batch != null && !batch.isEmpty()) {
            // 工作台页模块由路径定；协作页溯源的模块由 module 参数定。
            String module = MODULE_BY_PATH.getOrDefault(path, params.get("module"));
            if (module == null || !Catalog.MODULES.contains(module) || !Catalog.validId(batch)) {
                throw Customers.error(HttpStatus.BAD_REQUEST);
            }
            var key = new Catalog.Key(module, Workbench.identity(batch));
            var scope = catalog.scope(username, List.of(module));
            if (!scope.allows(key) || !catalog.visible(key)) throw CollabScope.forbidden();
        }
    }

    private static String decode(String value) {
        try {
            return URLDecoder.decode(value, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException malformed) {
            throw Customers.error(HttpStatus.BAD_REQUEST);
        }
    }

    private ObjectNode ok() { return store.json.createObjectNode().put("ok", true); }
}
