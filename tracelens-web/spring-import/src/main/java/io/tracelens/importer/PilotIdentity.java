package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.NullNode;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;
import org.sqlite.SQLiteConfig;

@Service
@ConditionalOnProperty(name = "TL_PILOT_ENABLED", havingValue = "true")
class PilotIdentity {
    private static final Set<String> ROLES = Set.of("admin", "responder", "viewer");
    private static final Pattern BATCH_ID = Pattern.compile("[A-Za-z0-9-]{1,64}");
    private static final Pattern UUID_ID = Pattern.compile("(?i)[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}|[0-9a-f]{32}");
    private static final LinkOption NO_LINKS = LinkOption.NOFOLLOW_LINKS;

    record Actor(String username, String role) {
        boolean isAdmin() {
            return role.equals("admin");
        }
    }

    private record Account(String hash, String role, boolean disabled) {}
    private record User(String username, String role, boolean disabled) {}
    record Scope(boolean admin, Set<String> batchIds) {
        boolean allows(String id) {
            return admin || (BATCH_ID.matcher(id).matches() && batchIds.contains(batchKey(id)));
        }
    }

    private final JdbcTemplate jdbc;
    private final ObjectMapper json;
    private final Path note;
    private final Argon2PasswordEncoder passwords = Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8();

    PilotIdentity(JdbcTemplate jdbc, ObjectMapper json, @Value("${TL_PILOT_DATA}") Path root) {
        this.jdbc = jdbc;
        this.json = json;
        this.note = root.resolve("db/note.db").toAbsolutePath().normalize();
    }

    Actor login(String username, String password, String ip) {
        if (username == null || username.isBlank() || username.length() > 128
                || password == null || password.length() > 1024) {
            throw PilotSessions.unauthorized();
        }
        var users = jdbc.query("SELECT password_hash, role, disabled FROM users WHERE username=?",
                (row, index) -> new Account(row.getString(1), row.getString(2), row.getBoolean(3)), username);
        if (!users.isEmpty()) {
            var account = users.get(0);
            if (!account.disabled() && ROLES.contains(account.role()) && passwords.matches(password, account.hash())) {
                Actor actor = active(username, false);
                audit(actor.username(), "login", "ok", ip);
                return actor;
            }
        }
        audit(username, "login_failed", "", ip);
        throw PilotSessions.unauthorized();
    }

    Actor active(String username, boolean lock) {
        String sql = "SELECT role FROM users WHERE username=? AND NOT disabled" + (lock ? " FOR UPDATE" : "");
        var roles = jdbc.queryForList(sql, String.class, username);
        if (roles.isEmpty() || !ROLES.contains(roles.get(0))) throw PilotSessions.unauthorized();
        return new Actor(username, roles.get(0));
    }

    Scope scope(Actor actor) {
        return scope(actor, "windows");
    }

    Scope scope(Actor actor, String module) {
        if (actor.isAdmin()) return new Scope(true, Set.of());
        var customers = new HashSet<>(jdbc.queryForList(
                "SELECT customer_id FROM user_customers WHERE username=?", Long.class, actor.username()));
        var batches = new HashSet<String>();
        if (!customers.isEmpty()) {
            try (var connection = openNote(); var statement = connection.prepareStatement("""
                         SELECT r.batch_id,r.customer_id FROM batch_ref r
                         JOIN customer c ON c.id=r.customer_id WHERE r.module=?
                         """)) {
                statement.setString(1, module);
                try (var rows = statement.executeQuery()) {
                    while (rows.next()) {
                        String id = rows.getString(1);
                        if (customers.contains(rows.getLong(2)) && BATCH_ID.matcher(id).matches()) {
                            batches.add(batchKey(id));
                        }
                    }
                }
            } catch (SQLException e) {
                throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Customer access unavailable");
            }
        }
        return new Scope(false, batches);
    }

    @Transactional
    public Object administer(String username, String command, JsonNode args, String ip) {
        Actor actor = active(username, true);
        if (!actor.isAdmin()) throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        return switch (command) {
            case "admin_list_users" -> listUsers();
            case "admin_audit_log" -> auditLog(args);
            case "admin_create_user" -> {
                String target = requiredText(args, "username", 128);
                String password = requiredText(args, "password", 1024);
                String role = role(args, args.has("role") ? null : "responder");
                if (Boolean.TRUE.equals(jdbc.queryForObject(
                        "SELECT EXISTS (SELECT 1 FROM user_customers WHERE username=?)", Boolean.class, target))) {
                    throw new ResponseStatusException(HttpStatus.CONFLICT, "Historical customer grants require review");
                }
                try {
                    jdbc.update("INSERT INTO users (username,password_hash,role) VALUES (?,?,?)",
                            target, passwords.encode(password), role);
                } catch (DuplicateKeyException e) {
                    throw new ResponseStatusException(HttpStatus.CONFLICT);
                }
                audit(actor.username(), command, target, ip, Map.of("role", role));
                yield Map.of("username", target, "role", role);
            }
            case "admin_disable_user" -> {
                String target = requiredText(args, "username", 128);
                JsonNode disabled = args.path("disabled");
                boolean disabledValue = disabled.isBoolean() ? disabled.booleanValue()
                        : integer(args, "disabled", "disabled", 1) != 0;
                updateUser(jdbc.update("UPDATE users SET disabled=? WHERE username=?",
                        disabledValue, target));
                audit(actor.username(), command, target, ip, Map.of("disabled", disabledValue));
                yield NullNode.getInstance();
            }
            case "admin_set_role" -> {
                String target = requiredText(args, "username", 128);
                String role = role(args, null);
                updateUser(jdbc.update("UPDATE users SET role=? WHERE username=?", role, target));
                audit(actor.username(), command, target, ip, Map.of("role", role));
                yield NullNode.getInstance();
            }
            case "admin_assign_customer", "admin_unassign_customer" -> {
                String target = requiredText(args, "username", 128);
                long customerId = integer(args, "customerId", "customer_id", 0);
                if (customerId <= 0) throw badRequest();
                jdbc.query("SELECT pg_advisory_xact_lock(hashtextextended(?,0))", row -> {}, "collaboration-customer:" + customerId);
                boolean targetExists = !jdbc.queryForList("SELECT username FROM users WHERE username=? FOR UPDATE",
                        String.class, target).isEmpty();
                if (command.equals("admin_assign_customer")) {
                    requireCustomer(customerId);
                    if (!targetExists) {
                        throw new ResponseStatusException(HttpStatus.NOT_FOUND);
                    }
                    jdbc.update("INSERT INTO user_customers (username,customer_id) VALUES (?,?) ON CONFLICT DO NOTHING",
                            target, customerId);
                } else {
                    jdbc.update("DELETE FROM user_customers WHERE username=? AND customer_id=?", target, customerId);
                }
                audit(actor.username(), command, target, ip, Map.of("customerId", customerId));
                yield NullNode.getInstance();
            }
            default -> throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        };
    }

    private Object listUsers() {
        var validCustomers = new HashSet<Long>();
        try (var connection = openNote(); var statement = connection.createStatement();
             var rows = statement.executeQuery("SELECT id FROM customer")) {
            while (rows.next()) validCustomers.add(rows.getLong(1));
        } catch (SQLException e) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Customer access unavailable");
        }
        var grants = new HashMap<String, ArrayList<Long>>();
        jdbc.query("SELECT username, customer_id FROM user_customers ORDER BY customer_id", row -> {
            long customer = row.getLong(2);
            if (validCustomers.contains(customer)) {
                grants.computeIfAbsent(row.getString(1), ignored -> new ArrayList<>()).add(customer);
            }
        });
        return jdbc.query("SELECT username, role, disabled FROM users ORDER BY username",
                (row, index) -> new User(row.getString(1), row.getString(2), row.getBoolean(3))).stream()
                .map(user -> Map.of("username", user.username(), "role", user.role(), "disabled", user.disabled(),
                        "customerIds", grants.getOrDefault(user.username(), new ArrayList<>())))
                .toList();
    }

    private Object auditLog(JsonNode args) {
        long page = Math.max(1, integer(args, "page", "page", 1));
        long perPage = Math.max(1, Math.min(200, integer(args, "perPage", "per_page", 50)));
        if ((page - 1) > Long.MAX_VALUE / perPage) throw badRequest();
        var filters = new ArrayList<Object>();
        String where = " WHERE true";
        if (args.hasNonNull("username")) {
            where += " AND username=?";
            filters.add(requiredText(args, "username", 128));
        }
        if (args.hasNonNull("action")) {
            where += " AND action=?";
            filters.add(requiredText(args, "action", 128));
        }
        Long total = jdbc.queryForObject("SELECT COUNT(*) FROM audit_log" + where, Long.class, filters.toArray());
        filters.add(perPage);
        filters.add((page - 1) * perPage);
        var rows = jdbc.query("""
                SELECT jsonb_build_object('id',id,'username',username,'action',action,'target',target,
                    'detail',detail,'createdAt',created_at::text)::text FROM audit_log
                """ + where + " ORDER BY id DESC LIMIT ? OFFSET ?", (row, index) -> {
                    try {
                        return json.readTree(row.getString(1));
                    } catch (IOException e) {
                        throw new SQLException("Invalid audit data", e);
                    }
                }, filters.toArray());
        return Map.of("total", Objects.requireNonNull(total), "data", rows);
    }

    private void requireCustomer(long id) {
        try (var connection = openNote(); var query = connection.prepareStatement("SELECT id FROM customer WHERE id=?")) {
            query.setLong(1, id);
            try (var rows = query.executeQuery()) {
                if (!rows.next()) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
            }
        } catch (SQLException e) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Customer access unavailable");
        }
    }

    boolean sameCustomer(String firstModule, String first, String secondModule, String second) {
        try (var connection = openNote()) {
            connection.setAutoCommit(false);
            var a = batchCustomers(connection, firstModule, first);
            var b = batchCustomers(connection, secondModule, second);
            return a.size() == 1 && a.equals(b);
        } catch (SQLException error) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Customer evidence scope unavailable");
        }
    }

    private static Set<Long> batchCustomers(Connection connection, String module, String key) throws SQLException {
        boolean uuid = GovernanceCustody.uuid(key) != null;
        try (var query = connection.prepareStatement(uuid
                ? "SELECT DISTINCT customer_id FROM batch_ref WHERE module=? AND lower(replace(batch_id,'-',''))=?"
                : "SELECT DISTINCT customer_id FROM batch_ref WHERE module=? AND batch_id=?")) {
            query.setString(1, module);
            query.setString(2, uuid ? key.replace("-", "") : key);
            var matched = new HashSet<Long>();
            try (var rows = query.executeQuery()) {
                while (rows.next()) matched.add(rows.getLong(1));
            }
            return matched;
        }
    }

    private Connection openNote() throws SQLException {
        if (!Files.isDirectory(note.getParent(), NO_LINKS) || !Files.isRegularFile(note, NO_LINKS)) {
            throw new SQLException("Customer database missing");
        }
        for (String suffix : Set.of("-shm", "-wal", "-journal")) {
            if (Files.isSymbolicLink(note.resolveSibling("note.db" + suffix))) {
                throw new SQLException("Invalid customer database sidecar");
            }
        }
        var config = new SQLiteConfig();
        config.setReadOnly(true);
        config.setBusyTimeout(5_000);
        return DriverManager.getConnection("jdbc:sqlite:" + note.toUri().toASCIIString() + "?mode=ro", config.toProperties());
    }

    /** Explicitly assigned member batches of one customer across modules (module, batch_id). */
    List<String[]> customerRefs(long customerId) {
        try (var connection = openNote();
             var statement = connection.prepareStatement(
                     "SELECT r.module,r.batch_id FROM batch_ref r JOIN customer c ON c.id=r.customer_id WHERE c.id=? ORDER BY r.module,r.batch_id")) {
            statement.setLong(1, customerId);
            var rows = new java.util.ArrayList<String[]>();
            try (var result = statement.executeQuery()) {
                while (result.next()) rows.add(new String[]{result.getString(1), result.getString(2)});
            }
            return rows;
        } catch (SQLException e) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Customer access unavailable");
        }
    }

    boolean customerExists(long customerId) {
        try (var connection = openNote();
             var statement = connection.prepareStatement("SELECT id FROM customer WHERE id=?")) {
            statement.setLong(1, customerId);
            try (var result = statement.executeQuery()) {
                return result.next();
            }
        } catch (SQLException e) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Customer access unavailable");
        }
    }

    record CustomerInfo(long id, String name, String remark) {}

    /** Customers visible to an actor: all for admin (allowed=null), otherwise the granted ids. */
    List<CustomerInfo> customerList(Set<Long> allowed) {
        try (var connection = openNote();
             var statement = connection.prepareStatement("SELECT id,name,remark FROM customer ORDER BY id")) {
            var rows = new ArrayList<CustomerInfo>();
            try (var result = statement.executeQuery()) {
                while (result.next()) {
                    long id = result.getLong(1);
                    if (allowed != null && !allowed.contains(id)) continue;
                    rows.add(new CustomerInfo(id, result.getString(2), result.getString(3)));
                }
            }
            return rows;
        } catch (SQLException e) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Customer access unavailable");
        }
    }

    private static String batchKey(String id) {
        if (UUID_ID.matcher(id).matches()) {
            return id.replace("-", "").toLowerCase(java.util.Locale.ROOT);
        }
        return id;
    }

    private void audit(String username, String action, String target, String ip) {
        jdbc.update("INSERT INTO audit_log(username,action,target,ip) VALUES (?,?,?,?)", username, action, target, ip);
    }

    private void audit(String username, String action, String target, String ip, Map<String, ?> detail) {
        jdbc.update("INSERT INTO audit_log(username,action,target,ip,detail) VALUES (?,?,?,?,?::jsonb)",
                username, action, target, ip, json.valueToTree(detail).toString());
    }

    private static void updateUser(int count) {
        if (count != 1) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
    }

    static String requiredText(JsonNode args, String key, int max) {
        JsonNode value = args.path(key);
        if (!value.isTextual() || value.asText().isBlank() || value.asText().length() > max) throw badRequest();
        return value.asText();
    }

    private static long integer(JsonNode args, String key, String alias, long defaultValue) {
        JsonNode value = args.hasNonNull(key) ? args.path(key) : args.path(alias);
        if (value.isMissingNode() || value.isNull()) return defaultValue;
        if (value.isIntegralNumber() && value.canConvertToLong()) return value.longValue();
        if (value.isTextual()) {
            try {
                return Long.parseLong(value.textValue());
            } catch (NumberFormatException ignored) {
                throw badRequest();
            }
        }
        throw badRequest();
    }

    private static String role(JsonNode args, String defaultRole) {
        String role = defaultRole == null ? requiredText(args, "role", 16) : defaultRole;
        if (!ROLES.contains(role)) throw badRequest();
        return role;
    }

    private static ResponseStatusException badRequest() {
        return new ResponseStatusException(HttpStatus.BAD_REQUEST);
    }
}
