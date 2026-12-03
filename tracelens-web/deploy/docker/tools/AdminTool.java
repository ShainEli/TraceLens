import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.util.List;
import java.util.Set;
import io.minio.BucketExistsArgs;
import io.minio.MakeBucketArgs;
import io.minio.MinioClient;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;

/**
 * Deployment bootstrap for the unified instance, run with the application's own libraries.
 *
 *   init                       pre-seed note.db (customer/batch_ref) and create the S3 buckets
 *   admin-create --user U [--role R]   insert the first administrator; password read from stdin
 *   admin-passwd --user U              reset a password; new password read from stdin
 *
 * The password never appears in a process argument. Exit code 2 means the account already
 * exists (create) or is unknown (passwd) and nothing was changed.
 */
public final class AdminTool {
    private static final Set<String> ROLES = Set.of("admin", "responder", "viewer");

    public static void main(String[] args) throws Exception {
        if (args.length == 0) {
            usage();
        }
        switch (args[0]) {
            case "init" -> init();
            case "admin-create" -> admin(false, args);
            case "admin-passwd" -> admin(true, args);
            default -> usage();
        }
    }

    private static void init() throws Exception {
        Path data = Path.of(required("TL_PILOT_DATA")).toAbsolutePath().normalize();
        Path note = data.resolve("db");
        Files.createDirectories(note);
        // Upload bodies are spooled here by the servlet container (java.io.tmpdir points at it),
        // so large uploads occupy the data volume instead of the container's writable layer.
        Files.createDirectories(data.getParent().resolve("work-cache/tmp"));
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + note.resolve("note.db"));
             var sql = connection.createStatement()) {
            // Same DDL as the desktop customer store: the unified instance reads these two tables
            // but never creates them, so a fresh deployment must seed them before the app starts.
            sql.execute("PRAGMA encoding = 'UTF-8'");
            sql.execute("""
                    CREATE TABLE IF NOT EXISTS customer (
                      id INTEGER PRIMARY KEY AUTOINCREMENT,
                      name TEXT NOT NULL UNIQUE,
                      remark TEXT,
                      created_at TEXT NOT NULL DEFAULT (datetime('now','localtime'))
                    )
                    """);
            sql.execute("""
                    CREATE TABLE IF NOT EXISTS batch_ref (
                      id INTEGER PRIMARY KEY AUTOINCREMENT,
                      module TEXT NOT NULL,
                      batch_id TEXT NOT NULL,
                      customer_id INTEGER NOT NULL,
                      created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')),
                      UNIQUE(module, batch_id)
                    )
                    """);
            sql.execute("CREATE INDEX IF NOT EXISTS idx_br_customer ON batch_ref(customer_id)");
        }
        System.out.println("note.db ready: " + note.resolve("note.db"));

        MinioClient client = MinioClient.builder().endpoint(required("TL_S3_ENDPOINT"))
                .credentials(required("TL_S3_ACCESS_KEY"), required("TL_S3_SECRET_KEY")).build();
        for (String bucket : List.of(required("TL_S3_BATCH_BUCKET"), required("TL_S3_RAW_BUCKET"))) {
            ensureBucket(client, bucket);
        }
    }

    private static void ensureBucket(MinioClient client, String bucket) throws Exception {
        for (int attempt = 1; ; attempt++) {
            try {
                if (!client.bucketExists(BucketExistsArgs.builder().bucket(bucket).build())) {
                    client.makeBucket(MakeBucketArgs.builder().bucket(bucket).build());
                }
                System.out.println("bucket ready: " + bucket);
                return;
            } catch (Exception e) {
                if (attempt == 12) {
                    throw e;
                }
                System.out.println("object storage not ready, retrying (" + attempt + "/12)");
                Thread.sleep(5_000);
            }
        }
    }

    private static void admin(boolean reset, String[] args) throws Exception {
        String user = null;
        String role = "admin";
        for (int index = 1; index < args.length; index++) {
            if ("--user".equals(args[index]) && index + 1 < args.length) {
                user = args[++index];
            } else if ("--role".equals(args[index]) && index + 1 < args.length) {
                role = args[++index];
            }
        }
        if (user == null || user.isBlank() || user.length() > 128 || !ROLES.contains(role)) {
            usage();
        }
        String password = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8)).readLine();
        // Bootstrap accounts enforce 12–1024 printable characters; the application accepts up to 1024.
        if (password == null || password.length() < 12 || password.length() > 1024
                || !password.chars().allMatch(c -> c >= 0x21 && c <= 0x7e)) {
            System.err.println("password must be 12-1024 printable characters without spaces");
            System.exit(2);
        }
        String hash = hashPassword(password);
        try (Connection connection = DriverManager.getConnection(required("SPRING_DATASOURCE_URL"),
                required("SPRING_DATASOURCE_USERNAME"), required("SPRING_DATASOURCE_PASSWORD"))) {
            int changed;
            if (reset) {
                try (var statement = connection.prepareStatement("UPDATE users SET password_hash=? WHERE username=?")) {
                    statement.setString(1, hash);
                    statement.setString(2, user);
                    changed = statement.executeUpdate();
                }
            } else {
                try (var statement = connection.prepareStatement(
                        "INSERT INTO users (username,password_hash,role) VALUES (?,?,?) ON CONFLICT (username) DO NOTHING")) {
                    statement.setString(1, user);
                    statement.setString(2, hash);
                    statement.setString(3, role);
                    changed = statement.executeUpdate();
                }
            }
            if (changed == 0) {
                System.err.println(reset ? "unknown user: " + user : "user already exists, password kept: " + user);
                System.exit(2);
            }
            System.out.println(reset ? "password reset: " + user : "user created: " + user + " (" + role + ")");
        }
    }

    /** Salted, memory-hard Argon2id through the same Spring encoder the application verifies with. */
    private static String hashPassword(String raw) {
        return Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8().encode(raw);
    }

    private static String required(String key) {
        String value = System.getenv(key);
        if (value == null || value.isBlank()) {
            throw new IllegalStateException("missing environment variable " + key);
        }
        return value;
    }

    private static void usage() {
        System.err.println("usage: AdminTool init | admin-create --user NAME [--role admin|responder|viewer]"
                + " | admin-passwd --user NAME");
        System.exit(64);
    }
}
