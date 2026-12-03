package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.NullNode;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.mvc.method.annotation.StreamingResponseBody;

@RestController
@ConditionalOnProperty(name = "TL_UPLOAD_ENABLED", havingValue = "true")
class UploadController {
    private static final Pattern KEY = Pattern.compile("[A-Za-z0-9_-]{16,128}");
    private final PilotIdentity identity;
    private final PilotSessions sessions;
    private final Storage storage;
    private final Queue queue;
    private final JdbcTemplate pg;
    private final ObjectMapper json;

    UploadController(PilotIdentity identity, PilotSessions sessions, Storage storage,
                           Queue queue, JdbcTemplate pg, ObjectMapper json) {
        this.identity = identity;
        this.sessions = sessions;
        this.storage = storage;
        this.queue = queue;
        this.pg = pg;
        this.json = json;
    }

    @ModelAttribute
    void headers(HttpServletResponse response) {
        response.setHeader("Cache-Control", "no-store");
        response.setHeader("X-TraceLens-Backend", "spring-upload");
    }

    private PilotIdentity.Actor actor(String authorization) {
        if (authorization == null || !authorization.startsWith("Bearer ")) throw PilotSessions.unauthorized();
        return identity.active(sessions.subject(authorization.substring(7), "access"), false);
    }

    PilotIdentity.Actor uploader(String authorization) {
        var actor = actor(authorization);
        if (!actor.isAdmin() && !actor.role().equals("responder")) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        }
        return actor;
    }

    @PostMapping(path = "/api/batches", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    @ResponseStatus(HttpStatus.ACCEPTED)
    Map<String, UUID> upload(@RequestHeader(name = "Authorization", required = false) String token,
                             @RequestHeader("Idempotency-Key") String key,
                             @RequestParam("module") String module, @RequestParam("file") MultipartFile file) {
        var actor = uploader(token);
        if (!queue.serves(module) || !KEY.matcher(key).matches() || file.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        }
        if (file.getSize() > Storage.MAX_UPLOAD) throw new ResponseStatusException(HttpStatus.PAYLOAD_TOO_LARGE);
        final String filename;
        try {
            filename = Storage.safeFilename(file.getOriginalFilename());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        }
        try (var local = storage.incoming(filename)) {
            Storage.Digest digest;
            try (var source = file.getInputStream(); var target = Files.newOutputStream(local.path())) {
                digest = Storage.copy(source, target, Storage.MAX_UPLOAD);
            }
            if (digest.size() != file.getSize()) throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
            uploader(token);
            var reservation = queue.reserve(module, actor.username(), key, filename, digest.size(), digest.sha());
            var job = reservation.job();
            if (!reservation.created()) {
                if ("receiving".equals(job.status())) throw new ResponseStatusException(HttpStatus.CONFLICT);
                return Map.of("taskId", job.id());
            }
            try {
                storage.storeRaw(job.id(), local.path(), digest.size(), digest.sha());
                uploader(token);
                return Map.of("taskId", queue.ready(job.id()).id());
            } catch (IOException e) {
                queue.rejectReceiving(job.id());
                throw e;
            } catch (ResponseStatusException e) {
                if (e.getStatusCode() == HttpStatus.UNAUTHORIZED || e.getStatusCode() == HttpStatus.FORBIDDEN) {
                    queue.rejectReceiving(job.id(), "UPLOAD_AUTH_REVOKED");
                }
                throw e;
            }
        } catch (IOException e) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Upload could not be verified");
        }
    }

    @GetMapping("/api/tasks/{id}")
    Map<String, Object> status(@PathVariable UUID id,
                               @RequestHeader(name = "Authorization", required = false) String token) {
        var caller = actor(token);
        var task = queue.status(id);
        if (task.isPresent()) {
            var job = task.get();
            checkOwner(caller, job.owner());
            if ("receiving".equals(job.status())) throw missing();
            return response(id, job.status(), job.progress(), job.message(), job.result(), job.error());
        }
        // Drained Axum uploads remain readable under their original IDs.
        return pg.query("""
                SELECT created_by,status,progress,message,result::text,error
                FROM tasks WHERE id=? AND kind='upload' AND module = ANY(?)
                """, (row, index) -> {
                    checkOwner(caller, row.getString(1));
                    String result = row.getString(5);
                    try {
                        return response(id, row.getString(2), row.getInt(3), row.getString(4),
                                result == null ? null : json.readTree(result), row.getString(6));
                    } catch (IOException e) {
                        throw new java.sql.SQLException("Invalid task result", e);
                    }
                }, id, queue.servedKeys()).stream().findFirst().orElseThrow(UploadController::missing);
    }

    @GetMapping(path = "/api/tasks/{id}/events", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    StreamingResponseBody events(@PathVariable UUID id,
                                 @RequestHeader(name = "Authorization", required = false) String token,
                                 HttpServletResponse response) {
        status(id, token);
        response.setHeader("X-Accel-Buffering", "no");
        return output -> {
            String previous = "";
            int idle = 0;
            for (int poll = 0; poll < 120; poll++) {
                Map<String, Object> snapshot;
                try {
                    snapshot = status(id, token);
                } catch (ResponseStatusException revoked) {
                    return;
                }
                String encoded = json.writeValueAsString(snapshot);
                if (!encoded.equals(previous)) {
                    output.write(("event: task\ndata: " + encoded + "\n\n").getBytes(StandardCharsets.UTF_8));
                    output.flush();
                    previous = encoded;
                    idle = 0;
                } else if (++idle >= 10) {
                    output.write(": heartbeat\n\n".getBytes(StandardCharsets.UTF_8));
                    output.flush();
                    idle = 0;
                }
                if ("done".equals(snapshot.get("status")) || "failed".equals(snapshot.get("status"))) return;
                try {
                    Thread.sleep(500);
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    return;
                }
            }
        };
    }

    private static Map<String, Object> response(UUID id, String status, int progress, String message,
                                                 JsonNode result, String error) {
        var response = new LinkedHashMap<String, Object>();
        response.put("taskId", id);
        response.put("status", status);
        response.put("progress", progress);
        response.put("message", message);
        response.put("result", result == null ? NullNode.getInstance() : result);
        response.put("error", error);
        return response;
    }

    private static void checkOwner(PilotIdentity.Actor actor, String owner) {
        if (!actor.isAdmin() && !actor.username().equals(owner)) throw missing();
    }

    private static ResponseStatusException missing() {
        return new ResponseStatusException(HttpStatus.NOT_FOUND);
    }
}
