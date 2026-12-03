package io.tracelens.importer;

import java.util.List;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

@Component
@ConditionalOnExpression("'${TL_COLLAB_PHASE:off}' != 'off'")
class CollabMode {
    private static final List<String> PHASES = List.of("analysis", "collaboration", "reports");
    private final String phase;
    private final String profile;

    CollabMode(@Value("${TL_COLLAB_PHASE:off}") String phase,
                     @Value("${TL_COLLAB_PROFILE:candidate}") String profile) {
        if (!PHASES.contains(phase) || !List.of("candidate", "compatibility").contains(profile)) {
            throw new IllegalArgumentException("Invalid collaboration profile");
        }
        this.phase = phase;
        this.profile = profile;
    }

    String phase() { return phase; }
    String profile() { return profile; }
    boolean writable() { return "candidate".equals(profile); }

    void require(String requested) {
        if (PHASES.indexOf(phase) < PHASES.indexOf(requested)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
    }

    void write() {
        if (!writable()) throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE);
    }
}
