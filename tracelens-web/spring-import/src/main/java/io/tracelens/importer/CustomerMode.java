package io.tracelens.importer;

import java.util.Set;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

/**
 * Dedicated customer multi-host session pilot. Unlike the single-module Analysis analysis
 * pilots, this instance is customer-scoped and cross-module: it analyses the explicitly
 * assigned member batches of one customer (windows/linux/middleware/database/edr) in a
 * persisted fusion/agent session. It therefore requires the collaboration and cross phases
 * to be off (a dedicated pilot) while the workbench and read-only governance stay available
 * for the scoped read-only investigation tools.
 */
@Component
@ConditionalOnProperty(name = "TL_CUSTOMER_ANALYSIS_ENABLED", havingValue = "true")
class CustomerMode {
    static final Set<String> MODES = Set.of("fusion", "agent");
    private final String profile;
    private final String replica;
    private final boolean unified;

    CustomerMode(@Value("${TL_CUSTOMER_ANALYSIS_PROFILE:candidate}") String profile,
                       @Value("${TL_CUSTOMER_ANALYSIS_REPLICA:A}") String replica,
                       @Value("${TL_PILOT_ENABLED:false}") boolean pilot,
                       @Value("${TL_WORKBENCH_ENABLED:false}") boolean workbench,
                       @Value("${TL_GOVERNANCE:off}") String governance,
                       @Value("${TL_CROSS_PHASE:off}") String cross,
                       @Value("${TL_COLLAB_PHASE:off}") String collaboration,
                       @Value("${TL_UNIFIED:false}") boolean unified) {
        this.profile = profile;
        this.replica = replica;
        this.unified = unified;
        boolean validProfile = "candidate".equals(profile) ? ("A".equals(replica) || "B".equals(replica))
                : "compatibility".equals(profile) && "compatibility".equals(replica);
        if (!pilot || !workbench || !validProfile
                || (!unified && (!"read-only".equals(governance)
                        || !"off".equals(cross) || !"off".equals(collaboration)))) {
            throw new IllegalArgumentException("Customer session requires a dedicated pilot with workbench and read-only governance");
        }
    }

    String profile() { return profile; }

    String replica() { return replica; }

    boolean unified() { return unified; }

    boolean writable() { return "candidate".equals(profile); }

    void requireWritable() {
        if (!writable()) throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Customer analysis writes are paused");
    }

    String requireAnalysisMode(String supplied) {
        if (MODES.contains(supplied)) return supplied;
        throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Unsupported customer analysis mode");
    }

    static boolean isAgent(String analysisMode) { return "agent".equals(analysisMode); }
}
