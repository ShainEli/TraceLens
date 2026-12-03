package io.tracelens.importer;

import java.util.List;
import java.util.Set;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

@Component
@ConditionalOnProperty(name = "TL_ANALYSIS_ENABLED", havingValue = "true")
class Mode {
    private static final Set<String> MODULES = Set.of("windows", "linux", "edr", "middleware", "database");

    private final String profile;
    private final String replica;
    private final String module;
    private final boolean fusion;
    private final boolean tiered;
    private final boolean unified;

    @org.springframework.beans.factory.annotation.Autowired
    Mode(@Value("${TL_ANALYSIS_PROFILE:candidate}") String profile,
               @Value("${TL_ANALYSIS_REPLICA:A}") String replica,
               @Value("${TL_PILOT_ENABLED:false}") boolean pilot,
               @Value("${TL_WORKBENCH_ENABLED:false}") boolean workbench,
               @Value("${TL_IMPORT_MODULE:windows}") String module,
               @Value("${TL_GOVERNANCE:off}") String governance,
               @Value("${TL_CROSS_PHASE:off}") String cross,
               @Value("${TL_COLLAB_PHASE:off}") String collaboration,
               @Value("${TL_WINDOWS_FUSION:false}") boolean fusion,
               @Value("${TL_WINDOWS_TIERED:false}") boolean tiered,
               @Value("${TL_UNIFIED:false}") boolean unified) {
        this(profile, replica, pilot, workbench, module, governance, cross, collaboration,
                fusion, tiered, unified, false);
    }

    /**
     * Unified unified deployments drop the dedicated-pilot invariants (read-only governance,
     * cross and collaboration off) because authorization is enforced per request; the flags
     * are validated in PilotController instead. Per-module views are created through
     * {@link #forModule(String)} with fusion and tiered available on the Windows stack only.
     */
    private Mode(String profile, String replica, boolean pilot, boolean workbench, String module,
                       String governance, String cross, String collaboration,
                       boolean fusion, boolean tiered, boolean unified, boolean moduleView) {
        this.profile = profile;
        this.replica = replica;
        this.module = module;
        boolean windows = "windows".equals(module);
        this.fusion = (fusion || tiered) && windows;
        this.tiered = tiered && windows;
        this.unified = unified;
        boolean validProfile = "candidate".equals(profile) ? ("A".equals(replica) || "B".equals(replica))
                : "compatibility".equals(profile) && "compatibility".equals(replica);
        if (!pilot || !workbench || !MODULES.contains(module) || !validProfile
                || ((fusion || tiered) && !windows)
                || (!unified && (!"read-only".equals(governance)
                        || !"off".equals(cross) || !"off".equals(collaboration)))) {
            throw new IllegalArgumentException("Analysis requires a dedicated pilot with a supported module and valid replica");
        }
    }

    /** Per-module view for the unified stack factory: fusion/tiered stick to Windows. */
    Mode forModule(String target) {
        if (!unified) throw new IllegalArgumentException("Module views require the unified deployment");
        if (!MODULES.contains(target)) throw new IllegalArgumentException("Unsupported analysis module");
        boolean windows = "windows".equals(target);
        return new Mode(profile, replica, true, true, target, "read-only", "off", "off",
                windows && (fusion || tiered), windows && tiered, true, true);
    }

    /** Modules served by this deployment: all five when unified, otherwise the pilot module. */
    List<String> modules() {
        return unified ? List.of("windows", "linux", "edr", "middleware", "database") : List.of(module);
    }

    String profile() { return profile; }

    String replica() { return replica; }

    String module() { return module; }

    boolean unified() { return unified; }

    boolean edr() { return "edr".equals(module); }

    boolean middleware() { return "middleware".equals(module); }

    boolean database() { return "database".equals(module); }

    boolean fusion() { return fusion; }

    boolean tiered() { return tiered; }

    static boolean isTiered(String analysisMode) {
        return "tier1".equals(analysisMode) || "tier2".equals(analysisMode);
    }

    String requireAnalysisMode(String supplied) {
        if ("single".equals(supplied) || (fusion && "fusion".equals(supplied)) || (tiered && isTiered(supplied))) {
            return supplied;
        }
        throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Unsupported analysis mode");
    }

    boolean writable() { return "candidate".equals(profile); }

    void requireWritable() {
        if (!writable()) throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Analysis writes are paused");
    }
}
