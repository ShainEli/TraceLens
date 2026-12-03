package io.tracelens.importer;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.beans.factory.DisposableBean;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.InitializingBean;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.http.HttpStatus;

/**
 * Unified unified stack factory: one {@link Model} + {@link Runs} pair per served
 * module, each bound to its per-module {@link Mode} view. Legacy single-module pilots keep
 * exactly one stack, so their behaviour is unchanged. Lifecycle callbacks that would normally be
 * driven by container annotations are invoked here because the stacks are factory-created.
 */
@Component
@ConditionalOnProperty(name = "TL_ANALYSIS_ENABLED", havingValue = "true")
class Stacks implements InitializingBean, DisposableBean {
    record Stack(Mode mode, Model model, Runs runs) {}

    private final Map<String, Stack> stacks = new LinkedHashMap<>();

    Stacks(PilotIdentity identity, Governance governance, GovernanceCustody custody,
                 Evidence evidence, ObjectProvider<EdrEvidence> edrEvidence,
                 ObjectProvider<MiddlewareEvidence> middlewareEvidence,
                 ObjectProvider<DatabaseEvidence> databaseEvidence,
                 ObjectProvider<FusionEvidence> fusionEvidence, ObjectProvider<Tiered> tiered,
                 Mode deployment, JdbcTemplate pg, TransactionTemplate tx, ObjectMapper json,
                 ObjectProvider<Settings> settings,
                 @Value("${TL_PILOT_DATA}") Path root,
                 @Value("${TL_ANALYSIS_MODEL_URL:}") String endpoint,
                 @Value("${TL_ANALYSIS_MODEL_SECRET:}") String secret) {
        for (String module : deployment.modules()) {
            Mode view = deployment.forModule(module);
            Model model = new Model(identity, governance, custody, evidence,
                    edrEvidence, middlewareEvidence, databaseEvidence, fusionEvidence, tiered, view,
                    pg, tx, json, settings.getIfAvailable(), root, endpoint, secret);
            Runs runs = new Runs(pg, tx, json, identity, model, view);
            stacks.put(module, new Stack(view, model, runs));
        }
    }

    Stack get(String module) {
        Stack stack = stacks.get(module);
        if (stack == null) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Unsupported analysis module");
        return stack;
    }

    @Override
    public void afterPropertiesSet() {
        stacks.values().forEach(stack -> stack.runs().beginExpiry());
    }

    @Override
    public void destroy() {
        stacks.values().forEach(stack -> {
            stack.runs().stopWorkers();
            stack.model().close();
        });
    }
}
