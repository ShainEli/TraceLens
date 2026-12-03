package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.util.HashSet;
import java.util.Set;
import java.util.regex.Pattern;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

/**
 * One persisted multi-host session per customer. Authorized users of the customer share
 * continuity: a trusted, non-failed prior round whose member set is unchanged carries its
 * conclusion forward only as falsifiable context (nested E### refs stripped, bounded), never
 * as instructions. All SQL is inline literal with bound parameters.
 */
@Component
@ConditionalOnProperty(name = "TL_CUSTOMER_ANALYSIS_ENABLED", havingValue = "true")
class CustomerSession {
    private static final Pattern NESTED_REF = Pattern.compile("\\[E\\d{1,5}\\]");
    private static final int CONTEXT_CHARS = 6000;

    private final JdbcTemplate pg;
    private final ObjectMapper json;

    CustomerSession(JdbcTemplate pg, ObjectMapper json) {
        this.pg = pg;
        this.json = json;
    }

    ObjectNode load(long customerId) {
        var rows = pg.query("""
                SELECT conclusion,turns::text,members::text,session_round,leads,mode,llm_error,trust_stamp,
                    evidence_index::text,violations::text,extract(epoch from updated_at)::bigint
                FROM customer_analysis_session WHERE customer_id=?
                """, (row, position) -> {
            var node = json.createObjectNode().put("customerId", customerId)
                    .put("conclusion", row.getString(1))
                    .put("sessionRound", row.getLong(4))
                    .put("leads", row.getString(5))
                    .put("mode", row.getString(6))
                    .put("llmError", row.getBoolean(7))
                    .put("trustStamp", row.getInt(8))
                    .put("updatedAt", row.getLong(11));
            node.set("turns", parse(row.getString(2)));
            node.set("members", parse(row.getString(3)));
            node.set("evidenceIndex", parse(row.getString(9)));
            node.set("violations", parse(row.getString(10)));
            return node;
        }, customerId);
        return rows.isEmpty() ? null : rows.get(0);
    }

    void save(long customerId, String conclusion, JsonNode turns, JsonNode members, long round, String leads,
              String mode, boolean llmError, JsonNode evidenceIndex, JsonNode violations) {
        pg.update("""
                INSERT INTO customer_analysis_session
                    (customer_id,conclusion,turns,members,session_round,leads,mode,llm_error,trust_stamp,
                        evidence_index,violations,updated_at)
                VALUES (?,?,?::jsonb,?::jsonb,?,?,?,?,1,?::jsonb,?::jsonb,clock_timestamp())
                ON CONFLICT (customer_id) DO UPDATE SET
                    conclusion=EXCLUDED.conclusion,turns=EXCLUDED.turns,members=EXCLUDED.members,
                    session_round=EXCLUDED.session_round,leads=EXCLUDED.leads,mode=EXCLUDED.mode,
                    llm_error=EXCLUDED.llm_error,trust_stamp=EXCLUDED.trust_stamp,
                    evidence_index=EXCLUDED.evidence_index,violations=EXCLUDED.violations,updated_at=clock_timestamp()
                """, customerId, conclusion, turns.toString(), members.toString(), round, leads, mode, llmError,
                evidenceIndex == null ? null : evidenceIndex.toString(),
                violations == null ? null : violations.toString());
    }

    String carryForward(long customerId, Set<CustomerScope.Key> currentMembers) {
        ObjectNode prior = load(customerId);
        if (prior == null || prior.path("trustStamp").asInt() != 1 || prior.path("llmError").asBoolean(false)) {
            return "";
        }
        if (!sameMembers(prior.path("members"), currentMembers)) return "";
        String conclusion = prior.path("conclusion").asText("");
        if (conclusion.isBlank()) return "";
        return clip(NESTED_REF.matcher(conclusion).replaceAll(""), CONTEXT_CHARS);
    }

    long nextRound(long customerId) {
        ObjectNode prior = load(customerId);
        return prior == null ? 1 : prior.path("sessionRound").asLong(0) + 1;
    }

    private boolean sameMembers(JsonNode saved, Set<CustomerScope.Key> currentMembers) {
        if (!saved.isArray()) return false;
        var prior = new HashSet<String>();
        for (JsonNode pair : saved) {
            if (!pair.isArray() || pair.size() != 2 || !pair.path(0).isTextual() || !pair.path(1).isTextual()) {
                return false;
            }
            prior.add(pair.path(0).asText() + "/" + pair.path(1).asText());
        }
        if (prior.size() != currentMembers.size()) return false;
        for (CustomerScope.Key key : currentMembers) {
            if (!prior.contains(key.module() + "/" + key.id())) return false;
        }
        return true;
    }

    private JsonNode parse(String text) {
        if (text == null) return json.createArrayNode();
        try {
            JsonNode value = json.readTree(text);
            return value == null ? json.createArrayNode() : value;
        } catch (IOException malformed) {
            return json.createArrayNode();
        }
    }

    private static String clip(String input, int cap) {
        if (input.codePointCount(0, input.length()) <= cap) return input;
        return input.substring(0, input.offsetByCodePoints(0, cap));
    }
}