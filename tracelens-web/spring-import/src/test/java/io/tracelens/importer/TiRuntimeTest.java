package io.tracelens.importer;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;

class TiRuntimeTest {
    @Test void tiRequestsUseTypedPathsAndServerSideCredentials() {
        for (String kind : new String[]{"ip", "domain", "hash"}) {
            var request = Ioc.tiRequest(new Settings.TiConfig(
                    "https://ti.internal", "controlled-key", false), kind, "value with spaces").build();
            assertEquals("https://ti.internal/mcp-ti/threat_intelligence_query_" + kind + "?query=value+with+spaces",
                    request.uri().toString());
            assertEquals("Bearer controlled-key", request.headers().firstValue("Authorization").orElseThrow());
        }
        var keyless = Ioc.tiRequest(new Settings.TiConfig(
                "http://127.0.0.1:9000", "", false), "ip", "192.0.2.1").build();
        assertTrue(keyless.headers().firstValue("Authorization").isEmpty());
    }
}
