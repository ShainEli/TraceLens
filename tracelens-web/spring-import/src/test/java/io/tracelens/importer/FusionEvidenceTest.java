package io.tracelens.importer;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

class FusionEvidenceTest {
    @Test
    void removesAuthorityAndQueryFromFusionMiddlewarePaths() {
        assertEquals("/evidence", FusionEvidence.safePath("https://fixture-user:fixture-pass@example.test/evidence?key=foo#bar"));
        assertEquals("/evidence", FusionEvidence.safePath("//fixture-user:fixture-pass@example.test/evidence#bar"));
        assertEquals("/evidence", FusionEvidence.safePath("/evidence?key=foo"));
        assertEquals("/", FusionEvidence.safePath("http:/fixture-user:fixture-pass@example.test/evidence"));
    }
}
