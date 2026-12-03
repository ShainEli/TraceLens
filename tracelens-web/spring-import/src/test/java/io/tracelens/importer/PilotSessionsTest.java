package io.tracelens.importer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Date;
import org.junit.jupiter.api.Test;
import org.springframework.web.server.ResponseStatusException;

class PilotSessionsTest {
    private static final String KEY = "test-illustrative-signing-key-012345";
    private static final Instant NOW = Instant.parse("2026-11-21T08:00:00Z");
    private final PilotSessions sessions = new PilotSessions(KEY, 15, 7, Clock.fixed(NOW, ZoneOffset.UTC));

    @Test
    void acceptsAxumClaimsAndSeparatesTokenTypes() throws Exception {
        var token = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), new JWTClaimsSet.Builder()
                .subject("alice").claim("role", "viewer").claim("typ", "refresh")
                .expirationTime(Date.from(NOW.plusSeconds(1))).build());
        token.sign(new MACSigner(KEY.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        assertEquals("alice", sessions.subject(token.serialize(), "refresh"));
        assertThrows(ResponseStatusException.class, () -> sessions.subject(token.serialize(), "access"));
    }

    @Test
    void rejectsExpiredCredentialsAndWrongSigningKey() {
        String token = sessions.issue("alice", "viewer", "access");
        assertEquals("alice", sessions.subject(token, "access"));
        var expired = new PilotSessions(KEY, 15, 7, Clock.fixed(NOW.plusSeconds(900), ZoneOffset.UTC));
        assertThrows(ResponseStatusException.class, () -> expired.subject(token, "access"));
        var different = new PilotSessions(KEY + "different", 15, 7, Clock.fixed(NOW, ZoneOffset.UTC));
        assertThrows(ResponseStatusException.class, () -> different.subject(token, "access"));
    }
}
