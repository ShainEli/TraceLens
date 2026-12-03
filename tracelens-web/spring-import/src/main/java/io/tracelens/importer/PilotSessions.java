package io.tracelens.importer;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.time.Clock;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

@Component
@ConditionalOnProperty(name = "TL_PILOT_ENABLED", havingValue = "true")
class PilotSessions {
    private final MACSigner signer;
    private final MACVerifier verifier;
    private final long accessMinutes;
    private final long refreshDays;
    private final Clock clock;

    @Autowired
    PilotSessions(@Value("${TL_PILOT_JWT_SECRET}") String secret,
                  @Value("${TL_ACCESS_TTL_MIN:120}") long accessMinutes,
                  @Value("${TL_REFRESH_TTL_DAYS:14}") long refreshDays) {
        this(secret, accessMinutes, refreshDays, Clock.systemUTC());
    }

    PilotSessions(String secret, long accessMinutes, long refreshDays, Clock clock) {
        if (accessMinutes <= 0 || refreshDays <= 0) throw new IllegalArgumentException("Invalid session duration");
        try {
            byte[] key = secret.getBytes(StandardCharsets.UTF_8);
            this.signer = new MACSigner(key);
            this.verifier = new MACVerifier(key);
        } catch (JOSEException e) {
            throw new IllegalArgumentException("Pilot signing key must contain at least 32 bytes");
        }
        this.accessMinutes = accessMinutes;
        this.refreshDays = refreshDays;
        this.clock = clock;
    }

    String issue(String username, String role, String type) {
        var now = clock.instant().truncatedTo(ChronoUnit.SECONDS);
        var expiration = type.equals("access") ? now.plus(accessMinutes, ChronoUnit.MINUTES)
                : now.plus(refreshDays, ChronoUnit.DAYS);
        var jwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.HS256).type(JOSEObjectType.JWT).build(),
                new JWTClaimsSet.Builder().subject(username).claim("role", role).claim("typ", type)
                        .expirationTime(Date.from(expiration)).build());
        try {
            jwt.sign(signer);
            return jwt.serialize();
        } catch (JOSEException e) {
            throw new IllegalStateException("Unable to sign pilot session", e);
        }
    }

    String subject(String token, String type) {
        return validated(token, type).getSubject();
    }

    record Access(String actor, long expiresAt) {}

    Access access(String authorization) {
        if (!authorization.startsWith("Bearer ")) throw unauthorized();
        var claims = validated(authorization.substring(7), "access");
        return new Access(claims.getSubject(), claims.getExpirationTime().toInstant().getEpochSecond());
    }

    private JWTClaimsSet validated(String token, String type) {
        if (token == null || token.length() > 4096) throw unauthorized();
        try {
            var jwt = SignedJWT.parse(token);
            if (!JWSAlgorithm.HS256.equals(jwt.getHeader().getAlgorithm()) || !jwt.verify(verifier)) {
                throw unauthorized();
            }
            var claims = jwt.getJWTClaimsSet();
            if (!type.equals(claims.getStringClaim("typ")) || claims.getExpirationTime() == null
                    || !claims.getExpirationTime().toInstant().isAfter(clock.instant())
                    || claims.getSubject() == null || claims.getSubject().isBlank()) {
                throw unauthorized();
            }
            return claims;
        } catch (ParseException | JOSEException e) {
            throw unauthorized();
        }
    }

    static ResponseStatusException unauthorized() {
        return new ResponseStatusException(HttpStatus.UNAUTHORIZED);
    }
}
