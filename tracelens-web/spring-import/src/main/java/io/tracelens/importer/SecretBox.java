package io.tracelens.importer;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

@Component
@ConditionalOnProperty(name = "TL_UNIFIED", havingValue = "true")
final class SecretBox {
    private static final SecureRandom RANDOM = new SecureRandom();
    private final byte[] key;
    private final boolean configured;

    SecretBox(@Value("${TL_SETTINGS_KEY:}") String key) {
        try {
            this.configured = !key.isEmpty();
            this.key = MessageDigest.getInstance("SHA-256").digest(key.getBytes(StandardCharsets.UTF_8));
        } catch (java.security.NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    String seal(String plaintext) {
        if (plaintext == null || plaintext.isEmpty()) return "";
        if (!configured) throw unavailable();
        try {
            byte[] nonce = new byte[12];
            RANDOM.nextBytes(nonce);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
            byte[] encrypted = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
            return "v1:" + Base64.getUrlEncoder().withoutPadding().encodeToString(
                    ByteBuffer.allocate(nonce.length + encrypted.length).put(nonce).put(encrypted).array());
        } catch (java.security.GeneralSecurityException error) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "Configuration encryption failed", error);
        }
    }

    String open(String ciphertext) {
        if (ciphertext == null || ciphertext.isEmpty()) return "";
        try {
            if (!ciphertext.startsWith("v1:")) throw new IllegalArgumentException("Unknown secret format");
            byte[] packed = Base64.getUrlDecoder().decode(ciphertext.substring(3));
            if (packed.length < 13) throw new IllegalArgumentException("Invalid secret payload");
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
                    new GCMParameterSpec(128, packed, 0, 12));
            return new String(cipher.doFinal(packed, 12, packed.length - 12), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException | java.security.GeneralSecurityException error) {
            throw unavailable();
        }
    }

    private static ResponseStatusException unavailable() {
        return new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,
                "Settings encryption key is missing or cannot decrypt this value");
    }
}
