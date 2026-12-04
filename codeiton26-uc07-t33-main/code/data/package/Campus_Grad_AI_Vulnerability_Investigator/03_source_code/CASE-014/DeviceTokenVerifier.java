package io.hackathon.sample.telemetry.security;

import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.util.Base64;
import java.util.Optional;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Tokens have the form {@code deviceId.expiryEpochSeconds.base64urlSignature} where the signature is
 * HMAC-SHA256 over {@code deviceId.expiryEpochSeconds}.
 */
public class DeviceTokenVerifier {

    private final byte[] key;
    private final long maxSkewSeconds;
    private final Clock clock;

    public DeviceTokenVerifier(byte[] key, long maxSkewSeconds, Clock clock) {
        if (key == null || key.length < 32) {
            throw new IllegalArgumentException("HMAC key must be at least 256 bits");
        }
        this.key = key.clone();
        this.maxSkewSeconds = maxSkewSeconds;
        this.clock = clock;
    }

    public Optional<String> verify(String token) {
        if (token == null || token.length() > 512) {
            return Optional.empty();
        }
        String[] parts = token.split("\\.");
        if (parts.length != 3 || parts[0].isEmpty()) {
            return Optional.empty();
        }
        long expiry;
        try {
            expiry = Long.parseLong(parts[1]);
        } catch (NumberFormatException e) {
            return Optional.empty();
        }
        if (clock.instant().getEpochSecond() > expiry + maxSkewSeconds) {
            return Optional.empty();
        }
        byte[] expected = sign(parts[0] + "." + parts[1]);
        byte[] provided;
        try {
            provided = Base64.getUrlDecoder().decode(parts[2]);
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
        return MessageDigest.isEqual(expected, provided) ? Optional.of(parts[0]) : Optional.empty();
    }

    private byte[] sign(String payload) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(payload.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException | InvalidKeyException e) {
            throw new IllegalStateException(e);
        }
    }
}
