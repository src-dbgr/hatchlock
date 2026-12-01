package app.hatchlock.web;

import app.hatchlock.crypto.Hmac;
import org.bouncycastle.crypto.digests.SHA256Digest;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.regex.Pattern;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * 256-bit random token that authorises the browser tab started by this program.
 * <p>
 * It is sent as {@code Authorization: Bearer} header, never as a cookie: a browser
 * attaches cookies to cross-site requests automatically (CSRF), but a foreign page
 * cannot read or set this header for our origin.
 */
final class SessionToken {

    /** 32 random bytes in base64url without padding: the token and the instance nonce. */
    static final Pattern FORMAT = Pattern.compile("[A-Za-z0-9_-]{43}");

    private final String value;

    SessionToken(SecureRandom random) {
        this.value = randomValue(random);
    }

    String value() {
        return value;
    }

    /** 32 random bytes in base64url (43 characters), e.g. a nonce for the instance challenge. */
    static String randomValue(SecureRandom random) {
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        try {
            return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    /** Constant-time check of an {@code Authorization} header value. */
    boolean matchesHeader(String authorization) {
        if (authorization == null || !authorization.startsWith("Bearer ")) {
            return false;
        }
        byte[] presented = authorization.substring("Bearer ".length()).getBytes(US_ASCII);
        return MessageDigest.isEqual(presented, value.getBytes(US_ASCII));
    }

    /** Answer of this server to an instance challenge (docs/API.md, {@code POST /api/instance}). */
    String proof(String nonce) {
        return proof(value, nonce);
    }

    /**
     * {@code base64url(HMAC-SHA-256(key = token, message = nonce))}, both as ASCII. Proves
     * knowledge of the token without revealing it.
     */
    static String proof(String token, String nonce) {
        byte[] key = token.getBytes(US_ASCII);
        try (Hmac hmac = new Hmac(new SHA256Digest(), key)) {
            hmac.update(nonce.getBytes(US_ASCII));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(hmac.doFinal());
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }
}
