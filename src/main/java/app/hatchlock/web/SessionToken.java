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

    /**
     * Challenge v1, answered by older instances ({@code proto=1}), which a starter still checks:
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

    /**
     * Challenge v2, bound to the listener that answers it (docs/API.md, {@code POST
     * /api/instance}): {@code base64url(HMAC-SHA-256(key = token, message = nonce || 0x00 ||
     * listener))}, all three as ASCII, where {@code listener} is {@link #listener}. A process
     * that squats one address family cannot relay the nonce to the instance on the other
     * family and pass the answer off as its own: the answer names the address it came from.
     * Frozen by the vectors in {@code challenge-v2-vectors.txt} (test resources).
     */
    static String proofV2(String token, String nonce, String listener) {
        byte[] key = token.getBytes(US_ASCII);
        try (Hmac hmac = new Hmac(new SHA256Digest(), key)) {
            hmac.update(nonce.getBytes(US_ASCII));
            hmac.update((byte) 0);
            hmac.update(listener.getBytes(US_ASCII));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(hmac.doFinal());
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    /** Label that starts every message of the page proof; its space never occurs in a nonce (base64url). */
    static final String PAGE_PROOF_LABEL = "hatchlock page proof";

    /**
     * The page proof ({@code GET /api/proof}, docs/API.md): an open tab asks for it before it sends its
     * token or a secret, and checks it with the token it holds, so that a program that took the app's
     * address after the app stopped gets nothing ({@code web/src/lib/instanceProof.ts} is the other side).
     * {@code base64url(HMAC-SHA-256(key = token, message = "hatchlock page proof" || 0x00 || nonce || 0x00
     * || origin))}, all as ASCII, where {@code origin} is the app's own {@code http://localhost:P}. The
     * label keeps it apart from both instance challenges, whose messages start with the nonce: no
     * answer of one can be used as an answer of another.
     */
    static String pageProof(String token, String nonce, String origin) {
        byte[] key = token.getBytes(US_ASCII);
        try (Hmac hmac = new Hmac(new SHA256Digest(), key)) {
            hmac.update(PAGE_PROOF_LABEL.getBytes(US_ASCII));
            hmac.update((byte) 0);
            hmac.update(nonce.getBytes(US_ASCII));
            hmac.update((byte) 0);
            hmac.update(origin.getBytes(US_ASCII));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(hmac.doFinal());
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    /**
     * The constant string {@code A} of a listener in challenge v2: {@code "127.0.0.1:<port>"}
     * or {@code "[::1]:<port>"}, the port in decimal without leading zeros. Never produced by
     * Java's address formatting, which would give {@code 0:0:0:0:0:0:0:1} or a leading slash.
     */
    static String listener(boolean ipv6, int port) {
        if (port < 1 || port > 65535) {
            throw new IllegalArgumentException("port out of range: " + port);
        }
        return (ipv6 ? "[::1]:" : "127.0.0.1:") + port;
    }
}
