package com.sam.key.web;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * 256-bit random token that authorises the browser tab started by this program.
 * <p>
 * It is sent as {@code Authorization: Bearer} header, never as a cookie: a browser
 * attaches cookies to cross-site requests automatically (CSRF), but a foreign page
 * cannot read or set this header for our origin.
 */
final class SessionToken {

    private final String value;

    SessionToken(SecureRandom random) {
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        this.value = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    String value() {
        return value;
    }

    /** Constant-time check of an {@code Authorization} header value. */
    boolean matchesHeader(String authorization) {
        if (authorization == null || !authorization.startsWith("Bearer ")) {
            return false;
        }
        byte[] presented = authorization.substring("Bearer ".length()).getBytes(US_ASCII);
        return MessageDigest.isEqual(presented, value.getBytes(US_ASCII));
    }
}
