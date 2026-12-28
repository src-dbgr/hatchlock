package app.hatchlock;

import app.hatchlock.crypto.Secret;
import app.hatchlock.vault.ReEntry;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;

import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * A passkey in software, as a browser and an authenticator with CTAP2 {@code hmac-secret} answer with one: the PRF
 * output is {@code HMAC-SHA-256(CredRandom, SHA-256("WebAuthn PRF" || 0x00 || salt))} (WebAuthn Level 3, PRF
 * extension), with one {@code CredRandom} for assertions with user verification and another one without.
 */
public final class TestAuthenticator {

    public static final int UP = 0x01;
    public static final int UV = 0x04;

    public final byte[] credentialId;
    private final byte[] credRandomWithUv;
    private final byte[] credRandomWithoutUv;

    public TestAuthenticator(int seed) {
        this.credentialId = filled(20, seed);
        this.credRandomWithUv = filled(32, seed + 100);
        this.credRandomWithoutUv = filled(32, seed + 200);
    }

    public byte[] prf(byte[] salt) {
        return prf(salt, true);
    }

    public byte[] prf(byte[] salt, boolean userVerified) {
        try {
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            sha256.update("WebAuthn PRF\0".getBytes(UTF_8));
            Mac hmac = Mac.getInstance("HmacSHA256");
            hmac.init(new SecretKeySpec(userVerified ? credRandomWithUv : credRandomWithoutUv, "HmacSHA256"));
            return hmac.doFinal(sha256.digest(salt));
        } catch (java.security.GeneralSecurityException e) {
            throw new AssertionError(e);
        }
    }

    /** The answer for the vault layer; the caller closes the PRF output. */
    public ReEntry.Passkey answer(byte[] salt) {
        return new ReEntry.Passkey(credentialId, Secret.wrap(prf(salt)));
    }

    /** {@code authenticatorData} of an assertion: rpIdHash, flags, counter 1. */
    public static byte[] authenticatorData(String rpId, int flags) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(rpId.getBytes(UTF_8));
            return ByteBuffer.allocate(37).put(hash).put((byte) flags).putInt(1).array();
        } catch (java.security.GeneralSecurityException e) {
            throw new AssertionError(e);
        }
    }

    /** {@code clientDataJSON} as browsers write it. */
    public static byte[] clientData(String type, byte[] challenge, String origin) {
        return ("{\"type\":\"" + type + "\",\"challenge\":\""
                + Base64.getUrlEncoder().withoutPadding().encodeToString(challenge) + "\",\"origin\":\"" + origin
                + "\",\"crossOrigin\":false}").getBytes(UTF_8);
    }

    private static byte[] filled(int length, int value) {
        byte[] bytes = new byte[length];
        Arrays.fill(bytes, (byte) value);
        return bytes;
    }
}
