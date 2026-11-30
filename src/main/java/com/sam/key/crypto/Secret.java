package com.sam.key.crypto;

import java.nio.CharBuffer;
import java.text.Normalizer;
import java.util.Arrays;

import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * Secret key material that is wiped from memory on {@link #close()}.
 * <p>
 * Use with try-with-resources so the bytes do not outlive their use. The JVM
 * cannot guarantee that no other copy exists (e.g. after garbage collection or
 * inside {@link String}s), but this keeps the window as small as Java allows.
 */
public final class Secret implements AutoCloseable {

    private final byte[] bytes;
    private boolean destroyed = false;

    private Secret(byte[] bytes) {
        this.bytes = bytes;
    }

    /**
     * Takes ownership of the given bytes; the caller must not use the array afterwards.
     */
    public static Secret wrap(byte[] bytes) {
        return new Secret(bytes);
    }

    /**
     * Encodes a passphrase canonically: Unicode NFC normalisation, then UTF-8.
     * <p>
     * Without normalisation, the same visible passphrase (e.g. "ä" typed as one
     * code point or as "a" + combining diaeresis) could produce different keys on
     * different systems. The input array is wiped.
     */
    public static Secret fromPassphrase(char[] passphrase) {
        try {
            if (passphrase.length == 0) {
                throw new IllegalArgumentException("Passphrase must not be empty");
            }
            String normalized = Normalizer.normalize(CharBuffer.wrap(passphrase), Normalizer.Form.NFC);
            return new Secret(normalized.getBytes(UTF_8));
        } finally {
            Arrays.fill(passphrase, '\0');
        }
    }

    /**
     * Direct access to the secret bytes, without a copy. Callers must not keep a reference.
     */
    public byte[] bytes() {
        if (destroyed) {
            throw new IllegalStateException("Secret has already been destroyed");
        }
        return bytes;
    }

    public int length() {
        return bytes.length;
    }

    @Override
    public void close() {
        Arrays.fill(bytes, (byte) 0);
        destroyed = true;
    }
}
