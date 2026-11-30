package com.sam.key.crypto;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharsetEncoder;
import java.nio.charset.CodingErrorAction;
import java.text.Normalizer;
import java.util.Arrays;

import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * Secret key material that is wiped from memory on {@link #close()}.
 * <p>
 * Use with try-with-resources so the bytes do not outlive their use. Together with
 * a non-moving garbage collector (see {@code Main}) every secret exists exactly once
 * in memory and is overwritten after use.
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
     * <p>
     * No copy is made for ASCII input (always in NFC) and for input that is already
     * in NFC - which is what keyboards produce. Only decomposed input has to pass
     * through {@link Normalizer}, whose result is an unwipeable {@link String}.
     */
    public static Secret fromPassphrase(char[] passphrase) {
        try {
            if (passphrase.length == 0) {
                throw new IllegalArgumentException("Passphrase must not be empty");
            }
            CharBuffer chars = CharBuffer.wrap(passphrase);
            if (isAscii(passphrase) || Normalizer.isNormalized(chars, Normalizer.Form.NFC)) {
                return new Secret(encodeUtf8(passphrase));
            }
            char[] normalized = Normalizer.normalize(chars, Normalizer.Form.NFC).toCharArray();
            try {
                return new Secret(encodeUtf8(normalized));
            } finally {
                Arrays.fill(normalized, '\0');
            }
        } finally {
            Arrays.fill(passphrase, '\0');
        }
    }

    /**
     * UTF-8 encoding into a fresh array, without intermediate {@link String} and
     * without leaving copies in temporary buffers. The input is not modified.
     */
    public static byte[] encodeUtf8(char[] chars) {
        CharsetEncoder encoder = UTF_8.newEncoder()
                .onMalformedInput(CodingErrorAction.REPLACE)
                .onUnmappableCharacter(CodingErrorAction.REPLACE);
        // one char needs at most 3 bytes (a surrogate pair: 2 chars, 4 bytes)
        byte[] buffer = new byte[chars.length * 3];
        try {
            ByteBuffer out = ByteBuffer.wrap(buffer);
            encoder.encode(CharBuffer.wrap(chars), out, true);
            encoder.flush(out);
            return Arrays.copyOf(buffer, out.position());
        } finally {
            Arrays.fill(buffer, (byte) 0);
        }
    }

    private static boolean isAscii(char[] chars) {
        for (char c : chars) {
            if (c >= 0x80) {
                return false;
            }
        }
        return true;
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
