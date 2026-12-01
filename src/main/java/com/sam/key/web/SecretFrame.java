package com.sam.key.web;

import com.sam.key.crypto.Secret;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CoderResult;
import java.nio.charset.CodingErrorAction;
import java.util.Arrays;

import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * The "secret frame" of docs/API.md: a request body of length-prefixed fields, so that
 * secrets arrive as bytes and never become {@link String}s. Each field is a 4-byte
 * unsigned big-endian length {@code n} followed by {@code n} bytes; a length of 0 means
 * "empty or absent".
 * <p>
 * The frame must contain exactly the expected number of fields and nothing after them;
 * anything else is malformed ({@link IllegalArgumentException}, i.e. 400, with a message that
 * never repeats content). Every field is an owned copy, wiped by {@link #close()}.
 */
final class SecretFrame implements AutoCloseable {

    private final byte[][] fields;

    private SecretFrame(byte[][] fields) {
        this.fields = fields;
    }

    /**
     * Splits {@code body} into exactly {@code fieldCount} fields. The body is not modified;
     * the caller wipes it.
     *
     * @throws IllegalArgumentException if the frame is malformed
     */
    static SecretFrame parse(byte[] body, int fieldCount) {
        byte[][] fields = new byte[fieldCount][];
        boolean done = false;
        try {
            int offset = 0;
            for (int i = 0; i < fieldCount; i++) {
                if (body.length - offset < 4) {
                    throw malformed();
                }
                long length = ((long) (body[offset] & 0xFF) << 24) | ((body[offset + 1] & 0xFF) << 16)
                        | ((body[offset + 2] & 0xFF) << 8) | (body[offset + 3] & 0xFF);
                offset += 4;
                if (length > body.length - offset) {
                    throw malformed();
                }
                fields[i] = Arrays.copyOfRange(body, offset, offset + (int) length);
                offset += (int) length;
            }
            if (offset != body.length) {
                throw malformed();
            }
            done = true;
            return new SecretFrame(fields);
        } finally {
            if (!done) {
                wipe(fields);
            }
        }
    }

    int size() {
        return fields.length;
    }

    boolean isEmpty(int index) {
        return fields[index].length == 0;
    }

    /** Direct access to a field, without a copy. Callers must not keep a reference. */
    byte[] field(int index) {
        return fields[index];
    }

    /**
     * A field as a passphrase (NFC, UTF-8). The caller closes it.
     *
     * @throws IllegalArgumentException if the field is empty or not valid UTF-8
     */
    Secret passphrase(int index, String name) {
        if (isEmpty(index)) {
            throw new IllegalArgumentException("The " + name + " is required");
        }
        return Secret.fromUtf8Passphrase(fields[index].clone()); // wipes the copy
    }

    /**
     * A field decoded strictly from UTF-8 into an owned {@code char[]}; the caller wipes it.
     *
     * @throws IllegalArgumentException if the field is not valid UTF-8
     */
    char[] chars(int index) {
        return decodeUtf8(fields[index]);
    }

    /**
     * Strict UTF-8 decoding into an owned {@code char[]}, without a {@link String} and without
     * leaving copies in temporary buffers. The input is not modified.
     *
     * @throws IllegalArgumentException if the bytes are not valid UTF-8 (the message contains no content)
     */
    static char[] decodeUtf8(byte[] utf8) {
        char[] buffer = new char[utf8.length]; // UTF-8 never yields more chars than bytes
        try {
            CharsetDecoder decoder = UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT);
            CharBuffer out = CharBuffer.wrap(buffer);
            CoderResult result = decoder.decode(ByteBuffer.wrap(utf8), out, true);
            if (result.isError()) {
                throw new IllegalArgumentException("The text is not valid UTF-8");
            }
            result = decoder.flush(out);
            if (result.isError()) {
                throw new IllegalArgumentException("The text is not valid UTF-8");
            }
            return Arrays.copyOf(buffer, out.position());
        } finally {
            Arrays.fill(buffer, '\0');
        }
    }

    @Override
    public void close() {
        wipe(fields);
    }

    private static void wipe(byte[][] fields) {
        for (byte[] field : fields) {
            if (field != null) {
                Arrays.fill(field, (byte) 0);
            }
        }
    }

    private static IllegalArgumentException malformed() {
        return new IllegalArgumentException("Malformed request");
    }

    /** Never prints field contents. */
    @Override
    public String toString() {
        return "SecretFrame[fields=" + fields.length + "]";
    }
}
