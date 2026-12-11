package app.hatchlock.web;

import app.hatchlock.crypto.Secret;
import app.hatchlock.crypto.Utf8;
import app.hatchlock.message.Code;
import app.hatchlock.message.InvalidInputException;

import java.util.Arrays;
import java.util.Map;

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

    /**
     * Splits {@code body} into as many fields as it holds (at least one), for requests whose number
     * of fields depends on their first one. The body is not modified; the caller wipes it.
     *
     * @throws IllegalArgumentException if the frame is malformed
     */
    static SecretFrame parseAll(byte[] body) {
        int count = 0;
        int offset = 0;
        while (offset < body.length) {
            if (body.length - offset < 4) {
                throw malformed();
            }
            long length = ((long) (body[offset] & 0xFF) << 24) | ((body[offset + 1] & 0xFF) << 16)
                    | ((body[offset + 2] & 0xFF) << 8) | (body[offset + 3] & 0xFF);
            offset += 4;
            if (length > body.length - offset) {
                throw malformed();
            }
            offset += (int) length;
            count++;
        }
        if (count == 0) {
            throw malformed();
        }
        return parse(body, count);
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
            throw new InvalidInputException(Code.VALUE_REQUIRED, "The " + name + " is required",
                    Map.of("what", whatOf(name)));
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
        return Utf8.decode(utf8); // its exception says "The text is not valid UTF-8"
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

    /** The name of a required value as the {@code what} of {@code VALUE_REQUIRED} (docs/API.md). */
    static String whatOf(String name) {
        return switch (name) {
            case "master passphrase" -> "master";
            case "new master passphrase" -> "newMaster";
            default -> name;
        };
    }

    private static IllegalArgumentException malformed() {
        return new InvalidInputException(Code.MALFORMED_REQUEST, "Malformed request");
    }

    /** Never prints field contents. */
    @Override
    public String toString() {
        return "SecretFrame[fields=" + fields.length + "]";
    }
}
