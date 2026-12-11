package app.hatchlock.crypto;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CharsetEncoder;
import java.nio.charset.CoderResult;
import java.nio.charset.CodingErrorAction;
import java.util.Arrays;

import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * UTF-8 conversion between owned {@code byte[]} and {@code char[]} for secrets: no
 * {@link String} is created and no copy is left behind in temporary buffers. The one place
 * for this; callers wrap the {@link InvalidUtf8Exception} into their own message.
 */
public final class Utf8 {

    private Utf8() {
    }

    /** Invalid UTF-8; the message never contains the content. */
    public static final class InvalidUtf8Exception extends IllegalArgumentException
            implements app.hatchlock.message.Coded {

        private final int offset;

        InvalidUtf8Exception(int offset) {
            super("The text is not valid UTF-8");
            this.offset = offset;
        }

        @Override
        public app.hatchlock.message.Code code() {
            return app.hatchlock.message.Code.TEXT_NOT_UTF8;
        }

        @Override
        public java.util.Map<String, Object> data() {
            return java.util.Map.of();
        }

        /** Index of the first byte that could not be decoded. */
        public int offset() {
            return offset;
        }
    }

    /**
     * Strict decoding of a whole array. The input is not modified.
     *
     * @throws InvalidUtf8Exception if the bytes are not valid UTF-8
     */
    public static char[] decode(byte[] utf8) {
        return decode(utf8, 0, utf8.length);
    }

    /**
     * Strict decoding of {@code length} bytes from {@code offset}. The input is not modified.
     *
     * @return an owned array; the caller wipes it
     * @throws InvalidUtf8Exception if the bytes are not valid UTF-8
     */
    public static char[] decode(byte[] utf8, int offset, int length) {
        char[] buffer = new char[length]; // UTF-8 never yields more chars than bytes
        try {
            CharsetDecoder decoder = UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT);
            ByteBuffer in = ByteBuffer.wrap(utf8, offset, length);
            CharBuffer out = CharBuffer.wrap(buffer);
            CoderResult result = decoder.decode(in, out, true);
            if (result.isError()) {
                throw new InvalidUtf8Exception(in.position());
            }
            result = decoder.flush(out);
            if (result.isError()) {
                throw new InvalidUtf8Exception(in.position());
            }
            return Arrays.copyOf(buffer, out.position());
        } finally {
            Arrays.fill(buffer, '\0');
        }
    }

    /**
     * Encoding into a fresh array. Unpaired surrogates become {@code ?}; callers that must
     * not lose characters validate the input first. The input is not modified.
     *
     * @return an owned array; the caller wipes it
     */
    public static byte[] encode(char[] chars) {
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
}
