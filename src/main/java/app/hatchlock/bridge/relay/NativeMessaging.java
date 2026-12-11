package app.hatchlock.bridge.relay;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

/**
 * The framing of native messaging (Chrome, Edge, Firefox): each message is a 32-bit length in the byte order of the
 * machine and that many bytes of UTF-8 JSON. The browsers allow up to 1 MB from the host and more towards it; the
 * relay accepts at most {@link #MAX_BROWSER} from the browser at all and forwards at most {@link #MAX_FRAME}, the
 * frame limit of the bridge.
 */
final class NativeMessaging {

    /** The bridge's frame limit (BridgeService.MAX_MESSAGE). */
    static final int MAX_FRAME = 64 * 1024;
    /** The longest message the relay reads from the browser at all (1 MiB); a longer length ends the relay. */
    static final int MAX_BROWSER = 1024 * 1024;

    /**
     * The longest message the relay writes to the browser: a frame of an instance in the relay's envelope
     * ({@code {"instance":"<I>","message":<frame>}}). The browsers accept up to 1 MB from a host.
     */
    static final int MAX_TO_BROWSER = MAX_FRAME + 64;

    /** What {@link #read} returns for a message longer than {@link #MAX_FRAME}, whose bytes were skipped. */
    static final byte[] TOO_LARGE = new byte[0];

    /** The input cannot be framed any more: a negative or huge length, or the stream ended inside a message. */
    static final class MalformedException extends IOException {
        MalformedException(String message) {
            super(message);
        }
    }

    private NativeMessaging() {
    }

    /**
     * One message from the browser into an owned array; null at the end of the input (between messages),
     * {@link #TOO_LARGE} for a message over {@link #MAX_FRAME} (its bytes are read and dropped, so the next message
     * is framed correctly).
     *
     * @throws MalformedException for a length below 0 or over {@link #MAX_BROWSER}, or an input that ends inside a
     *                            length or a message
     */
    static byte[] read(InputStream in, ByteOrder order) throws IOException {
        return read(in, order, new byte[0]);
    }

    /**
     * As {@link #read(InputStream, ByteOrder)}; for a message over {@link #MAX_FRAME} its first {@code head.length}
     * bytes are kept in {@code head} (the rest is skipped), so that the relay can tell to which instance it was
     * addressed. {@code head} is wiped before it is filled; the caller wipes it after use.
     */
    static byte[] read(InputStream in, ByteOrder order, byte[] head) throws IOException {
        Arrays.fill(head, (byte) 0);
        byte[] header = new byte[4];
        int got = readFully(in, header, 0, 4);
        if (got == 0) {
            return null;
        }
        if (got < 4) {
            throw new MalformedException("input ended inside a length");
        }
        int length = ByteBuffer.wrap(header).order(order).getInt();
        if (length < 0 || length > MAX_BROWSER) {
            throw new MalformedException("length out of range");
        }
        if (length > MAX_FRAME) {
            if (readFully(in, head, 0, head.length) < head.length) {
                Arrays.fill(head, (byte) 0);
                throw new MalformedException("input ended inside a message");
            }
            byte[] skip = new byte[8192];
            int left = length - head.length;
            while (left > 0) {
                int n = in.read(skip, 0, Math.min(skip.length, left));
                if (n < 0) {
                    throw new MalformedException("input ended inside a message");
                }
                left -= n;
            }
            Arrays.fill(skip, (byte) 0);
            return TOO_LARGE;
        }
        byte[] message = new byte[length];
        if (readFully(in, message, 0, length) < length) {
            Arrays.fill(message, (byte) 0);
            throw new MalformedException("input ended inside a message");
        }
        return message;
    }

    /**
     * Writes one message to the browser in one write, through an array that is wiped afterwards (the caller
     * synchronises writers).
     */
    static void write(OutputStream out, ByteOrder order, byte[] message) throws IOException {
        if (message.length > MAX_TO_BROWSER) {
            throw new IOException("message too large");
        }
        ByteBuffer framed = ByteBuffer.allocate(4 + message.length).order(order);
        framed.putInt(message.length).put(message);
        try {
            out.write(framed.array());
            out.flush();
        } finally {
            Arrays.fill(framed.array(), (byte) 0);
        }
    }

    /** Reads up to {@code length} bytes; returns how many were read before the end of the stream. */
    static int readFully(InputStream in, byte[] buffer, int offset, int length) throws IOException {
        int total = 0;
        while (total < length) {
            int n = in.read(buffer, offset + total, length - total);
            if (n < 0) {
                break;
            }
            total += n;
        }
        return total;
    }
}
