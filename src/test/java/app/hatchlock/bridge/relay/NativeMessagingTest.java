package app.hatchlock.bridge.relay;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/** The framing of native messaging: native byte order, the 64 KiB forward limit, the 1 MiB read limit. */
class NativeMessagingTest {

    static byte[] framed(ByteOrder order, byte[]... messages) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] message : messages) {
            out.writeBytes(ByteBuffer.allocate(4).order(order).putInt(message.length).array());
            out.writeBytes(message);
        }
        return out.toByteArray();
    }

    static byte[] length(ByteOrder order, int length) {
        return ByteBuffer.allocate(4).order(order).putInt(length).array();
    }

    @Test
    void readsMessagesInTheGivenByteOrderUntilTheEnd() throws IOException {
        for (ByteOrder order : new ByteOrder[] {ByteOrder.LITTLE_ENDIAN, ByteOrder.BIG_ENDIAN}) {
            InputStream in = new ByteArrayInputStream(framed(order, "{\"a\":1}".getBytes(UTF_8), new byte[0],
                    "{}".getBytes(UTF_8)));
            assertEquals("{\"a\":1}", new String(NativeMessaging.read(in, order), UTF_8));
            assertEquals(0, NativeMessaging.read(in, order).length);
            assertEquals("{}", new String(NativeMessaging.read(in, order), UTF_8));
            assertNull(NativeMessaging.read(in, order), "the end between messages");
        }
    }

    @Test
    void writesOneMessageWithItsLength() throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        NativeMessaging.write(out, ByteOrder.LITTLE_ENDIAN, "{\"type\":\"ok\"}".getBytes(UTF_8));
        assertArrayEquals(framed(ByteOrder.LITTLE_ENDIAN, "{\"type\":\"ok\"}".getBytes(UTF_8)), out.toByteArray());
        assertThrows(IOException.class, () -> NativeMessaging.write(out, ByteOrder.LITTLE_ENDIAN,
                new byte[NativeMessaging.MAX_TO_BROWSER + 1]));
        assertTrue(NativeMessaging.MAX_FRAME + Relay.ADDRESS + 1 <= NativeMessaging.MAX_TO_BROWSER,
                "the largest frame of an instance fits in its envelope");
    }

    @Test
    void keepsTheHeadOfAMessageItSkips() throws IOException {
        ByteOrder order = ByteOrder.nativeOrder();
        byte[] large = new byte[NativeMessaging.MAX_FRAME + 10];
        for (int i = 0; i < large.length; i++) {
            large[i] = (byte) (i % 100 + 1);
        }
        ByteArrayOutputStream stream = new ByteArrayOutputStream();
        stream.write(framed(order, large));
        stream.write(framed(order, "{}".getBytes(UTF_8)));
        java.io.InputStream in = new java.io.ByteArrayInputStream(stream.toByteArray());
        byte[] head = new byte[Relay.ADDRESS];
        assertSame(NativeMessaging.TOO_LARGE, NativeMessaging.read(in, order, head));
        assertArrayEquals(java.util.Arrays.copyOf(large, head.length), head);
        assertEquals("{}", new String(NativeMessaging.read(in, order, head), UTF_8), "the next message is framed right");
        assertArrayEquals(new byte[head.length], head, "the head is wiped before the next read");
    }

    @Test
    void a64KiBMessageIsForwardedAndALongerOneSkipped() throws IOException {
        ByteOrder order = ByteOrder.nativeOrder();
        byte[] limit = new byte[NativeMessaging.MAX_FRAME];
        byte[] over = new byte[NativeMessaging.MAX_FRAME + 1];
        Arrays.fill(over, (byte) 'x');
        InputStream in = new ByteArrayInputStream(framed(order, limit, over, "{}".getBytes(UTF_8)));
        assertEquals(NativeMessaging.MAX_FRAME, NativeMessaging.read(in, order).length);
        assertSame(NativeMessaging.TOO_LARGE, NativeMessaging.read(in, order));
        assertEquals("{}", new String(NativeMessaging.read(in, order), UTF_8), "framed correctly after the skip");
    }

    @Test
    void malformedLengthsEndTheInput() {
        ByteOrder order = ByteOrder.nativeOrder();
        for (byte[] input : new byte[][] {
                length(order, -1),
                length(order, Integer.MIN_VALUE),
                length(order, NativeMessaging.MAX_BROWSER + 1),
                {1, 0}, // the input ends inside a length
                concat(length(order, 10), "{}".getBytes(UTF_8)), // and inside a message
                concat(length(order, NativeMessaging.MAX_FRAME + 10), new byte[5]), // inside a skipped message
        }) {
            assertThrows(NativeMessaging.MalformedException.class,
                    () -> NativeMessaging.read(new ByteArrayInputStream(input), order), Arrays.toString(input));
        }
    }

    @Test
    void a1MiBMessageIsStillSkippedNotRefused() throws IOException {
        ByteOrder order = ByteOrder.nativeOrder();
        InputStream in = new ByteArrayInputStream(framed(order, new byte[NativeMessaging.MAX_BROWSER]));
        assertSame(NativeMessaging.TOO_LARGE, NativeMessaging.read(in, order));
        assertNull(NativeMessaging.read(in, order));
    }

    static byte[] concat(byte[] a, byte[] b) {
        byte[] out = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }
}
