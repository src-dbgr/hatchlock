package app.hatchlock.vault;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;

/** The reused buffer of entry JSON leaves no plaintext behind: not after use, not in the array it outgrew. */
class WipingBufferTest {

    private static byte[] internal(EntryV2Codec.WipingBuffer buffer) {
        return buffer.arrayForTest();
    }

    @Test
    void resetZeroesTheContent() {
        EntryV2Codec.WipingBuffer buffer = new EntryV2Codec.WipingBuffer(16);
        buffer.writeBytes("secret-ish".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        assertArrayEquals("secret-ish".getBytes(java.nio.charset.StandardCharsets.UTF_8), buffer.toByteArray());
        buffer.reset();
        assertArrayEquals(new byte[16], internal(buffer));
        assertEquals(0, buffer.size());
    }

    @Test
    void growingZeroesTheOldArray() {
        EntryV2Codec.WipingBuffer buffer = new EntryV2Codec.WipingBuffer(4);
        buffer.writeBytes(new byte[] {1, 2, 3, 4});
        byte[] old = internal(buffer);
        buffer.write(5);
        assertNotSame(old, internal(buffer));
        assertArrayEquals(new byte[4], old, "the outgrown array is overwritten");
        assertArrayEquals(new byte[] {1, 2, 3, 4, 5}, buffer.toByteArray());
        byte[] bulk = new byte[100];
        java.util.Arrays.fill(bulk, (byte) 7);
        byte[] before = internal(buffer);
        buffer.write(bulk, 0, bulk.length);
        assertArrayEquals(new byte[before.length], before);
        assertEquals(105, buffer.size());
    }
}
