package app.hatchlock.sync;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.HexFormat;
import java.util.List;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** The envelope written from file to file is, byte for byte, the one that is encoded in memory. */
class EnvelopeFileTest {

    private static final HexFormat HEX = HexFormat.of();
    private static final byte[] KEY = SyncHashes.sha512(new byte[] {1});
    private static final byte[] IDENT = SyncHashes.sha256(new byte[] {2});
    private static final byte[] DEVICE = HEX.parseHex("3f9c01ab");

    @TempDir
    Path dir;

    private static Envelope.Unlock unlock() {
        return new Envelope.Unlock(SyncHashes.sha256(new byte[] {3}), 1_048_576, 2, 4,
                List.of(new Envelope.UnlockSlot(HEX.parseHex(SyncFixtures.M1.id()), 1,
                        HEX.parseHex(SyncFixtures.M1.params()), new byte[Envelope.WRAPPED])));
    }

    @Test
    void equalsTheEncodingInMemory() throws Exception {
        for (int size : new int[] {0, 1, 64 * 1024, 64 * 1024 + 1, 300_000}) {
            byte[] content = new byte[size];
            new Random(size).nextBytes(content);
            Path payload = Files.write(dir.resolve("payload-" + size), content);
            Path target = dir.resolve("snapshot-" + size);
            Envelope.write(KEY, DEVICE, 7, IDENT, unlock(), payload, target);
            byte[] written = Files.readAllBytes(target);
            assertArrayEquals(Envelope.encode(KEY, DEVICE, 7, IDENT, unlock(), content), written);
            assertEquals(7, Envelope.verify(written, KEY).seq());
        }
    }

    @Test
    void replacesNothingAndIsPrivate() throws Exception {
        Path payload = Files.write(dir.resolve("payload"), new byte[10]);
        Path target = dir.resolve("snapshot");
        Envelope.write(KEY, DEVICE, 7, IDENT, unlock(), payload, target);
        if (Files.getFileStore(dir).supportsFileAttributeView("posix")) {
            assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(target)));
        }
        assertThrows(FileAlreadyExistsException.class,
                () -> Envelope.write(KEY, DEVICE, 8, IDENT, unlock(), payload, target));
        assertEquals(7, Envelope.verify(Files.readAllBytes(target), KEY).seq());
    }
}
