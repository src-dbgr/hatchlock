package app.hatchlock.vault;

import app.hatchlock.crypto.Secret;
import app.hatchlock.vault.SyncIndexFile.Held;
import app.hatchlock.vault.SyncIndexFile.Index;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

/** The file of the sync index (concept folder-sync 5.5): what was written comes back, and nothing else passes for it. */
class SyncIndexFileTest {

    private static final String VAULT = "ab".repeat(32);
    private static final SecureRandom RANDOM = new SecureRandom();

    @TempDir
    Path dir;
    private final Secret key = Secret.wrap(random(32));

    @AfterEach
    void wipe() {
        key.close();
    }

    private static byte[] random(int length) {
        byte[] bytes = new byte[length];
        RANDOM.nextBytes(bytes);
        return bytes;
    }

    private Path path() {
        return dir.resolve("sync").resolve("vault.idx");
    }

    private SyncIndexFile file() {
        return new SyncIndexFile(path(), VAULT);
    }

    private static byte[] vector(int n) {
        return ("{\"rev\":" + n + ",\"padding\":\"" + "x".repeat(n % 100) + "\"}").getBytes(US_ASCII);
    }

    private static Index index(int entries) {
        SyncIndexFile.Vectors vectors = new SyncIndexFile.Vectors();
        for (int i = 0; i < entries; i++) {
            vectors.add(new UUID(7, i), vector(i));
        }
        TreeMap<String, Held> held = new TreeMap<>();
        held.put("0a0b0c0d", new Held("2026-12-30T01:02:03Z", List.of(new Slot(random(16), 1, random(40), random(97), random(120)),
                new Slot(random(16), 200, new byte[0], random(97), random(120))), List.of("cd".repeat(16))));
        held.put("ffffffff", new Held(null, List.of(), List.of("ef".repeat(16))));
        return Index.of("0a0b0c0e", random(32), vectors.encoded(), held);
    }

    @Test
    void whatIsWrittenComesBack() {
        assertNull(file().read(key), "no folder yet");
        for (int entries : new int[] {0, 1, 1_000}) { // the last in several pieces
            Index index = index(entries);
            file().write(index, key, RANDOM);
            Index read = file().read(key);
            assertEquals(index.device(), read.device());
            assertArrayEquals(index.state(), read.state());
            assertArrayEquals(index.vectors(), read.vectors());
            assertEquals(index.held(), read.held());
            if (entries > 1) {
                Map<String, byte[]> found = read.vectorsOf(Set.of(new UUID(7, 0).toString(), new UUID(7, 999).toString(),
                        new UUID(8, 0).toString()));
                assertEquals(2, found.size());
                assertArrayEquals(vector(0), found.get(new UUID(7, 0).toString()));
                assertArrayEquals(vector(999), found.get(new UUID(7, 999).toString()));
            }
        }
    }

    @Test
    void contentThatFillsItsPiecesExactlyComesBack() {
        int fixed = 2 + 8 + 32 + 4;
        for (int extra : new int[] {-1, 0, 1}) {
            byte[] vectors = random(2 * RecordCipher.MAX_PLAINTEXT_LENGTH - fixed + extra);
            file().write(Index.of("0a0b0c0e", random(32), vectors, new TreeMap<>()), key, RANDOM);
            assertArrayEquals(vectors, file().read(key).vectors());
        }
    }

    @Test
    void aDamagedFileIsNoIndex() throws Exception {
        file().write(index(1), key, RANDOM);
        byte[] good = Files.readAllBytes(path());
        for (int i = 0; i < good.length; i++) {
            byte[] bad = good.clone();
            bad[i] ^= 1;
            Files.write(path(), bad);
            assertNull(file().read(key), "byte " + i);
            Files.write(path(), Arrays.copyOf(good, i));
            assertNull(file().read(key), "cut at " + i);
        }
        Files.write(path(), Arrays.copyOf(good, good.length + 1));
        assertNull(file().read(key));
        Files.write(path(), good);
        assertNotNull(file().read(key));
    }

    @Test
    void piecesCannotBeMovedLeftOutOrMixed() throws Exception {
        int start = "hatchlock sync index 1\n".length() + 16;
        int piece = RecordCipher.OVERHEAD + RecordCipher.MAX_PLAINTEXT_LENGTH;
        file().write(index(1_000), key, RANDOM);
        byte[] one = Files.readAllBytes(path());
        file().write(index(1_000), key, RANDOM);
        byte[] two = Files.readAllBytes(path());
        assertEquals(one.length, two.length);

        byte[] swapped = one.clone();
        System.arraycopy(one, start, swapped, start + piece, piece);
        System.arraycopy(one, start + piece, swapped, start, piece);
        byte[] mixed = one.clone();
        System.arraycopy(two, start + piece, mixed, start + piece, piece);
        for (byte[] bad : List.of(swapped, mixed, Arrays.copyOf(one, start + piece), Arrays.copyOf(one, start + 2 * piece))) {
            Files.write(path(), bad);
            assertNull(file().read(key));
        }
    }

    @Test
    void anotherVaultOrKeyHasNoIndexHere() {
        file().write(index(1), key, RANDOM);
        assertNull(new SyncIndexFile(path(), "ac".repeat(32)).read(key));
        try (Secret other = Secret.wrap(random(32))) {
            assertNull(file().read(other));
        }
    }

    @Test
    void aWriteIsTakenBack() throws Exception {
        file().putBack(null);
        file().write(index(1), key, RANDOM);
        Index before = file().read(key);
        file().write(index(5), key, RANDOM);
        file().putBack(before);
        assertArrayEquals(before.raw(), Files.readAllBytes(path()));
        file().putBack(null);
        assertFalse(Files.exists(path()));
    }
}
