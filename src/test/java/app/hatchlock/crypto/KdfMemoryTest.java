package app.hatchlock.crypto;

import org.bouncycastle.crypto.generators.SCrypt;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class KdfMemoryTest {

    private static final byte[] SALT = new byte[32];

    private static byte[] argon2(String passphrase) {
        try (Secret secret = Secret.fromPassphrase(passphrase.toCharArray());
             Secret key = new Argon2idKdf().deriveKey(secret, SALT, KdfParameters.MINIMUM)) {
            return key.bytes().clone();
        }
    }

    private static byte[] scrypt(String passphrase, int logN) {
        return Scrypt.derive(passphrase.getBytes(US_ASCII), SALT, logN, 32);
    }

    @Test
    void scryptUsesTheBlocksOfArgon2id() {
        assertTrue(KdfMemory.sharesArgon2Blocks(), "BouncyCastle's block arrays are reachable");
        argon2("first run"); // 64 MiB = 65536 blocks
        int afterArgon2 = KdfMemory.SHARED.blocksCreated();
        assertTrue(afterArgon2 >= 65536, "pool holds the Argon2id memory: " + afterArgon2);
        scrypt("smaller run", 14); // 16384 blocks: taken from the pool
        assertEquals(afterArgon2, KdfMemory.SHARED.blocksCreated(), "scrypt allocated no block of its own");
        argon2("again");
        scrypt("again", 16);
        assertEquals(afterArgon2, KdfMemory.SHARED.blocksCreated(), "repeated runs allocate nothing");
    }

    @Test
    void parallelRunsAreSerialisedAndAllCorrect() throws Exception {
        byte[] argon2Expected = argon2("parallel argon2");
        byte[] scryptExpected = SCrypt.generate("parallel scrypt".getBytes(US_ASCII), SALT, 1 << 12, 8, 1, 32);
        ExecutorService executor = Executors.newFixedThreadPool(4);
        try {
            List<Future<byte[]>> argon2Runs = new ArrayList<>();
            List<Future<byte[]>> scryptRuns = new ArrayList<>();
            for (int i = 0; i < 4; i++) {
                argon2Runs.add(executor.submit(() -> argon2("parallel argon2")));
                scryptRuns.add(executor.submit(() -> scrypt("parallel scrypt", 12)));
            }
            for (int i = 0; i < 4; i++) {
                assertArrayEquals(argon2Expected, argon2Runs.get(i).get(60, TimeUnit.SECONDS));
                assertArrayEquals(scryptExpected, scryptRuns.get(i).get(60, TimeUnit.SECONDS));
            }
        } finally {
            executor.shutdownNow();
        }
    }

    @Test
    void aSecondRunWaitsUntilTheMemoryIsFree() throws Exception {
        byte[] expected = SCrypt.generate("waiting".getBytes(US_ASCII), SALT, 1 << 11, 8, 1, 32);
        KdfMemory.SHARED.lock(); // as if another key derivation ran
        CompletableFuture<byte[]> scrypt;
        CompletableFuture<byte[]> argon2;
        try {
            scrypt = CompletableFuture.supplyAsync(() -> scrypt("waiting", 11));
            argon2 = CompletableFuture.supplyAsync(() -> argon2("waiting"));
            assertThrows(TimeoutException.class, () -> scrypt.get(300, TimeUnit.MILLISECONDS));
            assertFalse(argon2.isDone(), "Argon2id waits as well");
        } finally {
            KdfMemory.SHARED.unlock();
        }
        assertArrayEquals(expected, scrypt.get(60, TimeUnit.SECONDS));
        assertArrayEquals(argon2("waiting"), argon2.get(60, TimeUnit.SECONDS));
    }

    /** Parameters from a file nobody vouches for: refused before a block is created, which would never be freed. */
    @Test
    void aRunThatTheHeapHasNoRoomForIsRefusedBeforeItBegins() {
        KdfMemory pool = new KdfMemory();
        Argon2idKdf kdf = new Argon2idKdf(pool);
        KdfParameters most = new KdfParameters(2 * 1024 * 1024, 1, 1); // 2 GiB, all of the tests' heap
        org.junit.jupiter.api.Assertions.assertThrows(app.hatchlock.message.RefusedException.class, () -> kdf.requireMemory(most));
        org.junit.jupiter.api.Assertions.assertDoesNotThrow(() -> kdf.requireMemory(KdfParameters.MINIMUM));
        org.junit.jupiter.api.Assertions.assertEquals(0, pool.blocksCreated());
    }
}
