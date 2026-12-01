package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.util.concurrent.TimeUnit;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

class VaultLockTest {

    @TempDir
    Path dir;

    @Test
    void onlyOneInstanceCanOpenAVault() {
        Path file = dir.resolve("vault.db");
        try (SqliteVault first = SqliteVault.open(file, new FastTestKdf(), new SecureRandom())) {
            assertNotNull(first);
            assertThrows(VaultInUseException.class,
                    () -> SqliteVault.open(file, new FastTestKdf(), new SecureRandom()));
        }
        // released on close
        try (SqliteVault again = SqliteVault.open(file, new FastTestKdf(), new SecureRandom())) {
            assertEquals(VaultService.State.UNINITIALIZED, again.state());
        }
    }

    @Test
    void differentVaultsDoNotBlockEachOther() {
        try (SqliteVault a = SqliteVault.open(dir.resolve("a.db"), new FastTestKdf(), new SecureRandom());
             SqliteVault b = SqliteVault.open(dir.resolve("b.db"), new FastTestKdf(), new SecureRandom())) {
            assertNotSame(a, b);
        }
    }

    @Test
    void lockCreatesAPrivateDirectory() throws Exception {
        Path nested = dir.resolve("new-dir").resolve("vault.db");
        try (VaultLock lock = VaultLock.acquire(nested)) {
            assertTrue(Files.exists(nested.resolveSibling("vault.db.lock")));
            if (dir.getFileSystem().supportedFileAttributeViews().contains("posix")) {
                assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(nested.getParent())));
            }
        }
    }

    @Test
    void theLockFileIsKeptPrivateAndAStaleOneIsReused() throws Exception {
        Path file = dir.resolve("vault.db");
        Path lockFile = dir.resolve("vault.db.lock");
        try (VaultLock lock = VaultLock.acquire(file)) {
            assertTrue(Files.exists(lockFile));
            if (dir.getFileSystem().supportedFileAttributeViews().contains("posix")) {
                assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(lockFile)));
            }
            assertTrue(VaultLock.isHeld(file));
            lock.close();
            assertTrue(Files.exists(lockFile), "never deleted: deleting would open a race");
            assertFalse(VaultLock.isHeld(file));
        } // a second close does nothing
        Files.writeString(lockFile, "left behind by a crash");
        try (VaultLock lock = VaultLock.acquire(file)) {
            assertNotNull(lock);
            assertThrows(VaultInUseException.class, () -> VaultLock.acquire(file));
            assertThrows(VaultInUseException.class, () -> VaultLock.acquire(dir.resolve(".").resolve("vault.db")),
                    "another spelling of the same file");
            assertTrue(VaultLock.isHeld(file), "the refused attempts did not release the lock");
        }
        assertFalse(VaultLock.isHeld(file));
        assertFalse(VaultLock.isHeld(dir.resolve("missing").resolve("x.db")));
    }

    /**
     * The lock must hold against another process - the case it exists for. A holder that opened a
     * second descriptor of its lock file (e.g. to read it back) would lose its POSIX lock at once.
     */
    @Test
    void anotherProcessIsRefusedUntilTheHolderEnds() throws Exception {
        Path file = dir.resolve("vault.db");
        Process holder = java("hold", file);
        try {
            BufferedReader output = new BufferedReader(new InputStreamReader(holder.getInputStream(), UTF_8));
            assertEquals("LOCKED", output.readLine());

            assertThrows(VaultInUseException.class, () -> VaultLock.acquire(file));
            assertThrows(VaultInUseException.class, () -> SqliteVault.open(file, new FastTestKdf(), new SecureRandom()));
            assertTrue(VaultLock.isHeld(file));
            assertEquals("IN_USE", runToEnd(java("try", file)), "a third process is refused as well");
            assertThrows(VaultInUseException.class, () -> VaultLock.acquire(file), "still held after all attempts");
        } finally {
            holder.destroyForcibly(); // like a crash: the operating system releases the lock
            assertTrue(holder.waitFor(30, TimeUnit.SECONDS));
        }
        try (VaultLock lock = VaultLock.acquire(file)) {
            assertNotNull(lock);
            assertEquals("IN_USE", runToEnd(java("try", file)), "now this process holds it against others");
        }
        assertEquals("ACQUIRED", runToEnd(java("try", file)));
    }

    /** Starts {@link LockHolder} in a new JVM with the test class path. */
    private static Process java(String mode, Path file) throws IOException {
        String java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        return new ProcessBuilder(java, "-cp", System.getProperty("java.class.path"), LockHolder.class.getName(),
                mode, file.toString())
                .redirectError(ProcessBuilder.Redirect.INHERIT)
                .start();
    }

    private static String runToEnd(Process process) throws Exception {
        process.getOutputStream().close();
        String output = new String(process.getInputStream().readAllBytes(), UTF_8).strip();
        assertTrue(process.waitFor(30, TimeUnit.SECONDS));
        return output;
    }
}
