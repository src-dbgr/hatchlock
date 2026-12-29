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
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.List;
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
            assertTrue(Files.isDirectory(nested.getParent()));
            if (dir.getFileSystem().supportedFileAttributeViews().contains("posix")) {
                assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(nested.getParent())));
            }
        }
    }

    @Test
    void theLockFileIsKeptPrivateAndAStaleOneIsReused() throws Exception {
        Path file = dir.resolve("vault.db");
        Path lockFile = localLockFile(file);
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

    /** Where the file system ignores case, {@code vault.db} and {@code VAULT.db} are one vault (macOS, Windows). */
    @Test
    void anotherSpellingOfTheNameIsTheSameLockIfItIsTheSameFile() throws Exception {
        Path file = Files.createFile(dir.resolve("vault.db"));
        Path other = dir.resolve("VAULT.db");
        boolean ignoresCase = Files.exists(other);
        try (VaultLock lock = VaultLock.acquire(other)) {
            assertEquals(ignoresCase, VaultLock.isHeld(file));
            if (ignoresCase) {
                assertThrows(VaultInUseException.class, () -> VaultLock.acquire(file));
                assertEquals("IN_USE", runToEnd(java("try", file)), "another process too");
                assertTrue(Files.exists(localLockFile(file)), "named after the name in the folder");
            }
        }
        assertFalse(VaultLock.isHeld(file));
        assertEquals(ignoresCase, VaultLock.sameLock(file, other));
    }

    @Test
    void theLockIsNamedAfterTheNameTheFolderLists() {
        List<String> listed = List.of("other.db", "Work.db", "a-link.db");
        assertEquals("Work.db", VaultLock.storedName("work.DB", listed, name -> !name.equals("other.db")),
                "the spelling before a link to the same file");
        assertEquals("a-link.db", VaultLock.storedName("A-LINK~1.DB", listed, "a-link.db"::equals), "a short name");
        assertEquals("work.DB", VaultLock.storedName("work.DB", listed, name -> false), "another file: its own name");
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

    /**
     * A sync service (or a peer device) may delete any file in the vault folder. Nothing of the
     * lock is there: with the folder emptied of everything but the vault, a second process is
     * still refused.
     */
    @Test
    void nothingInTheVaultFolderFreesTheVault() throws Exception {
        Path file = dir.resolve("vault.db");
        Files.createFile(file); // the vault (its content does not matter to the lock)
        Process holder = java("hold", file);
        try {
            BufferedReader output = new BufferedReader(new InputStreamReader(holder.getInputStream(), UTF_8));
            assertEquals("LOCKED", output.readLine());
            try (var files = Files.list(dir)) {
                assertEquals(List.of("vault.db"), files.map(f -> f.getFileName().toString()).toList(),
                        "no lock file in the vault folder");
            }

            assertTrue(VaultLock.isHeld(file));
            assertThrows(VaultInUseException.class, () -> VaultLock.acquire(file));
            assertThrows(VaultInUseException.class, () -> SqliteVault.open(file, new FastTestKdf(), new SecureRandom()));
            assertEquals("IN_USE", runToEnd(java("try", file)), "a second start does not open the vault");
        } finally {
            holder.destroyForcibly();
            assertTrue(holder.waitFor(30, TimeUnit.SECONDS));
        }
        assertFalse(VaultLock.isHeld(file), "free once the holder ends");
        try (VaultLock lock = VaultLock.acquire(file)) {
            try (var files = Files.list(dir)) {
                assertEquals(List.of("vault.db"), files.map(f -> f.getFileName().toString()).toList());
            }
        }
    }

    /** The key of the local lock file: SHA-256 of the would-be lock file next to the vault, in the real folder. */
    @Test
    void theLocalLockFileIsNamedAfterTheVaultsRealPath() throws Exception {
        Path file = dir.resolve("vault.db");
        try (VaultLock lock = VaultLock.acquire(file)) {
            assertTrue(Files.isRegularFile(localLockFile(file)));
            assertTrue(VaultLock.isFileHeld(localLockFile(file)));
        }
        assertFalse(VaultLock.isFileHeld(localLockFile(file)));
    }

    /** Without a usable local folder the vault is not opened unlocked: it fails closed. */
    @Test
    void anUnusableLocalFolderFailsClosed() throws Exception {
        Path local = VaultLock.localFolder();
        Path aside = local.resolveSibling("locks-aside");
        Files.createDirectories(local);
        Files.move(local, aside);
        try {
            Files.writeString(local, "not a folder");
            VaultStorageException e = assertThrows(VaultStorageException.class, () -> VaultLock.acquire(dir.resolve("vault.db")));
            assertTrue(e.getMessage().startsWith("Could not lock the vault: "), e.getMessage());
            assertThrows(VaultStorageException.class, () -> SqliteVault.open(dir.resolve("vault.db"), new FastTestKdf(), new SecureRandom()));
            try (var files = Files.list(dir)) {
                assertEquals(List.of(), files.toList(), "nothing was created in the vault folder");
            }
        } finally {
            Files.deleteIfExists(local);
            Files.move(aside, local);
        }
    }

    /** The local lock file of a vault, as {@link VaultLock} names it (see its class comment). */
    static Path localLockFile(Path vaultFile) throws Exception {
        Path key = vaultFile.toAbsolutePath().getParent().toRealPath().resolve(vaultFile.getFileName() + ".lock");
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(key.toString().getBytes(UTF_8));
        return VaultLock.localFolder().toRealPath().resolve(HexFormat.of().formatHex(digest) + ".lock");
    }

    @Test
    void theLocalLockLivesInTheTestHome() throws Exception {
        Path file = dir.resolve("vault.db");
        try (VaultLock lock = VaultLock.acquire(file)) {
            Path local = VaultLock.localFolder();
            assertTrue(local.startsWith(Path.of(System.getProperty("user.home"))), local.toString());
            try (var files = Files.list(local)) {
                assertTrue(files.anyMatch(f -> f.getFileName().toString().matches("[0-9a-f]{64}\\.lock")));
            }
            if (dir.getFileSystem().supportedFileAttributeViews().contains("posix")) {
                assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(local)));
            }
        }
    }

    /** Starts {@link LockHolder} in a new JVM with the test class path and the tests' home. */
    private static Process java(String mode, Path file) throws IOException {
        String java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        return new ProcessBuilder(java, "-Duser.home=" + System.getProperty("user.home"),
                "-cp", System.getProperty("java.class.path"), LockHolder.class.getName(),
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
