package com.sam.key.vault;

import com.sam.key.FastTestKdf;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;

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
    void theLockFileIsDeletedOnCloseAndAStaleOneIsReused() throws Exception {
        Path file = dir.resolve("vault.db");
        Path lockFile = dir.resolve("vault.db.lock");
        try (VaultLock lock = VaultLock.acquire(file)) {
            assertTrue(Files.exists(lockFile));
            lock.close();
            assertFalse(Files.exists(lockFile));
        } // a second close does nothing
        Files.writeString(lockFile, "left behind by a crash");
        try (VaultLock lock = VaultLock.acquire(file)) {
            assertNotNull(lock);
            assertThrows(VaultInUseException.class, () -> VaultLock.acquire(file));
        }
        assertFalse(Files.exists(lockFile));
    }
}
