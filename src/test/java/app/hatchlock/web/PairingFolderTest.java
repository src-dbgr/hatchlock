package app.hatchlock.web;

import app.hatchlock.bridge.PrivateStore;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * The pairings folder (docs/concepts/browser-extension.md 4.1): owner-only files written atomically, names that
 * cannot become paths, and the lock under which every instance updates a pairing's files.
 */
class PairingFolderTest {

    private static final String ID = "0123456789abcdef0123456789abcdef";

    @TempDir
    Path home;

    private PairingFolder folder() throws Exception {
        return new PairingFolder(new InstanceDirectory(home, List.of("state", "pairings"), PrivateFiles.forCurrentUser()));
    }

    @Test
    void filesAreOwnerOnlyAndNamesCannotBecomePaths() throws Exception {
        assumeTrue(FileSystems.getDefault().supportedFileAttributeViews().contains("posix"));
        PairingFolder folder = folder();
        folder.write(ID, "proto=1\n".getBytes(US_ASCII));
        Path file = home.resolve("state").resolve("pairings").resolve(ID);
        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
        assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file.getParent())));
        assertArrayEquals("proto=1\n".getBytes(US_ASCII), folder.read(ID));
        assertNull(folder.read(ID + ".day"));
        assertThrows(java.io.IOException.class, () -> folder.read("../" + ID));
        assertThrows(java.io.IOException.class, () -> folder.lock("../x"));
        try (var temporaries = Files.list(file.getParent())) {
            assertEquals(List.of(ID), temporaries.map(p -> p.getFileName().toString()).toList(), "no temporary left");
        }
        Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-rw-rw-"));
        assertThrows(java.io.IOException.class, () -> folder.read(ID), "a file others may write is not trusted");
    }

    @Test
    void theLockKeepsASecondHolderWaitingUntilItIsReleased() throws Exception {
        PairingFolder folder = folder();
        PairingFolder other = folder(); // another instance (here: the same process, which the lock also keeps apart)
        AtomicBoolean secondHolds = new AtomicBoolean();
        CompletableFuture<Void> second;
        try (PrivateStore.Lock ignored = folder.lock(ID)) {
            second = CompletableFuture.runAsync(() -> {
                try (PrivateStore.Lock held = other.lock(ID)) {
                    secondHolds.set(true);
                } catch (java.io.IOException e) {
                    throw new IllegalStateException(e);
                }
            });
            Thread.sleep(200);
            assertFalse(secondHolds.get(), "waits while the first holds it");
        }
        second.get(5, TimeUnit.SECONDS);
        assertTrue(secondHolds.get(), "gets it once released");
        assertEquals(List.of(), folder.list(), "lock files are no pairings");
    }
}
