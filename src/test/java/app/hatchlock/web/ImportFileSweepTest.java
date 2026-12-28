package app.hatchlock.web;

import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

/** The startup sweep deletes the stale temporary files of encrypted imports this user left behind, and nothing else. */
class ImportFileSweepTest {

    @Test
    void staleImportFilesOfThisUserAreDeleted() throws Exception {
        Path tmp = Path.of(System.getProperty("java.io.tmpdir"));
        Path stale = Files.createTempFile(tmp, ApiHandler.IMPORT_FILE_PREFIX, ".tmp");
        Path recent = Files.createTempFile(tmp, ApiHandler.IMPORT_FILE_PREFIX, ".tmp");
        Path other = Files.createTempFile(tmp, "hatchlock-other-", ".tmp");
        java.nio.file.attribute.FileTime old = java.nio.file.attribute.FileTime.from(
                java.time.Instant.now().minus(java.time.Duration.ofHours(2)));
        Files.setLastModifiedTime(stale, old);
        Files.setLastModifiedTime(other, old);
        try {
            ApiHandler.sweepImportFiles();
            assertFalse(Files.exists(stale));
            assertTrue(Files.exists(recent), "a running import of another instance is left alone");
            assertTrue(Files.exists(other), "only the import files");
        } finally {
            Files.deleteIfExists(stale);
            Files.deleteIfExists(recent);
            Files.deleteIfExists(other);
        }
    }
}
