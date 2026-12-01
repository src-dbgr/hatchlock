package com.sam.key;

import com.sam.key.vault.VaultDirectory;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

class MainTest {

    @Test
    void vaultOptionTakesANameOrAPath() {
        VaultDirectory.Location defaults = Main.vaultLocation(null);
        assertEquals("vault", defaults.name());
        assertEquals(Main.DEFAULT_DIRECTORY.toAbsolutePath().normalize(), defaults.directory().path());

        VaultDirectory.Location byName = Main.vaultLocation("work");
        assertEquals("work", byName.name());
        assertEquals(Main.DEFAULT_DIRECTORY.toAbsolutePath().normalize(), byName.directory().path());

        VaultDirectory.Location byPath = Main.vaultLocation("/tmp/backup/old.db");
        assertEquals("old", byPath.name());
        // on Windows "/tmp/backup" is relative to the current drive, e.g. C:\tmp\backup
        assertEquals(Path.of("/tmp/backup").toAbsolutePath(), byPath.directory().path());

        assertThrows(IllegalArgumentException.class, () -> Main.vaultLocation("Work Vault"));
        assertThrows(IllegalArgumentException.class, () -> Main.vaultLocation("/tmp/x.sqlite"));
    }
}
