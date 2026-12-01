package com.sam.key;

import com.sam.key.cli.Arguments;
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

    @Test
    void helpForAllCommandsOrOne() {
        assertEquals(java.util.Optional.of(Main.USAGE), Main.help(Arguments.parse(new String[]{"--help"})));
        assertEquals(java.util.Optional.of(Main.USAGE), Main.help(Arguments.parse(new String[]{"help"})));
        String get = Main.help(Arguments.parse(new String[]{"get", "--help"})).orElseThrow();
        assertTrue(get.startsWith("spm get <search>") && get.contains("--copy"), get);
        assertEquals(get, Main.help(Arguments.parse(new String[]{"help", "get"})).orElseThrow());
        assertTrue(Main.help(Arguments.parse(new String[]{"get", "x"})).isEmpty(), "no help asked for");
        assertThrows(IllegalArgumentException.class, () -> Main.help(Arguments.parse(new String[]{"help", "nonsense"})));
    }

    @Test
    void theOverviewMentionsEveryOption() {
        for (String option : java.util.List.of("--no-browser", "--show", "--copy", "--previous", "--user", "--url", "--notes",
                "--length", "--classes", "--stored", "--yes", "--dry-run", "--duplicates", "--keyfile", "--vault")) {
            assertTrue(Main.USAGE.contains(option), option);
        }
        assertFalse(Main.USAGE.contains("--cli"));
    }
}
