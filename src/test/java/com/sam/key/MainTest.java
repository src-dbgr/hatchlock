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
    void handOffNoteSaysPlainlyWhatToDo(@org.junit.jupiter.api.io.TempDir Path dir) throws Exception {
        VaultDirectory directory = new VaultDirectory(dir);
        java.nio.file.Files.createFile(directory.fileOf("work"));
        VaultDirectory.Location work = new VaultDirectory.Location(directory, "work");
        VaultDirectory.Location missing = new VaultDirectory.Location(directory, "job");

        assertTrue(Main.handOffNote("work", work, true).isEmpty(), "the wanted vault is open");
        assertTrue(Main.handOffNote("vault", work, false).isEmpty(), "no vault asked for");
        assertEquals("It has the vault \"vault\" open. To use \"work\", choose it in the vault menu at the top of the app.",
                Main.handOffNote("vault", work, true).orElseThrow());
        assertEquals("It has the vault \"vault\" open. There is no vault \"job\" yet; to create it, choose \"New vault\""
                + " in the vault menu at the top of the app.", Main.handOffNote("vault", missing, true).orElseThrow());
        assertTrue(Main.handOffNote(null, work, true).orElseThrow().startsWith("It may have another vault open."));
    }

    /**
     * Two starts for the same folder race: the one that loses the instance lock must not run
     * as well (it stops and hands off), while any other failure to write the file only costs
     * the hand-off of later starts.
     */
    @Test
    void theLoserOfARaceForTheFolderDoesNotRun(@org.junit.jupiter.api.io.TempDir Path dir) throws Exception {
        try (var first = new com.sam.key.vault.SwitchableVault(new VaultDirectory(dir), "vault", new FastTestKdf(),
                new java.security.SecureRandom());
             var second = new com.sam.key.vault.SwitchableVault(new VaultDirectory(dir), "work", new FastTestKdf(),
                     new java.security.SecureRandom());
             var winner = com.sam.key.web.WebServer.start(first, new java.security.SecureRandom(), 600, null);
             var loser = com.sam.key.web.WebServer.start(second, new java.security.SecureRandom(), 600, null);
             var instance = Main.publish(dir, winner)) {
            assertNotNull(instance);
            assertThrows(com.sam.key.web.InstanceFile.AlreadyRunningException.class, () -> Main.publish(dir, loser));
            Path notAFolder = java.nio.file.Files.createFile(dir.resolve("file"));
            assertNull(Main.publish(notAFolder, loser), "cannot be written: runs without the file");
        }
    }

    @Test
    void theVersionComesFromTheBuild() {
        assertTrue(Main.version().matches("\\d+\\.\\d+\\.\\d+.*"), Main.version());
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
