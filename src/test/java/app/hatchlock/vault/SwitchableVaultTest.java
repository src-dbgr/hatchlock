package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.PasswordPolicy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.List;
import java.util.NoSuchElementException;

import static org.junit.jupiter.api.Assertions.*;

class SwitchableVaultTest {

    private static final SecureRandom RANDOM = new SecureRandom();

    @TempDir
    Path dir;

    private static Secret master(String passphrase) {
        return Secret.fromPassphrase(passphrase.toCharArray());
    }

    private SwitchableVault vaults() {
        return new SwitchableVault(new VaultDirectory(dir), VaultDirectory.DEFAULT_NAME, new FastTestKdf(), RANDOM);
    }

    @Test
    void namesAreRestrictedSoTheyCanNeverBecomePaths() {
        for (String ok : new String[]{"vault", "work", "a", "private-2026", "x_y", "0abc", "a".repeat(40)}) {
            assertEquals(ok, VaultDirectory.requireValidName(ok));
        }
        for (String bad : new String[]{"", "Work", "../x", "a/b", "a\\b", ".hidden", "-x", "_x", "a b", "a.db",
                "a".repeat(41), "ä", "con:"}) {
            assertThrows(IllegalArgumentException.class, () -> VaultDirectory.requireValidName(bad), bad);
        }
        assertEquals(dir.resolve("work.db").toAbsolutePath(), new VaultDirectory(dir).fileOf("work"));
    }

    @Test
    void locateSplitsAPathIntoDirectoryAndName() {
        VaultDirectory.Location location = VaultDirectory.locate(dir.resolve("backup.db"));
        assertEquals("backup", location.name());
        assertEquals(dir.toAbsolutePath().normalize(), location.directory().path());
        assertThrows(IllegalArgumentException.class, () -> VaultDirectory.locate(dir.resolve("backup.sqlite")));
        assertThrows(IllegalArgumentException.class, () -> VaultDirectory.locate(dir.resolve("Bad Name.db")));
    }

    @Test
    void newVaultWritesNothingUntilCreated() {
        try (SwitchableVault vaults = vaults()) {
            TestVaults.create(vaults, master("private passphrase"));
            vaults.openNew("work");
            assertEquals("work", vaults.currentName());
            assertEquals(VaultService.State.UNINITIALIZED, vaults.state());
            assertFalse(Files.exists(dir.resolve("work.db")), "nothing written yet");
            assertEquals(List.of("vault", "work"), vaults.names(), "the current one is listed although not created");

            vaults.open("vault"); // cancelled: switch back
            assertEquals(List.of("vault"), vaults.names());
            assertFalse(Files.exists(dir.resolve("work.db")));
        }
    }

    @Test
    void switchingLocksTheOldVaultAndKeepsEachVaultSeparate() throws Exception {
        try (SwitchableVault vaults = vaults()) {
            TestVaults.create(vaults, master("private passphrase"));
            vaults.add(new EntryDraft("bank.example", "", "", ""), PasswordPolicy.DEFAULT);

            vaults.openNew("work");
            TestVaults.create(vaults, master("work passphrase!"));
            vaults.add(new EntryDraft("jira.example", "", "", ""), PasswordPolicy.DEFAULT);
            assertEquals(List.of("vault", "work"), vaults.names());

            vaults.open("vault");
            assertEquals(VaultService.State.LOCKED, vaults.state(), "a vault opened by switching is locked");
            assertThrows(WrongMasterException.class, () -> vaults.unlockVault(master("work passphrase!")), "own master per vault");
            vaults.unlockVault(master("private passphrase"));
            assertEquals("bank.example", vaults.entries().getFirst().draft().site());

            vaults.open("work");
            assertEquals(VaultService.State.LOCKED, vaults.state(), "switching away locked the private vault");
            vaults.unlockVault(master("work passphrase!"));
            assertEquals("jira.example", vaults.entries().getFirst().draft().site());
        }
    }

    @Test
    void aVaultOpenElsewhereCannotBeOpenedAndNothingChanges() {
        try (SwitchableVault vaults = vaults()) {
            TestVaults.create(vaults, master("private passphrase"));
            vaults.openNew("work");
            TestVaults.create(vaults, master("work passphrase!"));
            vaults.open("vault");

            // another instance (e.g. the command line) holds "work"
            try (SqliteVault other = SqliteVault.open(dir.resolve("work.db"), new FastTestKdf(), RANDOM)) {
                assertNotNull(other);
                assertThrows(VaultInUseException.class, () -> vaults.open("work"));
                assertEquals("vault", vaults.currentName(), "still on the previous vault");
                assertEquals(VaultService.State.LOCKED, vaults.state());
            }
            vaults.open("work"); // released
            assertEquals("work", vaults.currentName());
        }
    }

    @Test
    void theCurrentVaultIsLockedForOthersButTheOthersAreFree() {
        try (SwitchableVault vaults = vaults()) {
            TestVaults.create(vaults, master("private passphrase"));
            assertThrows(VaultInUseException.class,
                    () -> SqliteVault.open(dir.resolve("vault.db"), new FastTestKdf(), RANDOM));
            try (SqliteVault work = SqliteVault.open(dir.resolve("work.db"), new FastTestKdf(), RANDOM)) {
                assertEquals(VaultService.State.UNINITIALIZED, work.state());
            }
        }
    }

    @Test
    void invalidSwitchesAreRejected() {
        try (SwitchableVault vaults = vaults()) {
            TestVaults.create(vaults, master("private passphrase"));
            assertThrows(VaultNotFoundException.class, () -> vaults.open("missing"));
            assertThrows(VaultExistsException.class, () -> vaults.openNew("vault"));
            assertThrows(IllegalArgumentException.class, () -> vaults.open("../etc"));
            assertEquals("vault", vaults.currentName());
        }
    }

    @Test
    void lockFilesAndOtherFilesAreNotListedAsVaults() throws Exception {
        try (SwitchableVault vaults = vaults()) {
            TestVaults.create(vaults, master("private passphrase"));
            Files.writeString(dir.resolve("notes.txt"), "x");
            Files.writeString(dir.resolve("Bad Name.db"), "x");
            assertEquals(List.of("vault"), new VaultDirectory(dir).names());
        }
    }
}
