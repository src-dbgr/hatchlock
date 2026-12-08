package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.Password;
import app.hatchlock.password.PasswordPolicy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/** Renaming, deleting (to the trash) and backing up vault files. */
class VaultManagementTest {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-12-01T10:15:30Z"), ZoneOffset.UTC);

    @TempDir
    Path dir;

    private static Secret master(String passphrase) {
        return Secret.fromPassphrase(passphrase.toCharArray());
    }

    private SwitchableVault vaults() {
        return new SwitchableVault(new VaultDirectory(dir, CLOCK), VaultDirectory.DEFAULT_NAME, new FastTestKdf(), RANDOM);
    }

    /** Creates the vaults "vault" (current, unlocked) and "work" (closed). */
    private SwitchableVault twoVaults() {
        SwitchableVault vaults = vaults();
        TestVaults.create(vaults, master("private passphrase"));
        vaults.add(new EntryDraft("bank.example", "", "", ""), PasswordPolicy.DEFAULT);
        vaults.openNew("work");
        TestVaults.create(vaults, master("work passphrase!"));
        vaults.add(new EntryDraft("jira.example", "", "", ""), PasswordPolicy.DEFAULT);
        vaults.open("vault");
        return vaults;
    }

    private static String text(Password password) {
        try (password) {
            return new String(password.characters());
        }
    }

    // ---------------------------------------------------------------- rename

    @Test
    void renamingAnotherVaultMovesItsFile() throws Exception {
        try (SwitchableVault vaults = twoVaults()) {
            vaults.rename("work", "job");
            assertEquals(List.of("job", "vault"), vaults.names());
            assertFalse(Files.exists(dir.resolve("work.db")));
            assertFalse(VaultLock.isHeld(dir.resolve("work.db")), "the old name is released");
            assertEquals("vault", vaults.currentName());
            vaults.open("job");
            vaults.unlockVault(master("work passphrase!"));
            assertEquals("jira.example", vaults.entries().getFirst().draft().site());
        }
    }

    @Test
    void renamingTheCurrentVaultLocksItAndKeepsItCurrent() throws Exception {
        try (SwitchableVault vaults = twoVaults()) {
            vaults.unlockVault(master("private passphrase"));
            UUID id = vaults.entries().getFirst().id();
            String password = text(vaults.password(id));

            vaults.rename("vault", "private");
            assertEquals("private", vaults.currentName());
            assertEquals(VaultService.State.LOCKED, vaults.state(), "locked first");
            assertEquals(List.of("private", "work"), vaults.names());
            assertFalse(Files.exists(dir.resolve("vault.db")));
            assertThrows(VaultInUseException.class,
                    () -> SqliteVault.open(dir.resolve("private.db"), new FastTestKdf(), RANDOM),
                    "the renamed current vault is locked for other instances");

            vaults.unlockVault(master("private passphrase"));
            assertEquals(password, text(vaults.password(id)));
        }
    }

    @Test
    void renameIsRefusedWhenAVaultIsInUseOrTheNameIsTaken() throws Exception {
        try (SwitchableVault vaults = twoVaults()) {
            try (SqliteVault other = SqliteVault.open(dir.resolve("work.db"), new FastTestKdf(), RANDOM)) {
                assertNotNull(other);
                assertThrows(VaultInUseException.class, () -> vaults.rename("work", "job"),
                        "open in another instance");
            }
            try (SqliteVault other = SqliteVault.open(dir.resolve("job.db"), new FastTestKdf(), RANDOM)) {
                assertNotNull(other); // someone is creating "job" right now
                assertThrows(VaultInUseException.class, () -> vaults.rename("work", "job"));
                assertThrows(VaultInUseException.class, () -> vaults.rename("vault", "job"));
                assertEquals("vault", vaults.currentName(), "a failed rename of the current vault changes nothing");
                assertTrue(Files.exists(dir.resolve("vault.db")));
            }
            assertThrows(VaultExistsException.class, () -> vaults.rename("work", "vault"));
            assertThrows(VaultExistsException.class, () -> vaults.rename("vault", "work"));
            assertThrows(VaultNotFoundException.class, () -> vaults.rename("missing", "other"));
            assertThrows(IllegalArgumentException.class, () -> vaults.rename("work", "../evil"));
            assertEquals(List.of("vault", "work"), vaults.names());
            // the current vault is still usable after the failed attempts
            vaults.unlockVault(master("private passphrase"));
            assertEquals(1, vaults.entries().size());
        }
    }

    @Test
    void aRefusedRenameOfTheCurrentVaultLeavesItUnlocked() throws Exception {
        try (SwitchableVault vaults = twoVaults()) {
            vaults.unlockVault(master("private passphrase"));
            assertThrows(VaultExistsException.class, () -> vaults.rename("vault", "work"));
            assertEquals(VaultService.State.UNLOCKED, vaults.state(), "the name was checked before locking");
            try (SqliteVault other = SqliteVault.open(dir.resolve("job.db"), new FastTestKdf(), RANDOM)) {
                assertNotNull(other);
                assertThrows(VaultInUseException.class, () -> vaults.rename("vault", "job"));
            }
            assertEquals(VaultService.State.UNLOCKED, vaults.state(), "the lock was taken before locking");
            assertEquals(1, vaults.entries().size());
            assertEquals("vault", vaults.currentName());
        }
    }

    @Test
    void locksAreReleasedOnCloseAndStaleLockFilesConfuseNothing() throws Exception {
        try (SwitchableVault vaults = twoVaults()) {
            assertTrue(VaultLock.isHeld(dir.resolve("vault.db")), "held while open");
            assertFalse(VaultLock.isHeld(dir.resolve("work.db")), "released after switching back");
        }
        assertFalse(VaultLock.isHeld(dir.resolve("vault.db")), "released on close");
        assertFalse(Files.exists(dir.resolve("vault.db.lock")), "no lock file next to the vault (see VaultLock)");

        // lock files that older versions left next to the vaults: ignored, never vaults
        Files.writeString(dir.resolve("work.db.lock"), "stale");
        Files.writeString(dir.resolve("ghost.db.lock"), "stale");
        try (SwitchableVault vaults = vaults()) {
            assertEquals(List.of("vault", "work"), vaults.names(), "lock files are never vaults");
            vaults.open("work");
            vaults.unlockVault(master("work passphrase!"));
            assertEquals(1, vaults.entries().size());
            assertThrows(VaultNotFoundException.class, () -> vaults.open("ghost"));
        }
    }

    @Test
    void directoryRenameRefusesAVaultOpenInThisProcess() {
        try (SwitchableVault vaults = twoVaults()) {
            assertThrows(VaultInUseException.class, () -> vaults.directory().rename("vault", "x"));
            assertTrue(Files.exists(dir.resolve("vault.db")));
        }
    }

    // ---------------------------------------------------------------- delete

    @Test
    void deleteMovesTheVaultIntoTheTrash() throws Exception {
        try (SwitchableVault vaults = twoVaults()) {
            Path trashed = vaults.delete("work");
            assertEquals(dir.resolve(".trash").resolve("work-20261201T101530Z.db").toAbsolutePath(), trashed);
            assertTrue(Files.isRegularFile(trashed));
            assertFalse(Files.exists(dir.resolve("work.db")));
            assertFalse(VaultLock.isHeld(dir.resolve("work.db")));
            assertEquals(List.of("vault"), vaults.names(), "the trash is not listed");
            if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
                assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(trashed.getParent())));
            }

            // a trashed vault is still a complete vault
            try (SqliteVault restored = SqliteVault.open(trashed, new FastTestKdf(), RANDOM)) {
                restored.unlockVault(master("work passphrase!"));
                assertEquals("jira.example", restored.entries().getFirst().draft().site());
            }

            // the same name deleted again in the same second does not overwrite the first
            vaults.openNew("work");
            TestVaults.create(vaults, master("work passphrase!"));
            vaults.open("vault");
            Path second = vaults.delete("work");
            assertEquals("work-20261201T101530Z-2.db", second.getFileName().toString());
            assertTrue(Files.exists(trashed));
        }
    }

    @Test
    void deleteIsRefusedForTheCurrentVaultAndForVaultsInUse() {
        try (SwitchableVault vaults = twoVaults()) {
            assertThrows(CurrentVaultException.class, () -> vaults.delete("vault"));
            try (SqliteVault other = SqliteVault.open(dir.resolve("work.db"), new FastTestKdf(), RANDOM)) {
                assertNotNull(other);
                assertThrows(VaultInUseException.class, () -> vaults.delete("work"));
            }
            assertThrows(VaultNotFoundException.class, () -> vaults.delete("missing"));
            assertEquals(List.of("vault", "work"), vaults.names());
            assertFalse(Files.exists(dir.resolve(".trash")));
        }
    }

    // ---------------------------------------------------------------- backup

    @Test
    void backupOfTheOpenVaultIsAConsistentPrivateCopy() throws Exception {
        try (SwitchableVault vaults = twoVaults()) {
            vaults.unlockVault(master("private passphrase"));
            vaults.addStored(new EntryDraft("shop.example", "", "", ""), "stored password".toCharArray());
            UUID id = vaults.entries().getFirst().id();
            String password = text(vaults.password(id));

            Path backups = dir.resolve("backups");
            Path backup = vaults.backup("vault", backups);
            assertEquals(backups.resolve("vault-20261201T101530Z.db").toAbsolutePath(), backup);
            if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
                assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(backup)));
                assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(backups)));
            }
            assertEquals(VaultService.State.UNLOCKED, vaults.state(), "the open vault is not disturbed");
            vaults.add(new EntryDraft("later.example", "", "", ""), PasswordPolicy.DEFAULT);

            try (SqliteVault copy = SqliteVault.open(backup, new FastTestKdf(), RANDOM)) {
                copy.unlockVault(master("private passphrase"));
                assertEquals(2, copy.entries().size(), "the state at the time of the backup");
                assertEquals(password, text(copy.password(id)));
            }
            long size = Files.size(backup);
            Path second = vaults.backup("vault", backups);
            assertEquals(backups.resolve("vault-20261201T101530Z-2.db").toAbsolutePath(), second, "never overwrites");
            assertEquals(size, Files.size(backup), "the first backup is untouched");
            assertThrows(VaultNotFoundException.class, () -> vaults.backup("missing", backups));
            assertFalse(Files.exists(dir.resolve("missing.db")), "the source is not created");
        }
    }

    @Test
    void backupOfAVaultOpenInAnotherInstance() throws Exception {
        try (SwitchableVault vaults = twoVaults();
             SqliteVault other = SqliteVault.open(dir.resolve("work.db"), new FastTestKdf(), RANDOM)) {
            other.unlockVault(master("work passphrase!"));
            Path backup = vaults.backup("work", dir.resolve("backups"));
            other.add(new EntryDraft("after.example", "", "", ""), PasswordPolicy.DEFAULT);
            try (SqliteVault copy = new SqliteVault(backup, new FastTestKdf(), RANDOM)) {
                copy.unlockVault(master("work passphrase!"));
                assertEquals(1, copy.entries().size());
            }
        }
    }
}
