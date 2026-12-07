package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.token.Token;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Which files are copies, opening any vault file by path, the folder of the backup, planted
 * schema objects, and tokens that would put a slot's key into the keyring.
 */
class ReviewFindingsTest {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String MASTER = "a long master passphrase";

    @TempDir
    Path dir;

    private final FastTestKdf kdf = new FastTestKdf();

    private static Secret master() {
        return Secret.fromPassphrase(MASTER.toCharArray());
    }

    @Test
    void filesWithTheNamesOfCopiesAndFilesInTheTrashAreCopies() {
        assertTrue(VaultDirectory.isCopy(dir.resolve("backups").resolve("vault-20261206T101500Z.db")));
        assertTrue(VaultDirectory.isCopy(dir.resolve("backups").resolve("vault-20261206T101500Z-2.db")));
        assertTrue(VaultDirectory.isCopy(dir.resolve("Backups").resolve("work-before-format-6-g12-0a1b2c3d.db")));
        assertTrue(VaultDirectory.isCopy(dir.resolve("backups").resolve("work-before-format-6-g12-0a1b2c3d-2.db")));
        assertTrue(VaultDirectory.isCopy(dir.resolve(".trash").resolve("vault-20261206T101500Z.db")));
        assertFalse(VaultDirectory.isCopy(dir.resolve("backups").resolve("work.db")), "a live vault in a folder named backups");
        assertFalse(VaultDirectory.isCopy(dir.resolve("Backups").resolve("vault.db")));
        assertTrue(VaultDirectory.isCopy(dir.resolve("other").resolve("vault-20261206T101500Z.db")), "a backup in a chosen folder");
        assertTrue(VaultDirectory.isCopy(dir.resolve("chosen").resolve("vault-before-format-6-g6-0a1b2c3d.db")));
        assertTrue(VaultDirectory.isCopy(dir.resolve(".trash").resolve("anything.db")), "everything in the trash");
        assertTrue(VaultDirectory.isCopy(dir.resolve(".Trash").resolve("work.db")));
        assertFalse(VaultDirectory.isCopy(dir.resolve("other").resolve("vault.db")));
        assertFalse(VaultDirectory.isCopy(dir.resolve("other").resolve("vault-before-format-6.db")));
    }

    @ParameterizedTest
    @ValueSource(strings = {"vault-20261206T101500Z.db", "vault-before-format-6-g7-0a1b2c3d.db"})
    void aCopyInAFolderOfItsOwnIsNeverUpdatedOrLocked(String name) throws Exception {
        Path copy = dir.resolve("my backups").resolve(name);
        NewerFormats.format5(copy, kdf, MASTER);
        String before = NewerFormats.sha256(copy);
        try (SqliteVault vault = SqliteVault.open(copy, kdf, RANDOM, true); Secret master = master()) {
            assertEquals(ReadOnly.Reason.BACKUP_COPY, vault.readOnly().orElseThrow().reason());
            vault.unlockVault(master);
            assertEquals(5, vault.format());
            assertThrows(VaultReadOnlyException.class, () -> vault.add(new EntryDraft("x", "", "", ""), PasswordPolicy.DEFAULT));
        }
        assertEquals(before, NewerFormats.sha256(copy));
        try (var files = Files.list(copy.getParent())) {
            assertEquals(List.of(copy.getFileName().toString()), files.map(f -> f.getFileName().toString()).toList(),
                    "no lock file, no backups/ folder");
        }
    }

    @Test
    void aCopyMovedToTheTrashUnderACounterStaysACopy() throws Exception {
        VaultDirectory directory = new VaultDirectory(dir);
        Path first = Files.createDirectories(dir.resolve("backups")).resolve("vault-20261206T101500Z.db");
        Files.writeString(first, "one");
        Path inTrash = directory.moveToTrash(first);
        Path second = Files.writeString(dir.resolve("backups").resolve("vault-20261206T101500Z.db"), "two");
        Path collision = directory.moveToTrash(second);
        assertEquals("vault-20261206T101500Z-2.db", collision.getFileName().toString());
        assertTrue(VaultDirectory.isCopy(inTrash));
        assertTrue(VaultDirectory.isCopy(collision));
        assertTrue(VaultDirectory.isCopy(collision.resolveSibling("renamed.db")), "the trash folder alone makes it a copy");
    }

    @Test
    void statisticsTablesOfOutsideToolsAreAllowed() throws Exception {
        Path file = dir.resolve("vault.db");
        try (SqliteVault vault = SqliteVault.open(file, kdf, RANDOM); Secret master = master()) {
            TestVaults.create(vault, master);
            vault.add(new EntryDraft("a.example", "", "", ""), PasswordPolicy.DEFAULT);
        }
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file);
             Statement statement = connection.createStatement()) {
            statement.execute("ANALYZE"); // creates sqlite_stat1
        }
        try (SqliteVault vault = SqliteVault.open(file, kdf, RANDOM); Secret master = master()) {
            vault.unlockVault(master);
            vault.add(new EntryDraft("b.example", "", "", ""), PasswordPolicy.DEFAULT);
            assertEquals(2, vault.entries().size());
        }
    }

    @Test
    void aTriggerPlantedWhileTheVaultIsOpenRefusesTheNextWrite() throws Exception {
        Path file = dir.resolve("vault.db");
        try (SqliteVault vault = SqliteVault.open(file, kdf, RANDOM); Secret master = master()) {
            TestVaults.create(vault, master);
            try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file);
                 Statement ddl = connection.createStatement()) {
                ddl.execute("CREATE TRIGGER planted AFTER INSERT ON entries BEGIN DELETE FROM secrets; END");
            }
            assertThrows(VaultCorruptedException.class, () -> vault.add(new EntryDraft("x", "", "", ""), PasswordPolicy.DEFAULT));
            assertTrue(vault.entries().isEmpty(), "nothing written, memory unchanged");
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"backups", "Backups"})
    void aLiveVaultInAFolderNamedLikeTheBackupFolderIsWritable(String folder) throws Exception {
        Path file = dir.resolve(folder).resolve("work.db");
        Files.createDirectories(file.getParent());
        try (SqliteVault vault = SqliteVault.open(file, kdf, RANDOM, false); Secret master = master()) {
            assertTrue(vault.readOnly().isEmpty());
            TestVaults.create(vault, master);
            vault.add(new EntryDraft("a.example", "", "", ""), PasswordPolicy.DEFAULT);
        }
        try (SqliteVault vault = SqliteVault.open(file, kdf, RANDOM, false); Secret master = master()) {
            vault.unlockVault(master);
            vault.add(new EntryDraft("b.example", "", "", ""), PasswordPolicy.DEFAULT);
            assertEquals(2, vault.entries().size());
        }
    }

    @Test
    void aBackupOpensByItsPathReadOnlyWithoutALockFileBesideIt() throws Exception {
        Path live = dir.resolve("vault.db");
        try (SqliteVault vault = SqliteVault.open(live, kdf, RANDOM); Secret master = master()) {
            TestVaults.create(vault, master);
            vault.add(new EntryDraft("a.example", "", "", ""), PasswordPolicy.DEFAULT);
        }
        Path backup = new VaultDirectory(dir).backup("vault", dir.resolve("backups"));
        Path longName = Files.copy(backup, dir.resolve("backups").resolve("averylongvaultname-before-format-6-g12-0a1b2c3d.db"));
        for (Path copy : List.of(backup, longName)) {
            VaultDirectory.Location location = VaultDirectory.locate(copy);
            assertEquals(copy, location.explicitFile());
            assertEquals(copy, location.file());
            try (SqliteVault vault = SqliteVault.open(location.file(), kdf, RANDOM, true); Secret master = master()) {
                assertEquals(ReadOnly.Reason.BACKUP_COPY, vault.readOnly().orElseThrow().reason());
                vault.unlockVault(master);
                assertEquals(1, vault.entries().size());
            }
            assertFalse(Files.exists(copy.resolveSibling(copy.getFileName() + ".lock")), "no lock file inside backups/");
        }
        assertThrows(IllegalArgumentException.class, () -> VaultDirectory.locate(dir.resolve("Missing Name.db")),
                "a file that is no vault name must exist");
        assertNull(VaultDirectory.locate(dir.resolve("new.db")).explicitFile(), "a vault name stays a vault of its folder");
    }

    @Test
    void theBackupBeforeAnUpdateIsNeverWrittenIntoTheVaultFolder() throws Exception {
        Path file = dir.resolve("vault.db");
        NewerFormats.format5(file, kdf, MASTER);
        Files.writeString(dir.resolve("backups"), "a file where the backup folder should be");
        try (SqliteVault vault = SqliteVault.open(file, kdf, RANDOM, true); Secret master = master()) {
            assertThrows(IllegalArgumentException.class, () -> vault.backupFolderForUpdate(dir));
            vault.unlockVault(master);
            assertEquals(ReadOnly.Reason.UPDATE_FAILED, vault.readOnly().orElseThrow().reason());
            assertThrows(IllegalArgumentException.class, () -> vault.updateFormat(master, null, dir));
            assertThrows(IllegalArgumentException.class, () -> vault.updateFormat(master, null, dir.resolve(".").resolve("x").resolve("..")));
            assertEquals(5, vault.format());
            vault.updateFormat(master, null, dir.resolve("elsewhere"));
            assertEquals(7, vault.format());
        }
    }

    @Test
    void theCommandLineCanChooseTheBackupFolderBeforeTheUnlock() throws Exception {
        Path file = dir.resolve("vault.db");
        NewerFormats.format5(file, kdf, MASTER);
        try (SqliteVault vault = SqliteVault.open(file, kdf, RANDOM, true); Secret master = master()) {
            vault.backupFolderForUpdate(dir.resolve("chosen"));
            vault.unlockVault(master);
            assertEquals(dir.resolve("chosen"), vault.formatUpdate().orElseThrow().backup().getParent());
            assertEquals(List.of(vault.formatUpdate().orElseThrow().backup()), vault.recordedBackups());
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"entries", "secrets", "slots", "vault"})
    void aPlantedTriggerOrIndexRefusesTheUnlock(String table) throws Exception {
        Path file = dir.resolve("vault.db");
        try (SqliteVault vault = SqliteVault.open(file, kdf, RANDOM); Secret master = master()) {
            TestVaults.create(vault, master);
        }
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file);
             Statement ddl = connection.createStatement()) {
            ddl.execute("CREATE TRIGGER planted AFTER UPDATE ON " + table + " BEGIN DELETE FROM entries; END");
        }
        try (SqliteVault vault = SqliteVault.open(file, kdf, RANDOM); Secret master = master()) {
            assertThrows(VaultCorruptedException.class, () -> vault.unlockVault(master));
            assertEquals(VaultService.State.LOCKED, vault.state());
        }
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file);
             Statement ddl = connection.createStatement()) {
            ddl.execute("DROP TRIGGER planted");
            ddl.execute("CREATE INDEX planted ON entries (record)");
        }
        try (SqliteVault vault = SqliteVault.open(file, kdf, RANDOM); Secret master = master()) {
            assertThrows(VaultCorruptedException.class, () -> vault.unlockVault(master));
        }
    }

    @Test
    void aFormat5VaultWithAPlantedTriggerIsNeitherOpenedNorUpdated() throws Exception {
        Path file = dir.resolve("vault.db");
        NewerFormats.format5(file, kdf, MASTER);
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file);
             Statement ddl = connection.createStatement()) {
            ddl.execute("CREATE TRIGGER planted BEFORE DELETE ON vault BEGIN SELECT 1; END");
        }
        String before = NewerFormats.sha256(file);
        try (SqliteVault vault = SqliteVault.open(file, kdf, RANDOM, true); Secret master = master()) {
            assertThrows(VaultCorruptedException.class, () -> vault.unlockVault(master));
        }
        assertEquals(before, NewerFormats.sha256(file));
        assertEquals(5, NewerFormats.format(file));
    }

    @Test
    void aTokenWithTheSaltOfTheMasterSlotIsRefused() throws Exception {
        Path file = dir.resolve("vault.db");
        try (SqliteVault vault = SqliteVault.open(file, kdf, RANDOM); Secret master = master()) {
            TestVaults.create(vault, master);
            SlotParams.Master params = (SlotParams.Master) vault.slotsForTest().getFirst().decodedParams().orElseThrow();
            byte[] seed = new byte[Token.SEED_LENGTH];
            Token crafted = new Token(params.kdf(), params.kekSalt(), seed, PasswordPolicy.DEFAULT);
            assertThrows(IllegalArgumentException.class,
                    () -> vault.importToken(new EntryDraft("x", "", "", ""), crafted, new ReEntry.Master(master, null)));
            Token otherParameters = new Token(KdfParameters.MINIMUM, params.kekSalt(), seed, PasswordPolicy.DEFAULT);
            assertThrows(IllegalArgumentException.class,
                    () -> vault.importToken(new EntryDraft("x", "", "", ""), otherParameters, new ReEntry.Master(master, null)));
            assertTrue(vault.entries().isEmpty());
        }
    }

    @Test
    void aFormat3VaultOpenedReadOnlyCostsNoFurtherArgon2idRun() throws Exception {
        Path file = dir.resolve("vault.db");
        byte[] salt = new byte[32];
        RANDOM.nextBytes(salt);
        try (Secret master = master(); Secret vaultKey = LegacyVaults.write(file, 3, kdf, master, null, salt,
                KdfParameters.DEFAULT, List.of(), RANDOM)) {
            assertNotNull(vaultKey);
        }
        int before = kdf.calls();
        try (SqliteVault vault = SqliteVault.open(file, kdf, RANDOM, false); Secret master = master()) {
            vault.unlockVault(master);
            assertEquals(ReadOnly.Reason.NOT_INTERACTIVE, vault.readOnly().orElseThrow().reason());
            assertEquals(before + 1, kdf.calls(), "only the old vault key");
            vault.verifyReEntry(new ReEntry.Master(master, null)); // the export's check works on the state in memory
        }
        assertEquals(3, NewerFormats.format(file));
    }

    @Test
    void aReadOnlyFileAttributeOnWindowsOpensTheVaultReadOnly() throws Exception {
        assumeTrue(dir.getFileSystem().supportedFileAttributeViews().contains("dos")
                && System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT).startsWith("windows"), "Windows");
        Path file = dir.resolve("vault.db");
        NewerFormats.format5(file, kdf, MASTER);
        String before = NewerFormats.sha256(file);
        Files.setAttribute(file, "dos:readonly", true);
        try (SqliteVault vault = SqliteVault.open(file, kdf, RANDOM, true); Secret master = master()) {
            assertEquals(ReadOnly.Reason.NOT_WRITABLE, vault.readOnly().orElseThrow().reason());
            vault.unlockVault(master);
            assertEquals(2, vault.entries().size());
        } finally {
            Files.setAttribute(file, "dos:readonly", false);
        }
        assertEquals(before, NewerFormats.sha256(file));
    }

    @Test
    void newVaultsNeverGetTheNameOfACopy() throws Exception {
        String copyName = "x-before-format-6-g1-deadbeef";
        assertEquals(copyName, VaultDirectory.requireValidName(copyName), "a legal vault name ...");
        assertThrows(IllegalArgumentException.class, () -> VaultDirectory.requireNewName(copyName), "... but not for a new vault");
        assertThrows(IllegalArgumentException.class, () -> VaultDirectory.requireNewName("work-before-format-6-g12-0a1b2c3d-2"));
        assertEquals("work", VaultDirectory.requireNewName("work"));

        VaultDirectory directory = new VaultDirectory(dir.resolve("vaults"));
        Path live = directory.fileOf("work");
        Files.createDirectories(live.getParent());
        try (SqliteVault vault = SqliteVault.open(live, kdf, RANDOM); Secret master = master()) {
            TestVaults.create(vault, master);
        }
        assertThrows(IllegalArgumentException.class, () -> directory.rename("work", copyName));
        assertThrows(IllegalArgumentException.class, () -> directory.restore(live, copyName));
        try (SwitchableVault vaults = new SwitchableVault(directory, "work", kdf, RANDOM)) {
            assertThrows(IllegalArgumentException.class, () -> vaults.openNew(copyName));
            assertThrows(IllegalArgumentException.class, () -> vaults.rename("work", copyName));
            assertEquals("work", vaults.currentName());
        }
        assertTrue(directory.exists("work"));
        assertFalse(directory.exists(copyName));
    }

    @Test
    void restoreDerivesTheNameWithoutTheSuffixOfACopy() {
        assertEquals(java.util.Optional.of("vault"), VaultDirectory.suggestedName(Path.of("vault-20261206T101500Z.db")));
        assertEquals(java.util.Optional.of("vault"), VaultDirectory.suggestedName(Path.of("vault-20261206T101500Z-2.db")));
        assertEquals(java.util.Optional.of("vault"), VaultDirectory.suggestedName(Path.of("vault-before-format-6-g6-f7634ffc.db")));
        assertEquals(java.util.Optional.of("work"), VaultDirectory.suggestedName(Path.of("work-before-format-6-g6-f7634ffc-3.db")));
        assertEquals(java.util.Optional.of("vault-conflicted-copy-2026-12-24"),
                VaultDirectory.suggestedName(Path.of("vault (conflicted copy 2026-12-24).db")), "as before");
    }

    @Test
    void aVaultThatAlreadyHasSuchANameStillOpensReadOnly() throws Exception {
        Path made = dir.resolve("made").resolve("vault.db");
        try (SqliteVault vault = SqliteVault.open(made, kdf, RANDOM); Secret master = master()) {
            TestVaults.create(vault, master);
            vault.add(new EntryDraft("a.example", "", "", ""), PasswordPolicy.DEFAULT);
        }
        Path named = Files.copy(made, dir.resolve("x-before-format-6-g1-deadbeef.db"));
        try (SqliteVault vault = SqliteVault.open(named, kdf, RANDOM); Secret master = master()) {
            assertEquals(ReadOnly.Reason.BACKUP_COPY, vault.readOnly().orElseThrow().reason());
            vault.unlockVault(master);
            assertEquals(1, vault.entries().size());
        }
        Path restored = new VaultDirectory(dir.resolve("vaults")).restore(named, "x");
        try (SqliteVault vault = SqliteVault.open(restored, kdf, RANDOM); Secret master = master()) {
            assertTrue(vault.readOnly().isEmpty(), "taken in under a new name, it is a vault again");
        }
    }
}
