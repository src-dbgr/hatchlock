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
        assertFalse(VaultDirectory.isCopy(dir.resolve("other").resolve("work-before-format-6-g12-0a1b2c3d.db")),
                "the name pattern of the former pre-update copies means nothing any more");
        assertTrue(VaultDirectory.isCopy(dir.resolve(".trash").resolve("vault-20261206T101500Z.db")));
        assertFalse(VaultDirectory.isCopy(dir.resolve("backups").resolve("work.db")), "a live vault in a folder named backups");
        assertFalse(VaultDirectory.isCopy(dir.resolve("Backups").resolve("vault.db")));
        assertTrue(VaultDirectory.isCopy(dir.resolve("other").resolve("vault-20261206T101500Z.db")), "a backup in a chosen folder");
        assertTrue(VaultDirectory.isCopy(dir.resolve(".trash").resolve("anything.db")), "everything in the trash");
        assertTrue(VaultDirectory.isCopy(dir.resolve(".Trash").resolve("work.db")));
        assertFalse(VaultDirectory.isCopy(dir.resolve("other").resolve("vault.db")));
        assertFalse(VaultDirectory.isCopy(dir.resolve("other").resolve("vault-before-format-6.db")));
    }

    /** A vault of format 7 with two entries, in {@code made/vault.db}. */
    private Path made() throws Exception {
        Path made = dir.resolve("made").resolve("vault.db");
        try (SqliteVault vault = SqliteVault.open(made, kdf, RANDOM); Secret master = master()) {
            TestVaults.create(vault, master);
            vault.add(new EntryDraft("a.example", "", "", ""), PasswordPolicy.DEFAULT);
            vault.addStored(new EntryDraft("b.example", "", "", ""), "stored password".toCharArray());
        }
        return made;
    }

    @Test
    void aCopyInAFolderOfItsOwnIsNeverChangedOrLocked() throws Exception {
        Path copy = Files.copy(made(), Files.createDirectories(dir.resolve("my backups")).resolve("vault-20261206T101500Z.db"));
        String before = NewerFormats.sha256(copy);
        try (SqliteVault vault = SqliteVault.open(copy, kdf, RANDOM, true); Secret master = master()) {
            assertEquals(ReadOnly.Reason.BACKUP_COPY, vault.readOnly().orElseThrow().reason());
            vault.unlockVault(master);
            assertEquals(2, vault.entries().size());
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
        Path inTrash = Files.copy(backup, Files.createDirectories(dir.resolve(".trash")).resolve("Old Copy.db"));
        for (Path copy : List.of(backup, inTrash)) {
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

    @ParameterizedTest
    @ValueSource(ints = {2, 3, 4, 5, 6})
    void aFileOfAnOlderFormatIsRefusedAndLeftUntouched(int format) throws Exception {
        Path file = NewerFormats.older(format, dir.resolve("vault.db"));
        String before = NewerFormats.sha256(file);
        VaultStorageException refused = assertThrows(VaultStorageException.class,
                () -> SqliteVault.open(file, kdf, RANDOM, true).close());
        assertTrue(refused.getMessage().contains("vault format " + format + ", which this version does not read"), refused.getMessage());
        assertThrows(IllegalArgumentException.class, () -> new VaultDirectory(dir.resolve("vaults")).restore(file, "taken"));
        assertEquals(before, NewerFormats.sha256(file));
        assertEquals(format, NewerFormats.format(file));
        assertFalse(Files.exists(file.resolveSibling("vault.db-journal")));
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
    void aReadOnlyFileAttributeOnWindowsOpensTheVaultReadOnly() throws Exception {
        assumeTrue(dir.getFileSystem().supportedFileAttributeViews().contains("dos")
                && System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT).startsWith("windows"), "Windows");
        Path file = made();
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
    void restoreDerivesTheNameWithoutTheSuffixOfACopy() {
        assertEquals(java.util.Optional.of("vault"), VaultDirectory.suggestedName(Path.of("vault-20261206T101500Z.db")));
        assertEquals(java.util.Optional.of("vault"), VaultDirectory.suggestedName(Path.of("vault-20261206T101500Z-2.db")));
        assertEquals(java.util.Optional.of("vault-conflicted-copy-2026-12-24"),
                VaultDirectory.suggestedName(Path.of("vault (conflicted copy 2026-12-24).db")), "as before");
    }
}
