package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.PasswordPolicy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.List;
import java.util.OptionalInt;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;

/**
 * A vault of a newer format (written by a newer Hatchlock) is the state TOO_NEW, not an error
 * while opening it; nothing is ever written to its file (DESIGN.md, section 9.11).
 */
class TooNewVaultTest {

    private static final SecureRandom RANDOM = new SecureRandom();

    @TempDir
    Path dir;

    private static Secret master() {
        return Secret.fromPassphrase("a long master passphrase".toCharArray());
    }

    @ParameterizedTest
    @ValueSource(ints = {8, 9})
    void opensAsTooNewAndNothingTouchesTheFile(int format) {
        Path file = NewerFormats.copy(format, dir.resolve("vault.db"));
        String before = NewerFormats.sha256(file);
        try (SqliteVault vault = SqliteVault.open(file, new FastTestKdf(), RANDOM)) {
            assertEquals(VaultService.State.TOO_NEW, vault.state());
            assertEquals(format, vault.tooNewFormat());
            assertFalse(vault.requiresKeyFile());
            VaultTooNewException unlock = assertThrows(VaultTooNewException.class, () -> vault.unlockVault(master()));
            assertEquals(format, unlock.format());
            assertThrows(VaultTooNewException.class, () -> TestVaults.create(vault, master()), "never creates over it");
            assertThrows(IllegalStateException.class, vault::entries);
            assertThrows(IllegalStateException.class,
                    () -> vault.add(new EntryDraft("site", "", "", ""), PasswordPolicy.DEFAULT));
            vault.lockVault();
            assertEquals(VaultService.State.TOO_NEW, vault.state());
        }
        assertEquals(before, NewerFormats.sha256(file), "byte-identical");
        assertFalse(Files.exists(dir.resolve("vault.db-journal")), "no journal was created");
    }

    /** The names in the folder, to show that opening created no side file (only the vault's own lock file). */
    private static Set<String> files(Path folder) throws Exception {
        try (var list = Files.list(folder)) {
            return list.map(file -> file.getFileName().toString()).collect(Collectors.toSet());
        }
    }

    /**
     * A file of a newer format with a hot journal (a transaction interrupted by a crash): SQLite
     * would roll it back on the first connection. Neither the file nor the journal may change.
     */
    @Test
    void aHotJournalOfANewerVersionIsLeftAsItIs() throws Exception {
        Path source = NewerFormats.copy(8, dir.resolve("source").resolve("vault.db"));
        Path folder = Files.createDirectories(dir.resolve("crashed"));
        try (var connection = java.sql.DriverManager.getConnection("jdbc:sqlite:" + source);
             var statement = connection.createStatement()) {
            statement.execute("PRAGMA cache_size = 1"); // changed pages go to the file before the commit
            statement.execute("BEGIN IMMEDIATE");
            try (var insert = connection.prepareStatement("INSERT INTO entries VALUES (?, randomblob(4000))")) {
                for (int i = 0; i < 50; i++) {
                    insert.setString(1, UUID.randomUUID().toString());
                    insert.executeUpdate();
                }
            }
            // the state a crash leaves: the database with uncommitted pages, and the journal
            Files.copy(source, folder.resolve("vault.db"));
            Files.copy(source.resolveSibling("vault.db-journal"), folder.resolve("vault.db-journal"));
            statement.execute("ROLLBACK");
        }
        Path file = folder.resolve("vault.db");
        assertTrue(VaultDirectory.isHotJournal(folder.resolve("vault.db-journal")), "the test needs a hot journal");
        String before = NewerFormats.sha256(file);
        String journal = NewerFormats.sha256(folder.resolve("vault.db-journal"));
        Set<String> names = files(folder);
        try (SqliteVault vault = SqliteVault.open(file, new FastTestKdf(), RANDOM)) {
            assertEquals(VaultService.State.TOO_NEW, vault.state());
            assertThrows(VaultTooNewException.class, () -> vault.unlockVault(master()));
        }
        try (SwitchableVault vaults = new SwitchableVault(new VaultDirectory(folder), "vault", new FastTestKdf(), RANDOM)) {
            assertEquals(VaultService.State.TOO_NEW, vaults.state());
        }
        assertEquals(before, NewerFormats.sha256(file), "the file is not rolled back");
        assertEquals(journal, NewerFormats.sha256(folder.resolve("vault.db-journal")), "the journal stays");
        Set<String> expected = new java.util.HashSet<>(names);
        expected.add("vault.db.lock");
        assertEquals(expected, files(folder), "no side file but the vault's lock file");
    }

    /** A newer file in write-ahead-logging mode: never opened by SQLite, so no -wal or -shm file. */
    @Test
    void aNewerFileInWalModeGetsNoSideFiles() throws Exception {
        Path folder = Files.createDirectories(dir.resolve("wal"));
        Path file = folder.resolve("vault.db");
        try (var connection = java.sql.DriverManager.getConnection("jdbc:sqlite:" + file);
             var statement = connection.createStatement()) {
            statement.execute("PRAGMA journal_mode = WAL");
            statement.execute("CREATE TABLE vault (id INTEGER PRIMARY KEY)");
            statement.execute("PRAGMA user_version = 8");
        }
        assertTrue(VaultRepository.header(file).orElseThrow().wal());
        String before = NewerFormats.sha256(file);
        try (SqliteVault vault = SqliteVault.open(file, new FastTestKdf(), RANDOM)) {
            assertEquals(VaultService.State.TOO_NEW, vault.state());
            assertEquals(8, vault.tooNewFormat());
        }
        assertEquals(before, NewerFormats.sha256(file));
        assertEquals(Set.of("vault.db", "vault.db.lock"), files(folder), "no -wal, no -shm");

        // no vault of this version uses WAL: such a file is refused before SQLite opens it
        Path older = folder.resolve("older.db");
        try (var connection = java.sql.DriverManager.getConnection("jdbc:sqlite:" + older);
             var statement = connection.createStatement()) {
            statement.execute("PRAGMA journal_mode = WAL");
            statement.execute("CREATE TABLE vault (id INTEGER PRIMARY KEY)");
            statement.execute("PRAGMA user_version = 5");
        }
        String olderBefore = NewerFormats.sha256(older);
        assertThrows(VaultStorageException.class, () -> SqliteVault.open(older, new FastTestKdf(), RANDOM));
        assertEquals(olderBefore, NewerFormats.sha256(older));
        assertFalse(Files.exists(folder.resolve("older.db-wal")));
        assertFalse(Files.exists(folder.resolve("older.db-shm")));
    }

    @Test
    void theHeaderIsReadWithoutSqlite() throws Exception {
        assertEquals(OptionalInt.empty(), VaultRepository.headerVersion(Files.write(dir.resolve("short.db"), new byte[10])));
        byte[] fake = new byte[100];
        System.arraycopy("SQLite format 3\0".getBytes(java.nio.charset.StandardCharsets.US_ASCII), 0, fake, 0, 16);
        fake[63] = 9;
        assertEquals(OptionalInt.of(9), VaultRepository.headerVersion(Files.write(dir.resolve("fake.db"), fake)));
        fake[0] = 's';
        assertEquals(OptionalInt.empty(), VaultRepository.headerVersion(Files.write(dir.resolve("other.db"), fake)));
    }

    @Test
    void theMessageNamesTheVersionThatReadsAKnownFormat() {
        assertEquals(java.util.Optional.of("2.0"), VaultFormat.firstVersionFor(6));
        assertTrue(VaultFormat.tooNewMessage(6).contains("vault format 6"));
        assertTrue(VaultFormat.tooNewMessage(6).contains("Install Hatchlock 2.0 or newer"));
        assertTrue(VaultFormat.tooNewMessage(6).contains("Nothing was changed."));
        assertEquals(java.util.Optional.of("2.1"), VaultFormat.firstVersionFor(7));
        assertTrue(VaultFormat.tooNewMessage(7).contains("Install Hatchlock 2.1 or newer"));
        assertTrue(VaultFormat.firstVersionFor(8).isEmpty());
        assertTrue(VaultFormat.tooNewMessage(8).contains("Install the latest Hatchlock"));
        assertEquals(VaultRepository.SCHEMA_VERSION, VaultFormat.CURRENT);
        // the table keeps format 6 (a released build keeps its table) and knows nothing newer than this build
        assertTrue(VaultFormat.FIRST_VERSION.keySet().stream().allMatch(f -> f <= VaultFormat.CURRENT));
    }

    @Test
    void theVersionIsReadWithoutWritingAndOnlyFromDatabases() throws Exception {
        Path file = NewerFormats.copy(8, dir.resolve("vault.db"));
        assertEquals(OptionalInt.of(8), VaultRepository.headerVersion(file));
        Path notADatabase = Files.writeString(dir.resolve("text.db"), "not a database, but long enough to have a header");
        assertEquals(OptionalInt.empty(), VaultRepository.headerVersion(notADatabase));
        assertEquals(OptionalInt.empty(), VaultRepository.headerVersion(dir.resolve("missing.db")));
        assertFalse(Files.exists(dir.resolve("missing.db")), "a missing file is not created");
    }

    @Test
    void aSwitchableVaultStartsOnATooNewVaultAndSwitchesAway() {
        Path file = NewerFormats.copy(8, dir.resolve("vault.db"));
        String before = NewerFormats.sha256(file);
        try (SwitchableVault vaults = new SwitchableVault(new VaultDirectory(dir), "vault", new FastTestKdf(), RANDOM)) {
            assertEquals(VaultService.State.TOO_NEW, vaults.state(), "no exception from the constructor");
            assertEquals(8, vaults.tooNewFormat());
            vaults.openNew("work");
            assertEquals(VaultService.State.UNINITIALIZED, vaults.state());
            assertEquals(0, vaults.tooNewFormat());
            TestVaults.create(vaults, master());
            vaults.open("vault");
            assertEquals(VaultService.State.TOO_NEW, vaults.state());
            assertEquals(List.of("vault", "work"), vaults.names());
        }
        assertEquals(before, NewerFormats.sha256(file));
    }

    @Test
    void preUpdateBackupsOfANewerVersionAreFoundByName() throws Exception {
        VaultDirectory directory = new VaultDirectory(dir);
        assertEquals(List.of(), VaultFormat.preUpdateBackups(directory, "vault"), "no backups folder yet");
        Path backups = Files.createDirectories(dir.resolve("backups"));
        Path first = Files.createFile(backups.resolve("vault-before-format-6-g12-0a1b2c3d.db"));
        Files.createFile(backups.resolve("vault-20261201T101500Z.db")); // an ordinary backup
        Files.createFile(backups.resolve("vaults-before-format-6-g1-00000000.db")); // another vault
        Files.createDirectory(backups.resolve("vault-before-format-6-folder.db"));
        assertEquals(List.of(first), VaultFormat.preUpdateBackups(directory, "vault"));
    }
}
