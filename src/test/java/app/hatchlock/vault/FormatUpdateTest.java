package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.PasswordManager;
import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.KeyFile;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.Password;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.token.Token;
import app.hatchlock.vault.Version4Vaults.V4Entry;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * The update of a format 5 vault to format 6 (concept 15.3, 15.4; docs/vault-format-6.md, section 15):
 * only on an unlock that may (interactive, not a copy, writable), only after a verified backup,
 * two transactions at most, and on any failure the vault opens read-only in format 5 and nothing
 * is lost. The failure cases of the concept's test strategy (15.11) are covered here.
 */
class FormatUpdateTest {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String MASTER = "the master of the format 5 vault";

    @TempDir
    Path dir;

    private final FastTestKdf kdf = new FastTestKdf();

    @AfterEach
    void clearHooks() {
        PreUpdateBackup.afterCopyForTest = null;
    }

    private Path file() {
        return dir.resolve("vault.db");
    }

    private static Secret master() {
        return Secret.fromPassphrase(MASTER.toCharArray());
    }

    private static String text(Password password) {
        try (password) {
            return new String(password.characters());
        }
    }

    private static Token token(byte[] salt, KdfParameters parameters) {
        byte[] seed = new byte[Token.SEED_LENGTH];
        RANDOM.nextBytes(seed);
        return new Token(parameters, salt, seed, PasswordPolicy.DEFAULT);
    }

    /** A format 5 vault as versions 1.0 to 1.5 wrote it; returns every password by entry id. */
    private Map<UUID, List<String>> format5(Path file, KeyFile keyFile) throws Exception {
        Files.createDirectories(file.getParent());
        byte[] salt = new byte[Token.SALT_LENGTH];
        RANDOM.nextBytes(salt);
        byte[] foreignSalt = new byte[Token.SALT_LENGTH];
        RANDOM.nextBytes(foreignSalt);
        Token own = token(salt, KdfParameters.DEFAULT);
        Token ownPrevious = token(salt, KdfParameters.DEFAULT);
        Token foreign = token(foreignSalt, KdfParameters.MINIMUM);
        List<V4Entry> entries = List.of(
                V4Entry.generated(new EntryDraft("github.com", "", "alice", ""), own, List.of(ownPrevious)),
                V4Entry.generated(new EntryDraft("cli.example", "", "", ""), foreign, List.of()),
                V4Entry.stored(new EntryDraft("shop.example", "", "", ""), "stored now", List.of("stored before")));
        Map<UUID, List<String>> expected = new HashMap<>();
        PasswordManager manager = new PasswordManager(kdf, RANDOM);
        try (Secret master = master();
             Secret dataKey = Version4Vaults.writeFormat5(file, kdf, master, keyFile, salt, KdfParameters.DEFAULT, entries,
                     RANDOM)) {
            for (V4Entry entry : entries) {
                List<String> passwords = new ArrayList<>();
                if (entry.stored() != null) {
                    passwords.add(entry.stored());
                    passwords.addAll(entry.storedHistory());
                } else {
                    List<Token> tokens = new ArrayList<>(List.of(entry.token()));
                    tokens.addAll(entry.history());
                    for (Token token : tokens) {
                        boolean isOwn = java.util.Arrays.equals(token.salt(), salt);
                        passwords.add(text(isOwn ? PasswordManager.passwordFromKey(dataKey, token)
                                : manager.derive(master, token)));
                    }
                }
                expected.put(entry.id(), passwords);
            }
        }
        assertEquals(5, NewerFormats.format(file));
        return expected;
    }

    private static Map<UUID, List<String>> passwords(VaultService vault) {
        Map<UUID, List<String>> passwords = new HashMap<>();
        for (Entry entry : vault.entries()) {
            List<String> all = new ArrayList<>();
            all.add(text(vault.password(entry.id())));
            for (int i = 0; i < entry.history().size(); i++) {
                all.add(text(vault.previousPassword(entry.id(), i)));
            }
            passwords.put(entry.id(), all);
        }
        return passwords;
    }

    private SqliteVault open(Path file, boolean interactive) {
        return SqliteVault.open(file, kdf, RANDOM, interactive);
    }

    private static List<Path> backups(Path folder) throws Exception {
        if (!Files.isDirectory(folder)) {
            return List.of();
        }
        try (Stream<Path> files = Files.list(folder)) {
            return files.filter(f -> f.getFileName().toString().contains("-before-format-7-")).sorted().toList();
        }
    }

    private static byte[] column(Path file, String sql) throws Exception {
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file);
             Statement statement = connection.createStatement();
             ResultSet row = statement.executeQuery(sql)) {
            return row.next() ? row.getBytes(1) : null;
        }
    }

    // ------------------------------------------------------------------ the update

    @Test
    void anInteractiveUnlockBacksUpVerifiesAndUpdatesWithEveryPasswordIdentical() throws Exception {
        Map<UUID, List<String>> expected = format5(file(), null);
        byte[] oldWrapped = column(file(), "SELECT wrapped_dk FROM vault");
        byte[] manifestBefore = column(file(), "SELECT manifest_record FROM vault");
        try (SqliteVault vault = open(file(), true)) {
            assertTrue(vault.readOnly().isEmpty(), "an interactive unlock may update it");
            assertEquals(5, vault.format());
            try (Secret master = master()) {
                vault.unlockVault(master);
            }
            assertEquals(7, vault.format());
            assertTrue(vault.readOnly().isEmpty());
            assertEquals(expected, passwords(vault), "no password changes");
            FormatUpdate update = vault.formatUpdate().orElseThrow();
            assertEquals(5, update.fromFormat());
            assertEquals(dir.resolve("backups"), update.backup().getParent());
            assertTrue(update.backup().getFileName().toString().matches("vault-before-format-7-g7-[0-9a-f]{8}\\.db"),
                    update.backup().toString());
            assertEquals(5, NewerFormats.format(update.backup()));
            assertArrayEquals(manifestBefore, column(update.backup(), "SELECT manifest_record FROM vault"),
                    "the backup holds the records of the format 5 vault as it was");
            if (update.backup().getFileSystem().supportedFileAttributeViews().contains("posix")) {
                assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(update.backup())));
            }
            VaultState state = vault.stateForTest();
            assertEquals(java.util.Optional.of(5), state.migratedFrom());
            assertTrue(state.recoveryCodeRequiredSince().isPresent(), "the recovery code is due from the update on");
            assertEquals(List.of(update.backup().toString()), state.preUpdateBackups().stream().map(VaultState.Backup::file)
                    .toList(), "the backup of the format 5 file is the one of the whole update");
            assertEquals(List.of(6), state.formatUpdates().stream().map(VaultState.FormatChange::from).toList(),
                    "the step 6 to 7 is recorded; formatUpdates counts from format 6 on");
            assertEquals(List.of(7), state.formatUpdates().stream().map(VaultState.FormatChange::to).toList());
            assertEquals(List.of(SlotKind.MASTER.code()), vault.slotsForTest().stream().map(Slot::kind).toList());
            vault.add(new EntryDraft("new.example", "", "", ""), PasswordPolicy.DEFAULT); // writable
        }
        assertFalse(NewerFormats.sha256(file()).isEmpty());
        assertFalse(contains(Files.readAllBytes(file()), oldWrapped), "the old wrapped data key is overwritten");
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file());
             Statement statement = connection.createStatement();
             ResultSet columns = statement.executeQuery("PRAGMA table_info(vault)")) {
            List<String> names = new ArrayList<>();
            while (columns.next()) {
                names.add(columns.getString("name"));
            }
            assertEquals(List.of("id", "token_salt", "kdf_memory_kib", "kdf_iterations", "kdf_parallelism", "keyring_record",
                    "state_record", "manifest_record", "created"), names, "kek_salt, wrapped_dk, key_file_id dropped");
        }
        new VaultRepository(file()).requireIntact(7);
        try (SqliteVault reopened = open(file(), false); Secret master = master()) {
            reopened.unlockVault(master);
            assertTrue(reopened.formatUpdate().isEmpty(), "told once");
            Map<UUID, List<String>> after = passwords(reopened);
            after.keySet().retainAll(expected.keySet());
            assertEquals(expected, after);
        }
        Oracles.assertNoOracle(file(), kdf, MASTER, false);
    }

    @Test
    void aKeyFileVaultKeepsItsKeyFileThroughTheUpdate() throws Exception {
        try (KeyFile keyFile = KeyFile.generate(RANDOM)) {
            Map<UUID, List<String>> expected = format5(file(), keyFile);
            try (SqliteVault vault = open(file(), true); Secret master = master()) {
                assertThrows(KeyFileRequiredException.class, () -> vault.unlockVault(master, null));
                vault.unlockVault(master, keyFile);
                assertEquals(7, vault.format());
                assertTrue(vault.requiresKeyFile());
                assertEquals(expected, passwords(vault));
            }
            try (SqliteVault reopened = open(file(), true); Secret master = master()) {
                assertThrows(WrongMasterException.class, () -> reopened.unlockVault(Secret.fromPassphrase("other one".toCharArray()), keyFile));
                reopened.unlockVault(master, keyFile);
                assertEquals(expected, passwords(reopened));
            }
            Oracles.assertNoOracle(file(), kdf, MASTER, true);
        }
    }

    @Test
    void aNonInteractiveUnlockOpensFormat5ReadOnlyAndWritesNothing() throws Exception {
        Map<UUID, List<String>> expected = format5(file(), null);
        String before = NewerFormats.sha256(file());
        try (SqliteVault vault = open(file(), false)) {
            ReadOnly readOnly = vault.readOnly().orElseThrow();
            assertEquals(ReadOnly.Reason.NOT_INTERACTIVE, readOnly.reason(), "known before the unlock");
            try (Secret master = master()) {
                vault.unlockVault(master);
                vault.verifyReEntry(new ReEntry.Master(master, null)); // an export works
                assertThrows(WrongMasterException.class,
                        () -> vault.verifyReEntry(new ReEntry.Master(Secret.fromPassphrase("wrong one".toCharArray()), null)));
            }
            assertEquals(expected, passwords(vault), "readable");
            assertEquals(5, vault.format());
            assertThrows(VaultReadOnlyException.class, () -> vault.add(new EntryDraft("x", "", "", ""), PasswordPolicy.DEFAULT));
            UUID any = expected.keySet().iterator().next();
            assertThrows(VaultReadOnlyException.class, () -> vault.delete(any));
            assertThrows(VaultReadOnlyException.class, () -> vault.rotate(any, PasswordPolicy.DEFAULT));
            try (Secret master = master(); Secret next = Secret.fromPassphrase("another long passphrase".toCharArray())) {
                assertThrows(VaultReadOnlyException.class, () -> vault.setMaster(new ReEntry.Master(master, null), next, null));
            }
        }
        assertEquals(before, NewerFormats.sha256(file()), "byte-identical");
        assertEquals(List.of(), backups(dir.resolve("backups")), "no backup either");
    }

    @ParameterizedTest
    @ValueSource(strings = {"backups", ".trash"})
    void copiesUnderBackupsAndTrashAreNeverUpdated(String folder) throws Exception {
        Path copy = dir.resolve(folder).resolve("vault-20261206T100000Z.db");
        Map<UUID, List<String>> expected = format5(copy, null);
        String before = NewerFormats.sha256(copy);
        try (SqliteVault vault = open(copy, true); Secret master = master()) {
            assertEquals(ReadOnly.Reason.BACKUP_COPY, vault.readOnly().orElseThrow().reason());
            vault.unlockVault(master);
            assertEquals(expected, passwords(vault));
            assertEquals(5, vault.format());
            assertThrows(VaultReadOnlyException.class, () -> vault.add(new EntryDraft("x", "", "", ""), PasswordPolicy.DEFAULT));
        }
        assertEquals(before, NewerFormats.sha256(copy));
        assertEquals(List.of(), backups(dir.resolve(folder).resolve("backups")));
    }

    @Test
    void aReadOnlyFileOrFolderIsNeverWritten() throws Exception {
        assumeTrue(file().getFileSystem().supportedFileAttributeViews().contains("posix"), "POSIX permissions");
        Path folder = dir.resolve("stick");
        Path vaultFile = folder.resolve("vault.db");
        Map<UUID, List<String>> expected = format5(vaultFile, null);
        String before = NewerFormats.sha256(vaultFile);
        Files.setPosixFilePermissions(folder, PosixFilePermissions.fromString("r-x------"));
        try {
            assumeTrue(!Files.isWritable(folder), "not running as root");
            try (SqliteVault vault = open(vaultFile, true); Secret master = master()) {
                assertEquals(ReadOnly.Reason.NOT_WRITABLE, vault.readOnly().orElseThrow().reason());
                vault.unlockVault(master);
                assertEquals(expected, passwords(vault));
                assertThrows(VaultReadOnlyException.class, () -> vault.add(new EntryDraft("x", "", "", ""), PasswordPolicy.DEFAULT));
            }
            assertEquals(Set.of("vault.db"), names(folder), "no lock file, no journal, no backup folder");
        } finally {
            Files.setPosixFilePermissions(folder, PosixFilePermissions.fromString("rwx------"));
        }
        assertEquals(before, NewerFormats.sha256(vaultFile));

        Files.setPosixFilePermissions(vaultFile, PosixFilePermissions.fromString("r--------"));
        try (SqliteVault vault = open(vaultFile, true); Secret master = master()) {
            assertEquals(ReadOnly.Reason.NOT_WRITABLE, vault.readOnly().orElseThrow().reason());
            vault.unlockVault(master);
            assertEquals(expected, passwords(vault));
        } finally {
            Files.setPosixFilePermissions(vaultFile, PosixFilePermissions.fromString("rw-------"));
        }
        assertEquals(before, NewerFormats.sha256(vaultFile));
    }

    private static Set<String> names(Path folder) throws Exception {
        try (Stream<Path> files = Files.list(folder)) {
            return Set.copyOf(files.map(f -> f.getFileName().toString()).toList());
        }
    }

    // ------------------------------------------------------------------ failures: read-only in format 5, retried

    @Test
    void aBackupThatCannotBeWrittenLeavesTheVaultReadOnlyAndTheNextUnlockRetries() throws Exception {
        Map<UUID, List<String>> expected = format5(file(), null);
        String before = NewerFormats.sha256(file());
        byte[] manifestBefore = column(file(), "SELECT manifest_record FROM vault");
        Files.writeString(dir.resolve("backups"), "a file where the backup folder should be (or a full disk)");
        try (SqliteVault vault = open(file(), true); Secret master = master()) {
            vault.unlockVault(master);
            ReadOnly readOnly = vault.readOnly().orElseThrow();
            assertEquals(ReadOnly.Reason.UPDATE_FAILED, readOnly.reason());
            assertTrue(readOnly.mayUpdate());
            assertTrue(readOnly.message().contains("Nothing was changed; the next unlock tries again."), readOnly.message());
            assertEquals(expected, passwords(vault), "readable");
            assertEquals(5, vault.format());

            // "save the backup to another folder": the user's choice, then the update runs
            Path chosen = dir.resolve("elsewhere");
            try (Secret wrong = Secret.fromPassphrase("not the master".toCharArray())) {
                assertThrows(WrongMasterException.class, () -> vault.updateFormat(wrong, null, chosen));
            }
            assertEquals(VaultService.State.UNLOCKED, vault.state(), "a typo changes nothing");
            vault.updateFormat(master, null, chosen);
            assertEquals(7, vault.format());
            assertTrue(vault.readOnly().isEmpty());
            assertEquals(chosen, vault.formatUpdate().orElseThrow().backup().getParent());
            assertArrayEquals(manifestBefore, column(vault.formatUpdate().orElseThrow().backup(),
                    "SELECT manifest_record FROM vault"));
            assertEquals(vault.formatUpdate().orElseThrow().backup().toString(),
                    vault.stateForTest().preUpdateBackups().getFirst().file(), "the location is recorded in the state");
            assertEquals(expected, passwords(vault));
        }
    }

    @Test
    void aBackupThatFailsItsVerificationIsDeletedAndNothingIsUpdated() throws Exception {
        format5(file(), null);
        String before = NewerFormats.sha256(file());
        PreUpdateBackup.afterCopyForTest = copy -> {
            try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + copy);
                 Statement statement = connection.createStatement()) {
                statement.executeUpdate("UPDATE entries SET record = X'00'"); // the copy differs from the vault
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        };
        try (SqliteVault vault = open(file(), true); Secret master = master()) {
            vault.unlockVault(master);
            assertEquals(ReadOnly.Reason.UPDATE_FAILED, vault.readOnly().orElseThrow().reason());
        }
        assertEquals(before, NewerFormats.sha256(file()));
        assertEquals(List.of(), backups(dir.resolve("backups")), "the failed copy is deleted");
        PreUpdateBackup.afterCopyForTest = null;
        try (SqliteVault vault = open(file(), true); Secret master = master()) {
            vault.unlockVault(master);
            assertEquals(7, vault.format(), "the next unlock updates it");
        }
    }

    @Test
    void anIdenticalBackupIsReusedAndAnotherFileOfTheSameNameIsLeftAlone() throws Exception {
        format5(file(), null);
        Path original = Files.copy(file(), dir.resolve("original.db.copy"));
        Path backup;
        try (SqliteVault vault = open(file(), true); Secret master = master()) {
            vault.unlockVault(master);
            backup = vault.formatUpdate().orElseThrow().backup();
        }
        Instant written = Files.getLastModifiedTime(backup).toInstant();
        String backupHash = NewerFormats.sha256(backup);

        // the same format 5 vault again (a sync brought the old copy back): its backup is reused, nothing written
        Files.copy(original, file(), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        try (SqliteVault vault = open(file(), true); Secret master = master()) {
            vault.unlockVault(master);
            assertEquals(backup, vault.formatUpdate().orElseThrow().backup());
        }
        assertEquals(List.of(backup), backups(dir.resolve("backups")));
        assertEquals(written, Files.getLastModifiedTime(backup).toInstant());
        assertEquals(backupHash, NewerFormats.sha256(backup));

        // a broken file of that name: never used, never touched; the backup gets another name
        Files.copy(original, file(), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        Files.write(backup, new byte[] {1, 2, 3});
        try (SqliteVault vault = open(file(), true); Secret master = master()) {
            vault.unlockVault(master);
            Path second = vault.formatUpdate().orElseThrow().backup();
            assertEquals(backup.getFileName().toString().replace(".db", "-2.db"), second.getFileName().toString());
        }
        assertArrayEquals(new byte[] {1, 2, 3}, Files.readAllBytes(backup));

        // a different vault with a backup of the same generation: its own file (the digest differs)
        Path other = dir.resolve("other").resolve("vault.db");
        format5(other, null);
        try (SqliteVault vault = open(other, true); Secret master = master()) {
            vault.unlockVault(master);
            assertNotEquals(backup.getFileName(), vault.formatUpdate().orElseThrow().backup().getFileName());
        }
    }

    @ParameterizedTest
    @ValueSource(ints = {5, 6, 7})
    void aCrashInsideATransactionLeavesAValidOlderFileThatTheNextUnlockUpdates(int failing) throws Exception {
        // format 4: three transactions (re-key to 5, then 5 to 6, then 6 to 7); a crash in any leaves a valid file
        Map<UUID, List<String>> expected = format5(file(), null);
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file());
             Statement statement = connection.createStatement()) {
            statement.executeUpdate("PRAGMA user_version = 4");
        }
        try (SqliteVault vault = open(file(), true); Secret master = master()) {
            vault.beforeMigrationCommitForTest(format -> {
                if (format == failing) {
                    throw new VaultStorageException("simulated crash in the transaction to format " + format);
                }
            });
            vault.unlockVault(master);
            assertEquals(ReadOnly.Reason.UPDATE_FAILED, vault.readOnly().orElseThrow().reason());
            assertEquals(expected, passwords(vault));
        }
        assertEquals(failing == 5 ? 4 : failing - 1, NewerFormats.format(file()));
        new VaultRepository(file()).requireIntact(failing == 5 ? 4 : failing - 1);
        assertFalse(Files.exists(dir.resolve("vault.db-journal")), "rolled back");
        try (SqliteVault vault = open(file(), true); Secret master = master()) {
            vault.unlockVault(master);
            assertEquals(7, vault.format());
            assertEquals(expected, passwords(vault));
        }
        // one backup before all transactions; after a crash in a later one, the retry backs up the file it left
        assertEquals(failing == 5 ? 1 : 2, backups(dir.resolve("backups")).size());
    }

    @Test
    void aHotJournalIsRolledBackBeforeTheBackup() throws Exception {
        Path source = dir.resolve("source").resolve("vault.db");
        Map<UUID, List<String>> expected = format5(source, null);
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + source);
             Statement statement = connection.createStatement()) {
            statement.execute("PRAGMA cache_size = 1"); // changed pages go to the file before the commit
            statement.execute("BEGIN IMMEDIATE");
            statement.executeUpdate("UPDATE entries SET record = randomblob(4000)");
            statement.executeUpdate("UPDATE secrets SET record = randomblob(4000)");
            Files.copy(source, file());
            Files.copy(source.resolveSibling("vault.db-journal"), dir.resolve("vault.db-journal"));
            statement.execute("ROLLBACK");
        }
        assertTrue(VaultDirectory.isHotJournal(dir.resolve("vault.db-journal")), "the test needs a hot journal");
        try (SqliteVault vault = open(file(), true); Secret master = master()) {
            vault.unlockVault(master);
            assertEquals(7, vault.format());
            assertEquals(expected, passwords(vault));
            Path backup = vault.formatUpdate().orElseThrow().backup();
            new VaultRepository(backup).requireIntact(5);
            assertFalse(VaultDirectory.isHotJournal(dir.resolve("vault.db-journal")), "settled before the backup");
        }
    }

    // ------------------------------------------------------------------ rules for later format changes (15.7)

    @Test
    void aSlotOfAKindThisVersionDoesNotKnowOpensTheVaultReadOnlyAndIsKept() throws Exception {
        Slot newer;
        try (SqliteVault vault = new SqliteVault(file(), kdf, RANDOM); Secret master = master()) {
            TestVaults.create(vault, master);
            vault.add(new EntryDraft("a.example", "", "", ""), PasswordPolicy.DEFAULT);
            newer = vault.addRawSlotForTest(Format6VectorsTest.bytes("a slot of kind 9", 16), 9, new byte[] {1, 2, 3},
                    Format6VectorsTest.bytes("its wrap", 160)); // as a later version would write it
        }
        String before = NewerFormats.sha256(file());
        try (SqliteVault vault = open(file(), true); Secret master = master()) {
            assertEquals(ReadOnly.Reason.NEWER_SLOT, vault.readOnly().orElseThrow().reason(), "known before the unlock");
            assertEquals(1, vault.slots().unknown());
            vault.unlockVault(master); // the manifest covers the unknown slot too
            assertEquals(1, vault.entries().size());
            assertTrue(vault.slotsForTest().contains(newer), "kept byte for byte");
            assertThrows(VaultReadOnlyException.class, () -> vault.add(new EntryDraft("x", "", "", ""), PasswordPolicy.DEFAULT));
            try (Secret next = Secret.fromPassphrase("another long passphrase".toCharArray())) {
                assertThrows(VaultReadOnlyException.class, () -> vault.setMaster(new ReEntry.Master(master, null), next, null));
            }
        }
        assertEquals(before, NewerFormats.sha256(file()));
    }

    @Test
    void keysOfTheStateRecordThisVersionDoesNotKnowAreKept() throws Exception {
        try (SqliteVault vault = new SqliteVault(file(), kdf, RANDOM); Secret master = master()) {
            TestVaults.create(vault, master);
            // a later version of format 6 wrote a key this version does not know
            vault.rewriteStateForTest(VaultState.parse(("{\"zFuture\":{\"list\":[1,2.5,\"x\"]},\"recoveryCode\":"
                    + "{\"requiredSince\":\"2026-12-06T10:00:00Z\"}}").getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        }
        try (SqliteVault vault = new SqliteVault(file(), kdf, RANDOM); Secret master = master()) {
            vault.unlockVault(master);
            VaultState state = vault.stateForTest();
            assertEquals(Set.of("zFuture"), state.unknownKeys());
            // this version rewrites the record for its own reasons: the unknown key stays as it was
            vault.rewriteStateForTest(state.recoveryCodeDue(Instant.parse("2027-01-01T00:00:00Z")));
        }
        try (SqliteVault vault = new SqliteVault(file(), kdf, RANDOM); Secret master = master()) {
            vault.unlockVault(master);
            assertEquals("{\"list\":[1,2.5,\"x\"]}", new String(vault.stateForTest().get("zFuture").canonical(),
                    java.nio.charset.StandardCharsets.UTF_8));
            assertEquals(Instant.parse("2027-01-01T00:00:00Z"), vault.stateForTest().recoveryCodeRequiredSince().orElseThrow());
        }
    }

    private static boolean contains(byte[] haystack, byte[] needle) {
        outer:
        for (int i = 0; i + needle.length <= haystack.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return true;
        }
        return false;
    }
}
