package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.Password;
import app.hatchlock.password.PasswordPolicy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HexFormat;
import java.security.MessageDigest;
import java.nio.file.attribute.FileTime;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

/** {@code hatch vaults restore} and the list of possible sync conflict copies (VaultDirectory). */
class RestoreAndConflictCopiesTest {

    private static final SecureRandom RANDOM = new SecureRandom();

    @TempDir
    Path dir;

    private static Secret master() {
        return Secret.fromPassphrase("a long master passphrase".toCharArray());
    }

    /** A vault with one entry; returns its password. */
    private String createVault(Path file) {
        try (SqliteVault vault = SqliteVault.open(file, new FastTestKdf(), RANDOM)) {
            TestVaults.create(vault, master());
            UUID id = vault.add(new EntryDraft("github.com", "", "octo", ""), PasswordPolicy.DEFAULT).id();
            try (Password password = vault.password(id)) {
                return new String(password.characters());
            }
        }
    }

    private static String onlyPassword(Path file) throws Exception {
        try (SqliteVault vault = SqliteVault.open(file, new FastTestKdf(), RANDOM)) {
            vault.unlockVault(master());
            List<Entry> entries = vault.entries();
            assertEquals(1, entries.size());
            try (Password password = vault.password(entries.getFirst().id())) {
                return new String(password.characters());
            }
        }
    }

    @Test
    void aBackupIsTakenInAsACopyUnderANewName() throws Exception {
        VaultDirectory directory = new VaultDirectory(dir.resolve("vaults"));
        Path backup = dir.resolve("elsewhere").resolve("vault-20261201T101500Z.db");
        // a file under a backup's name is a copy (read-only): the vault is made under a vault name first
        String password = createVault(dir.resolve("made").resolve("vault.db"));
        java.nio.file.Files.createDirectories(backup.getParent());
        java.nio.file.Files.copy(dir.resolve("made").resolve("vault.db"), backup);
        String before = NewerFormats.sha256(backup);

        Path restored = directory.restore(backup, "restored");
        assertEquals(directory.fileOf("restored"), restored);
        assertEquals(List.of("restored"), directory.names());
        assertEquals(password, onlyPassword(restored), "every password as in the backup");
        assertEquals(before, NewerFormats.sha256(backup), "the backup itself is not changed");
        if (dir.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(restored)));
        }
        try (var files = Files.list(directory.path())) {
            assertTrue(files.noneMatch(f -> f.getFileName().toString().endsWith(".tmp")), "no temporary file left");
        }
    }

    @Test
    void anExistingOrBusyNameIsNeverOverwritten() throws Exception {
        VaultDirectory directory = new VaultDirectory(dir);
        Path backup = dir.resolve("backups").resolve("copy.db");
        createVault(dir.resolve("elsewhere").resolve("copy.db")); // a vault in backups/ opens read-only: made elsewhere
        java.nio.file.Files.createDirectories(backup.getParent());
        java.nio.file.Files.copy(dir.resolve("elsewhere").resolve("copy.db"), backup);
        String existing = createVault(directory.fileOf("vault"));
        assertThrows(VaultExistsException.class, () -> directory.restore(backup, "vault"));
        assertEquals(existing, onlyPassword(directory.fileOf("vault")));
        try (VaultLock held = VaultLock.acquire(directory.fileOf("busy"))) {
            assertNotNull(held);
            assertThrows(VaultInUseException.class, () -> directory.restore(backup, "busy"));
        }
        assertFalse(directory.exists("busy"));
        assertThrows(IllegalArgumentException.class, () -> directory.restore(backup, "Bad Name"));
    }

    @Test
    void onlyReadableVaultsOfAKnownFormatAreRestored() throws Exception {
        VaultDirectory directory = new VaultDirectory(dir);
        Path text = Files.writeString(dir.resolve("text.db"), "this is not a database at all, just some text in a file");
        assertThrows(IllegalArgumentException.class, () -> directory.restore(text, "x"));
        assertThrows(IllegalArgumentException.class, () -> directory.restore(dir.resolve("missing.db"), "x"));
        Path newer = NewerFormats.copy(8, dir.resolve("newer.db"));
        String before = NewerFormats.sha256(newer);
        assertEquals(8, assertThrows(VaultTooNewException.class, () -> directory.restore(newer, "x")).format());
        assertEquals(before, NewerFormats.sha256(newer));
        Path otherDatabase = dir.resolve("other.db");
        try (var connection = java.sql.DriverManager.getConnection("jdbc:sqlite:" + otherDatabase);
             var statement = connection.createStatement()) {
            statement.execute("CREATE TABLE notes (text TEXT)");
        }
        assertThrows(IllegalArgumentException.class, () -> directory.restore(otherDatabase, "x"), "user_version 0");
        assertFalse(directory.exists("x"));
    }

    /** A crafted file with a trigger or a view (SQL that would run on a later write) is refused. */
    @Test
    void aVaultWithATriggerOrViewIsNotRestored() throws Exception {
        VaultDirectory directory = new VaultDirectory(dir.resolve("vaults"));
        for (String extra : List.of(
                "CREATE TRIGGER t AFTER UPDATE ON vault BEGIN DELETE FROM entries; END",
                "CREATE VIEW v AS SELECT * FROM entries",
                "CREATE TABLE extra (x TEXT)",
                "CREATE INDEX i ON entries (record)")) {
            Path crafted = dir.resolve("crafted-" + Math.abs(extra.hashCode()) + ".db");
            createVault(crafted);
            try (var connection = java.sql.DriverManager.getConnection("jdbc:sqlite:" + crafted);
                 var statement = connection.createStatement()) {
                statement.execute(extra);
            }
            IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                    () -> directory.restore(crafted, "crafted"), extra);
            assertTrue(refused.getMessage().contains("that no vault has"), refused.getMessage());
            assertFalse(directory.exists("crafted"), extra);
        }
    }

    /** A vault created under the name while the copy was checked is never replaced. */
    @Test
    void aNameTakenAtTheLastMomentIsNotOverwritten() throws Exception {
        VaultDirectory directory = new VaultDirectory(dir.resolve("vaults"));
        Path backup = dir.resolve("backup.db");
        createVault(backup);
        Path target = directory.fileOf("late");
        assertThrows(VaultExistsException.class, () -> directory.restore(backup, "late",
                () -> {
                    try {
                        Files.writeString(target, "created by someone else meanwhile");
                    } catch (java.io.IOException e) {
                        throw new java.io.UncheckedIOException(e);
                    }
                }));
        assertEquals("created by someone else meanwhile", Files.readString(target));
        try (var files = Files.list(directory.path())) {
            assertTrue(files.noneMatch(f -> f.getFileName().toString().endsWith(".tmp")), "the copy is removed");
        }
    }

    @Test
    void aSourceWithAnUnfinishedTransactionIsNotTouched() throws Exception {
        VaultDirectory directory = new VaultDirectory(dir.resolve("vaults"));
        Path backup = dir.resolve("copy (1).db");
        createVault(backup);
        Path journal = Files.write(dir.resolve("copy (1).db-journal"), new byte[] {1, 2, 3, 4});
        String before = NewerFormats.sha256(backup);
        IllegalArgumentException refused = assertThrows(IllegalArgumentException.class, () -> directory.restore(backup, "x"));
        assertTrue(refused.getMessage().contains("Copy it together with its -journal file"), refused.getMessage());
        assertEquals(before, NewerFormats.sha256(backup));
        assertTrue(Files.exists(journal));
    }

    @Test
    void otherDbFilesAreListedAsPossibleConflictCopiesAndNeverTouched() throws Exception {
        VaultDirectory directory = new VaultDirectory(dir);
        createVault(directory.fileOf("vault"));
        createVault(directory.fileOf("vault-work"));
        Path dropbox = Files.copy(directory.fileOf("vault"), dir.resolve("vault (conflicted copy 2026-12-24).db"));
        Path icloud = Files.copy(directory.fileOf("vault"), dir.resolve("vault 2.db"));
        Path syncthing = Files.copy(directory.fileOf("vault-work"),
                dir.resolve("vault-work.sync-conflict-20261224-101500-ABCDEFG.db"));
        Path onedrive = Files.copy(directory.fileOf("vault"), dir.resolve("vault-LAPTOP-7.db"));
        Path unrelated = Files.writeString(dir.resolve("Notes.db"), "x");
        Files.writeString(dir.resolve(".hidden.db"), "x");
        Files.writeString(dir.resolve("vault.db-journal"), "");
        Files.createDirectories(dir.resolve("folder (1).db"));
        String before = NewerFormats.sha256(dropbox);

        List<VaultDirectory.ConflictCopy> copies = directory.conflictCopies();
        assertEquals(List.of(new VaultDirectory.ConflictCopy(unrelated, null),
                new VaultDirectory.ConflictCopy(dropbox, "vault"),
                new VaultDirectory.ConflictCopy(icloud, "vault"),
                new VaultDirectory.ConflictCopy(onedrive, "vault"),
                new VaultDirectory.ConflictCopy(syncthing, "vault-work")), copies);
        assertEquals(List.of("vault", "vault-work"), directory.names(), "never listed as vaults");
        assertEquals(before, NewerFormats.sha256(dropbox));

        Path restored = directory.restore(dropbox, VaultDirectory.suggestedName(dropbox).orElseThrow());
        assertEquals("vault-conflicted-copy-2026-12-24.db", restored.getFileName().toString());
        assertTrue(Files.exists(dropbox), "restoring copies; the user deletes the conflict copy");
    }

    @Test
    void suggestedNamesAreValidVaultNames() {
        assertEquals(Optional.of("vault-conflicted-copy-2026-12-24"),
                VaultDirectory.suggestedName(Path.of("vault (conflicted copy 2026-12-24).db")));
        assertEquals(Optional.of("vault-2"), VaultDirectory.suggestedName(Path.of("vault 2.db")));
        assertEquals(Optional.of("vault"), VaultDirectory.suggestedName(Path.of("vault-20261201T101500Z.db")), "a backup's time is dropped");
        assertEquals(Optional.of("work"), VaultDirectory.suggestedName(Path.of("(work).db")));
        assertEquals(40, VaultDirectory.suggestedName(Path.of("a".repeat(60) + ".db")).orElseThrow().length());
        assertEquals(Optional.empty(), VaultDirectory.suggestedName(Path.of("äöü.db")));
        assertEquals(Optional.empty(), VaultDirectory.suggestedName(Path.of("--.db")));
    }

    @Test
    void aConflictCopyIsMovedToTheTrashOnlyWhileNobodyHasItOpen() throws Exception {
        VaultDirectory directory = new VaultDirectory(dir);
        Path copy = Files.writeString(dir.resolve("vault (conflicted copy 2026-12-24).db"), "x");
        try (VaultLock open = VaultLock.acquire(copy)) {
            assertThrows(VaultInUseException.class, () -> directory.trashConflictCopy(copy, hash(copy)));
        }
        assertTrue(Files.exists(copy));
        assertFalse(Files.exists(directory.trashFolder()));

        Path trashed = directory.trashConflictCopy(copy, hash(copy));
        assertEquals(directory.trashFolder().resolve(copy.getFileName()), trashed);
        assertFalse(Files.exists(copy));
        assertFalse(VaultLock.isHeld(copy), "the lock is released");
    }

    @Test
    void aConflictCopyWithAnUnfinishedTransactionStays() throws Exception {
        VaultDirectory directory = new VaultDirectory(dir);
        Path copy = Files.writeString(dir.resolve("vault 2.db"), "x");
        Path journal = Files.writeString(dir.resolve("vault 2.db-journal"), "hot");
        assertThrows(CopyUnfinishedException.class, () -> directory.trashConflictCopy(copy, hash(copy)));
        assertTrue(Files.exists(copy));
        assertFalse(VaultLock.isHeld(copy), "the lock is released");
        Files.write(journal, new byte[512]); // zeroed: finished
        assertTrue(Files.exists(directory.trashConflictCopy(copy, hash(copy))));
    }

    /**
     * {@code Work.db} is the vault {@code work} where the file system ignores case; elsewhere a hard link gives one file
     * both names.
     */
    @Test
    void aCopyThatIsAVaultUnderAnotherSpellingNeedsThatVaultsLock() throws Exception {
        VaultDirectory directory = new VaultDirectory(dir);
        Path copy = Files.writeString(dir.resolve("Work.db"), "x");
        Path vault = dir.resolve("work.db");
        if (!Files.exists(vault)) {
            Files.createLink(vault, copy);
        }
        try (VaultLock open = VaultLock.acquire(vault)) {
            assertThrows(VaultInUseException.class, () -> directory.trashConflictCopy(copy, hash(copy)));
            assertTrue(VaultLock.isHeld(copy), "one lock for both spellings");
        }
        Path journal = Files.writeString(dir.resolve("work.db-journal"), "hot");
        assertThrows(UnfinishedTransactionException.class, () -> directory.trashConflictCopy(copy, hash(copy)));
        Files.delete(journal);
        assertTrue(Files.exists(copy));
        assertTrue(Files.exists(directory.trashConflictCopy(copy, hash(copy))));
    }

    @Test
    void theExtensionIsLeftOutInAnyCase() {
        assertEquals("Work", VaultDirectory.stemOf(Path.of("Work.DB")));
        assertEquals("vault 2", VaultDirectory.stemOf(Path.of("vault 2.db")));
        assertEquals("notes.txt", VaultDirectory.stemOf(Path.of("notes.txt")));
    }

    @Test
    void aCopyThatIsAVaultUnderAnyOtherNameNeedsThatVaultsLock() throws Exception {
        VaultDirectory directory = new VaultDirectory(dir);
        Path copy = Files.writeString(dir.resolve("vault 2.db"), "x");
        try (VaultLock open = VaultLock.acquire(Files.createLink(dir.resolve("job.db"), copy))) {
            assertThrows(VaultInUseException.class, () -> directory.trashConflictCopy(copy, hash(copy)));
        }
        assertTrue(Files.exists(directory.trashConflictCopy(copy, hash(copy))));
    }

    @Test
    void aDifferentFileOfTheSameNameInOtherCaseIsNoObstacle() throws Exception {
        VaultDirectory directory = new VaultDirectory(dir);
        Path copy = Files.writeString(dir.resolve("Work.db"), "x");
        assumeFalse(Files.exists(dir.resolve("work.db")), "the file system ignores case");
        Path vault = Files.writeString(dir.resolve("work.db"), "y");
        try (VaultLock open = VaultLock.acquire(vault)) {
            assertTrue(Files.exists(directory.trashConflictCopy(copy, hash(copy))));
        }
        assertEquals("y", Files.readString(vault));
    }

    private static String hash(Path file) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(file)));
    }

    @Test
    void aFileThatIsNotTheMergedOneStays() throws Exception {
        VaultDirectory directory = new VaultDirectory(dir);
        Path copy = Files.writeString(dir.resolve("vault 2.db"), "merged");
        String merged = hash(copy);
        Files.writeString(copy, "MERGED"); // the same size
        assertThrows(CopyChangedException.class, () -> directory.trashConflictCopy(copy, merged));
        assertEquals("MERGED", Files.readString(copy));
        assertFalse(Files.exists(directory.trashFolder()));
        assertFalse(VaultLock.isHeld(copy), "the lock is released");
    }

    @Test
    void aReplacedFileWithAJournalIsCalledChanged() throws Exception {
        VaultDirectory directory = new VaultDirectory(dir);
        Path copy = Files.writeString(dir.resolve("vault 2.db"), "merged");
        String merged = hash(copy);
        Files.writeString(copy, "MERGED");
        Files.writeString(dir.resolve("vault 2.db-journal"), "hot");
        assertThrows(CopyChangedException.class, () -> directory.trashConflictCopy(copy, merged));
    }

    @Test
    void aNewTimeStampAloneDoesNotKeepTheCopy() throws Exception {
        VaultDirectory directory = new VaultDirectory(dir);
        Path copy = Files.writeString(dir.resolve("vault 2.db"), "merged");
        String merged = hash(copy);
        Files.setLastModifiedTime(copy, FileTime.fromMillis(1_000_000));
        assertTrue(Files.exists(directory.trashConflictCopy(copy, merged)));
    }

    @Test
    void aFileReplacedWhileItIsReadStays() throws Exception {
        VaultDirectory directory = new VaultDirectory(dir);
        Path copy = Files.writeString(dir.resolve("vault 2.db"), "merged");
        String merged = hash(copy);
        Path next = Files.writeString(dir.resolve("next"), "MERGED"); // the same size: file key and time tell
        Files.setLastModifiedTime(next, FileTime.fromMillis(1_000_000));
        assertThrows(CopyChangedException.class, () -> directory.trashConflictCopy(copy, merged,
                () -> Files.move(next, copy, StandardCopyOption.REPLACE_EXISTING)));
        assertEquals("MERGED", Files.readString(copy));
        assertFalse(Files.exists(directory.trashFolder()));
    }

    @Test
    void aFileTooLargeToHaveBeenMergedStaysUnread() throws Exception {
        VaultDirectory directory = new VaultDirectory(dir);
        Path copy = dir.resolve("vault 2.db");
        try (var sparse = new java.io.RandomAccessFile(copy.toFile(), "rw")) {
            sparse.setLength(SqliteVault.MAX_MERGE_FILE + 1);
        }
        assertThrows(CopyChangedException.class, () -> directory.trashConflictCopy(copy, "0".repeat(64)));
        assertTrue(Files.exists(copy));
    }
}
