package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.message.Code;
import app.hatchlock.message.RefusedException;
import app.hatchlock.password.PasswordPolicy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code ext.sync} written by every edit, and the manual merge of a conflict copy (concept folder-sync 4.1, 8.4,
 * phase 1): every version of every entry is kept, a second merge of the same copy writes nothing, and a crafted
 * copy is refused with the vault left byte for byte as it was.
 */
class MergeCopyTest {

    private static final SecureRandom RANDOM = new SecureRandom();

    @TempDir
    Path dir;

    private static Secret master() {
        return Secret.fromPassphrase("a long master passphrase".toCharArray());
    }

    private static EntryDraft draft(String site, String notes) {
        return new EntryDraft(site, "", "user", notes);
    }

    private static SqliteVault openUnlocked(Path file) throws Exception {
        SqliteVault vault = SqliteVault.open(file, new FastTestKdf(), RANDOM);
        vault.unlockVault(master());
        return vault;
    }

    /** Opens a vault as a version without sync would write it (no device id: no {@code ext.sync}). */
    private static SqliteVault openWithoutSync(Path file) throws Exception {
        SqliteVault vault = new SqliteVault(file, new FastTestKdf(), RANDOM);
        vault.unlockVault(master());
        return vault;
    }

    private static void with(Path file, VaultAction action) throws Exception {
        try (SqliteVault vault = openUnlocked(file)) {
            action.run(vault);
        }
    }

    @FunctionalInterface
    private interface VaultAction {
        void run(SqliteVault vault) throws Exception;
    }

    private Path newVault(Consumer<SqliteVault> fill) {
        Path file = dir.resolve("vault.db");
        try (SqliteVault vault = SqliteVault.open(file, new FastTestKdf(), RANDOM)) {
            TestVaults.create(vault, master());
            fill.accept(vault);
        }
        return file;
    }

    private Path copyOf(Path live) throws Exception {
        Path copy = live.resolveSibling("vault (conflicted copy 2026-12-24).db");
        Files.copy(live, copy);
        return copy;
    }

    private static UUID idOf(SqliteVault vault, String site) {
        return vault.entries().stream().filter(e -> e.draft().site().equals(site)).findFirst().orElseThrow().id();
    }

    private static void later() throws InterruptedException {
        Thread.sleep(3); // a later updated instant
    }

    // ------------------------------------------------------------------ ext.sync on every edit

    @Test
    void everyEditAndPurgeCountsItselfUnderTheDeviceIdOfThisVault() throws Exception {
        Path file = newVault(v -> v.add(draft("a.example", "one"), PasswordPolicy.DEFAULT));
        String device;
        try (SqliteVault vault = openUnlocked(file)) {
            UUID id = idOf(vault, "a.example");
            assertFalse(vault.extForTest(id).contains("\"sync\""), "a new entry has no vector: the merge makes it empty");
            vault.update(id, draft("a.example", "two"));
            String ext = vault.extForTest(id);
            java.util.regex.Matcher m = java.util.regex.Pattern.compile(
                    "\"sync\":\\{\"vv\":\\{\"([0-9a-f]{8})\":1},\"base\":\\[\"[0-9a-f]{16}\"],\"rev\":2}").matcher(ext);
            assertTrue(m.find(), ext);
            device = m.group(1);
            vault.update(id, draft("a.example", "three"));
            assertTrue(vault.extForTest(id).contains("{\"" + device + "\":2}"), vault.extForTest(id));
            assertTrue(vault.extForTest(id).contains("\"rev\":3"));
            vault.moveToTrash(id);
            vault.delete(id);
            String tombstone = vault.extForTest(id);
            assertTrue(tombstone.contains("{\"" + device + "\":4}") && tombstone.contains("\"rev\":5"), tombstone);
        }
        try (SqliteVault vault = openUnlocked(file)) {
            UUID id = vault.add(draft("b.example", "x"), PasswordPolicy.DEFAULT).id();
            vault.update(id, draft("b.example", "y"));
            assertTrue(vault.extForTest(id).contains("{\"" + device + "\":1}"), "the same id after the next unlock");
        }
    }

    /** A vault put back from a backup takes a new device id: its counters may have been used (concept 3.3). */
    @Test
    void aVaultThatWentBackTakesANewDeviceId() throws Exception {
        Path file = newVault(v -> v.add(draft("a.example", "one"), PasswordPolicy.DEFAULT));
        Path backup = dir.resolve("backup.bin");
        Files.copy(file, backup);
        String first;
        try (SqliteVault vault = openUnlocked(file)) {
            UUID id = idOf(vault, "a.example");
            vault.update(id, draft("a.example", "two"));
            vault.update(id, draft("a.example", "three"));
            first = deviceOf(vault.extForTest(id));
        }
        Files.copy(backup, file, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        try (SqliteVault vault = openUnlocked(file)) {
            UUID id = idOf(vault, "a.example");
            vault.update(id, draft("a.example", "two, after the restore"));
            String second = deviceOf(vault.extForTest(id));
            assertFalse(first.equals(second), "no counter of " + first + " is used again");
            vault.update(id, draft("a.example", "and once more"));
            assertEquals(second, deviceOf(vault.extForTest(id)), "a vault that only went forward keeps its id");
        }
    }

    private static String deviceOf(String ext) {
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("\"vv\":\\{\"([0-9a-f]{8})\"").matcher(ext);
        assertTrue(m.find(), ext);
        return m.group(1);
    }

    @Test
    void editsOfAVersionWithoutSyncAreCountedToThisDeviceAtItsNextEdit() throws Exception {
        Path file = newVault(v -> v.add(draft("a.example", "one"), PasswordPolicy.DEFAULT));
        try (SqliteVault old = openWithoutSync(file)) {
            UUID id = idOf(old, "a.example");
            old.update(id, draft("a.example", "two"));
            old.update(id, draft("a.example", "three"));
            assertFalse(old.extForTest(id).contains("\"sync\""));
        }
        try (SqliteVault vault = openUnlocked(file)) {
            UUID id = idOf(vault, "a.example");
            vault.update(id, draft("a.example", "four"));
            String ext = vault.extForTest(id);
            assertTrue(ext.matches(".*\"vv\":\\{\"[0-9a-f]{8}\":1}.*\"rev\":4.*"), ext);
        }
    }

    // ------------------------------------------------------------------ the merge

    @Test
    void aConflictCopyIsMergedWithoutLosingAnyVersionAndASecondMergeWritesNothing() throws Exception {
        Path live = newVault(v -> {
            for (String site : List.of("a.example", "b.example", "c.example", "d.example")) {
                v.add(draft(site, "first"), PasswordPolicy.DEFAULT);
            }
            v.attach(idOf(v, "d.example"), "d.txt", "attached".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        });
        Path copy = copyOf(live);
        // the other computer: edits a, purges b, edits c, adds e
        Map<UUID, String> copyVersions;
        try (SqliteVault other = openUnlocked(copy)) {
            other.update(idOf(other, "a.example"), draft("a.example", "edited on the other computer"));
            UUID b = idOf(other, "b.example");
            other.moveToTrash(b);
            other.delete(b);
            other.update(idOf(other, "c.example"), draft("c.example", "c on the other computer"));
            UUID e = other.add(draft("e.example", "new there"), PasswordPolicy.DEFAULT).id();
            other.attach(e, "e.txt", "new attachment".getBytes(java.nio.charset.StandardCharsets.UTF_8));
            copyVersions = other.logicalEntriesForTest();
        }
        later();
        Map<UUID, String> liveVersions;
        UUID c;
        try (SqliteVault vault = openUnlocked(live)) {
            c = idOf(vault, "c.example");
            vault.update(c, draft("c.example", "c here, later"));
            vault.update(idOf(vault, "d.example"), draft("d.example", "d here"));
            liveVersions = vault.logicalEntriesForTest();
        }
        String copyBefore = NewerFormats.sha256(copy);

        MergeOutcome outcome;
        try (SqliteVault vault = openUnlocked(live)) {
            outcome = vault.mergeCopy(copy);
            assertTrue(outcome.changed());
            assertEquals(1, outcome.added(), "e");
            assertEquals(1, outcome.updated(), "a");
            assertEquals(1, outcome.removed(), "b");
            assertEquals(1, outcome.copies().size(), "c was changed on both");
            assertEquals(0, outcome.heldSlots());
            Map<UUID, String> after = vault.logicalEntriesForTest();
            Set<String> kept = new HashSet<>(after.values());
            Set<String> expected = new HashSet<>();
            expected.add(copyVersions.get(idOf(vault, "a.example")));
            expected.add(liveVersions.get(c));
            expected.add(copyVersions.get(c));
            expected.add(liveVersions.get(idOf(vault, "d.example")));
            expected.add(copyVersions.get(idOf(vault, "e.example")));
            assertEquals(expected, kept, "the latest version of every entry on both sides, nothing else");
            assertEquals("c here, later", vault.details(c).notes(), "the later edit is the entry");
            UUID conflict = outcome.copies().getFirst();
            assertTrue(vault.extForTest(conflict).contains("\"copy\":{\"of\":\"" + c + "\",\"why\":\"edit\"}"));
            assertEquals("c on the other computer", vault.details(conflict).notes());
            assertEquals("new attachment", new String(vault.attachment(idOf(vault, "e.example"),
                    vault.attachments(idOf(vault, "e.example")).getFirst().id()), java.nio.charset.StandardCharsets.UTF_8));
        }
        assertEquals(copyBefore, NewerFormats.sha256(copy), "the copy is not changed");
        String liveAfter = NewerFormats.sha256(live);
        try (SqliteVault vault = openUnlocked(live)) {
            assertFalse(vault.mergeCopy(copy).changed(), "the second merge of the same copy writes nothing");
        }
        assertEquals(liveAfter, NewerFormats.sha256(live), "byte for byte");
        // the merged vault opens and verifies as any vault
        with(live, vault -> assertEquals(5, vault.entries().size()));
    }

    /** Keep this version: the entry becomes it, with the attachments of both; the second version is gone. */
    @Test
    void keepingASecondVersionMovesItsSecretsAndAttachmentsToTheEntry() throws Exception {
        Path live = newVault(v -> {
            UUID id = v.addStored(draft("a.example", "first"), "first password".toCharArray()).id();
            v.attach(id, "both.txt", "in both".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        });
        Path copy = copyOf(live);
        try (SqliteVault other = openUnlocked(copy)) {
            UUID id = idOf(other, "a.example");
            other.setStoredPassword(id, "password there".toCharArray());
            other.attach(id, "there.txt", "only there".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        }
        later();
        try (SqliteVault vault = openUnlocked(live)) {
            vault.update(idOf(vault, "a.example"), draft("a.example", "here, later"));
        }
        try (SqliteVault vault = openUnlocked(live)) {
            UUID conflict = vault.mergeCopy(copy).copies().getFirst();
            UUID main = idOf(vault, "a.example").equals(conflict)
                    ? vault.entries().stream().map(Entry::id).filter(i -> !i.equals(conflict)).findFirst().orElseThrow()
                    : idOf(vault, "a.example");
            assertEquals(List.of("there.txt"), vault.attachments(conflict).stream().map(AttachmentInfo::name).toList(),
                    "the shared attachment stays with the entry");
            EntryDetails kept = vault.keepConflictVersion(conflict);
            assertEquals(main, kept.id());
            assertEquals(1, vault.entries().size());
            assertEquals(null, kept.conflict());
            try (var password = vault.password(main)) {
                assertEquals("password there", new String(password.characters()));
            }
            assertEquals(Set.of("there.txt", "both.txt"), new HashSet<>(vault.attachments(main).stream()
                    .map(AttachmentInfo::name).toList()));
            for (AttachmentInfo a : vault.attachments(main)) {
                assertTrue(vault.attachment(main, a.id()).length > 0, "readable: " + a.name());
            }
            MergeOutcome again = vault.mergeCopy(copy);
            assertTrue(again.copies().isEmpty(), "the deleted second version stays deleted (its tombstone)");
            assertEquals(1, vault.entries().size(), "nothing comes back");
            assertEquals("first", vault.details(main).notes(), "the kept version stays the entry");
            try (var password = vault.password(main)) {
                assertEquals("password there", new String(password.characters()));
            }
            assertThrows(RefusedException.class, () -> vault.keepConflictVersion(main), "not a conflict copy");
        }
        with(live, vault -> assertEquals(1, vault.entries().size())); // and the vault verifies on unlock
    }

    /**
     * The released format 7 fixture (every kind, a read-only entry of a later version, a tombstone, an attachment)
     * and a conflict copy of it, both edited: after the merge, every version that was the latest on either side is
     * an entry. Real Argon2id.
     */
    @Test
    void aConflictCopyOfTheFixtureVaultKeepsEveryVersionOfEveryEntry() throws Exception {
        Path folder = Files.createDirectories(dir.resolve("fixture"));
        Path live = folder.resolve("vault.db");
        Files.copy(Path.of(MergeCopyTest.class.getResource("/fixtures/format7/vault.db").toURI()), live);
        Path copy = copyOf(live);
        List<UUID> logins;
        Map<UUID, String> liveBefore;
        try (SqliteVault vault = fixture(live)) {
            logins = vault.entries().stream().map(Entry::id).filter(id -> vault.details(id).kind().equals("login"))
                    .sorted().toList();
            liveBefore = vault.logicalEntriesForTest();
        }
        assertTrue(logins.size() >= 3, "the fixture has logins to edit");
        UUID both = logins.get(0);
        UUID onlyThere = logins.get(1);
        UUID onlyHere = logins.get(2);
        Map<UUID, String> copyVersions;
        try (SqliteVault other = fixture(copy)) {
            renote(other, both, "edited there");
            renote(other, onlyThere, "only there");
            other.add(draft("new-there.example", "added there"), PasswordPolicy.DEFAULT);
            copyVersions = other.logicalEntriesForTest();
        }
        later();
        Map<UUID, String> liveVersions;
        try (SqliteVault vault = fixture(live)) {
            renote(vault, both, "edited here, later");
            renote(vault, onlyHere, "only here");
            liveVersions = vault.logicalEntriesForTest();
        }
        Set<String> expected = new HashSet<>(liveVersions.values());
        expected.addAll(copyVersions.values());
        expected.remove(liveBefore.get(onlyThere)); // older versions that the other side's edit replaced
        expected.remove(liveBefore.get(onlyHere));
        try (SqliteVault vault = fixture(live)) {
            MergeOutcome outcome = vault.mergeCopy(copy);
            assertEquals(1, outcome.copies().size());
            assertEquals(expected, new HashSet<>(vault.logicalEntriesForTest().values()));
            assertFalse(vault.mergeCopy(copy).changed());
        }
    }

    private static SqliteVault fixture(Path file) throws Exception {
        SqliteVault vault = SqliteVault.open(file, new app.hatchlock.crypto.Argon2idKdf(), RANDOM);
        try (Secret master = Secret.fromPassphrase(Format7FixtureTest.MASTER.toCharArray())) {
            vault.unlockVault(master, null);
        }
        return vault;
    }

    private static void renote(SqliteVault vault, UUID id, String notes) {
        EntryDraft d = vault.entries().stream().filter(e -> e.id().equals(id)).findFirst().orElseThrow().draft();
        vault.update(id, new EntryDraft(d.site(), d.url(), d.username(), notes));
    }

    /** Copies made before this version (no ext.sync): every differing entry becomes a pair, nothing is guessed. */
    @Test
    void aCopyWithoutVectorsKeepsBothVersionsOfEveryDifferingEntry() throws Exception {
        Path live = newVault(v -> {
            v.add(draft("a.example", "same"), PasswordPolicy.DEFAULT);
            v.add(draft("b.example", "first"), PasswordPolicy.DEFAULT);
        });
        Path copy = copyOf(live);
        try (SqliteVault old = openWithoutSync(copy)) {
            old.update(idOf(old, "b.example"), draft("b.example", "changed there"));
        }
        try (SqliteVault old = openWithoutSync(live)) {
            old.update(idOf(old, "b.example"), draft("b.example", "changed here"));
        }
        try (SqliteVault vault = openUnlocked(live)) {
            MergeOutcome outcome = vault.mergeCopy(copy);
            assertEquals(1, outcome.copies().size());
            Set<String> notes = new HashSet<>();
            vault.entries().forEach(e -> notes.add(vault.details(e.id()).notes()));
            assertEquals(Set.of("same", "changed here", "changed there"), notes);
            assertFalse(vault.mergeCopy(copy).changed());
        }
    }

    @Test
    void theCopyIsReadOnlyFromAPrivateCopyAndUnlockMethodsAreNeverTakenOver() throws Exception {
        Path live = newVault(v -> v.add(draft("a.example", "one"), PasswordPolicy.DEFAULT));
        Path copy = copyOf(live);
        try (SqliteVault other = openUnlocked(copy)) {
            other.changeMaster(master(), Secret.fromPassphrase("another long master passphrase".toCharArray()), null);
        }
        try (SqliteVault vault = openUnlocked(live)) {
            MergeOutcome outcome = vault.mergeCopy(copy);
            assertTrue(outcome.heldSlots() > 0, "the other master is held, not applied");
        }
        with(live, vault -> assertEquals(1, vault.entries().size())); // opens with the master it had
        try (var files = Files.list(dir)) {
            assertTrue(files.noneMatch(f -> f.getFileName().toString().endsWith(".tmp")), "no temporary file left");
        }
    }

    // ------------------------------------------------------------------ refusals: nothing is written

    private static void assertRefused(Path live, Path copy, String reason) throws Exception {
        String before = NewerFormats.sha256(live);
        try (SqliteVault vault = openUnlocked(live)) {
            RefusedException e = assertThrows(RefusedException.class, () -> vault.mergeCopy(copy));
            assertEquals(Code.MERGE_REFUSED, e.code());
            assertEquals(reason, e.data().get("problem"), e.getMessage());
        }
        assertEquals(before, NewerFormats.sha256(live), "the vault is byte for byte as it was");
    }

    @Test
    void aCopyWithADamagedChunkIsRefused() throws Exception {
        Path live = newVault(v -> v.add(draft("a.example", "one"), PasswordPolicy.DEFAULT));
        Path copy = copyOf(live);
        try (SqliteVault other = openUnlocked(copy)) {
            other.attach(idOf(other, "a.example"), "a.txt", new byte[40_000]);
        }
        try (var connection = java.sql.DriverManager.getConnection("jdbc:sqlite:" + copy);
             var update = connection.prepareStatement("UPDATE chunks SET record = ? WHERE id = (SELECT MIN(id) FROM chunks)");
             var select = connection.createStatement();
             var rows = select.executeQuery("SELECT record FROM chunks WHERE id = (SELECT MIN(id) FROM chunks)")) {
            assertTrue(rows.next());
            byte[] record = rows.getBytes(1);
            record[record.length - 1] ^= 1; // the manifest covers chunks by id only
            update.setBytes(1, record);
            assertEquals(1, update.executeUpdate());
        }
        assertRefused(live, copy, "damaged");
    }

    @Test
    void aCopyWithASecretIdOfOtherContentIsRefused() throws Exception {
        Path live = newVault(v -> v.addStored(draft("a.example", "one"), "the stored password".toCharArray()));
        Path copy = copyOf(live);
        try (SqliteVault other = openUnlocked(copy)) {
            UUID secret = other.secretIdsForTest(idOf(other, "a.example")).getFirst();
            other.replaceSecretForTest(secret, "another password".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        }
        assertRefused(live, copy, "damaged");
    }

    @Test
    void aMergeOverTheAttachmentLimitIsRefused() throws Exception {
        byte[] mebibyte = new byte[1_048_576];
        Path live = newVault(v -> {
            for (int i = 0; i < 17; i++) {
                v.add(draft("site" + i + ".example", ""), PasswordPolicy.DEFAULT);
            }
        });
        Path copy = copyOf(live);
        try (SqliteVault other = openUnlocked(copy)) {
            for (int i = 0; i < 17; i++) {
                other.attach(idOf(other, "site" + i + ".example"), "there.bin", mebibyte);
            }
        }
        try (SqliteVault vault = openUnlocked(live)) {
            for (int i = 0; i < 17; i++) {
                UUID id = vault.add(draft("here" + i + ".example", ""), PasswordPolicy.DEFAULT).id();
                vault.attach(id, "here.bin", mebibyte);
            }
        }
        assertRefused(live, copy, "attachment-limit"); // 34 MiB in the union
    }

    @Test
    void aCopyUnderAnotherKeyIsRefused() throws Exception {
        Path live = newVault(v -> v.add(draft("a.example", "one"), PasswordPolicy.DEFAULT));
        Path other = dir.resolve("other").resolve("vault.db");
        Files.createDirectories(other.getParent());
        try (SqliteVault vault = SqliteVault.open(other, new FastTestKdf(), RANDOM)) {
            TestVaults.create(vault, master());
        }
        assertRefused(live, other, "other-key");
    }

    @Test
    void theVaultItselfAndNonVaultFilesAreNotMerged() throws Exception {
        Path live = newVault(v -> v.add(draft("a.example", "one"), PasswordPolicy.DEFAULT));
        Path text = Files.writeString(dir.resolve("notes.db"), "not a database, just some text in a file");
        try (SqliteVault vault = openUnlocked(live)) {
            assertThrows(IllegalArgumentException.class, () -> vault.mergeCopy(live));
            assertThrows(IllegalArgumentException.class, () -> vault.mergeCopy(text));
            assertThrows(IllegalArgumentException.class, () -> vault.mergeCopy(dir.resolve("missing.db")));
        }
    }

    @Test
    void aLockedVaultMergesNothing() throws Exception {
        Path live = newVault(v -> v.add(draft("a.example", "one"), PasswordPolicy.DEFAULT));
        Path copy = copyOf(live);
        try (SqliteVault vault = SqliteVault.open(live, new FastTestKdf(), RANDOM)) {
            assertThrows(RuntimeException.class, () -> vault.mergeCopy(copy));
        }
    }
}
