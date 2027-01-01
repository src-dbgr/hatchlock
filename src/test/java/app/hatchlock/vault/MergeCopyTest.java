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

    // ------------------------------------------------------------------ no counter is ever given out twice (3.3)

    /** Every password the vault can show as a current one. */
    private static Set<String> passwords(SqliteVault vault) throws Exception {
        Set<String> out = new HashSet<>();
        for (Entry entry : vault.entries()) {
            try (var password = vault.password(entry.id())) {
                out.add(new String(password.characters()));
            }
        }
        return out;
    }

    /** One stored entry, edited so that two computers (two vault files) have counted edits of it. */
    private Path[] twoComputers() throws Exception {
        Path b = newVault(v -> v.addStored(draft("e.example", "first"), "p0".toCharArray()));
        Path a = Files.createDirectories(dir.resolve("a")).resolve("vault.db");
        with(b, v -> v.setStoredPassword(idOf(v, "e.example"), "p1 by B".toCharArray()));
        Files.copy(b, a);
        with(a, v -> v.setStoredPassword(idOf(v, "e.example"), "p2 by A".toCharArray()));
        Files.copy(a, b, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        with(b, v -> v.setStoredPassword(idOf(v, "e.example"), "p3 by B".toCharArray()));
        Files.copy(b, a, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        return new Path[] {a, b};
    }

    /**
     * Both computers change one entry apart, the sync service keeps A's file under the vault's name and sets B's
     * aside, B goes on in A's file: B's password in its conflict copy is not lost when B merges the copy.
     */
    @Test
    void anEditInTheOwnConflictCopyIsKeptAfterTheServiceReplacedTheVault() throws Exception {
        Path[] files = twoComputers();
        Path a = files[0];
        Path b = files[1];
        with(a, v -> {
            UUID id = idOf(v, "e.example");
            v.update(id, draft("e.example", "note by A"));
            v.addStored(draft("other.example", ""), "other".toCharArray()); // A's generation is the higher one
            v.addStored(draft("more.example", ""), "more".toCharArray());
        });
        with(b, v -> v.setStoredPassword(idOf(v, "e.example"), "only in B's copy".toCharArray()));
        Path conflict = copyOf(b);
        Files.copy(a, b, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        later();
        with(b, v -> v.update(idOf(v, "e.example"), draft("e.example", "note by B, in A's file")));
        with(b, v -> {
            assertEquals(1, v.mergeCopy(conflict).copies().size(), "both versions stay");
            assertTrue(passwords(v).contains("only in B's copy"), "B's password is still there");
        });
    }

    /** The same without a change by A: an older file of the vault came back, then B edits twice. */
    @Test
    void anEditInTheOwnConflictCopyIsKeptAfterAnEqualGenerationCameBack() throws Exception {
        Path b = twoComputers()[1];
        Path before = dir.resolve("before.bin");
        Files.copy(b, before);
        with(b, v -> v.setStoredPassword(idOf(v, "e.example"), "only in B's copy".toCharArray()));
        Path conflict = copyOf(b);
        Files.copy(before, b, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        with(dir.resolve("a").resolve("vault.db"), v -> { }); // A changes nothing
        try (SqliteVault old = openWithoutSync(b)) { // a write that counts nothing: the generation is as high again
            old.add(draft("x.example", ""), PasswordPolicy.DEFAULT);
        }
        later();
        with(b, v -> {
            UUID id = idOf(v, "e.example");
            v.update(id, draft("e.example", "one more"));
            v.update(id, draft("e.example", "and another"));
            assertEquals(1, v.mergeCopy(conflict).copies().size());
            assertTrue(passwords(v).contains("only in B's copy"));
        });
    }

    /** The entry is not in the vault that came back at all; later it returns with the first merge. */
    @Test
    void aVaultWithoutAnEntryThisDeviceEditedGivesANewDeviceId() throws Exception {
        Path live = newVault(v -> v.add(draft("a.example", "one"), PasswordPolicy.DEFAULT));
        Path without = dir.resolve("without.bin");
        Path other = Files.createDirectories(dir.resolve("a")).resolve("vault.db");
        Files.copy(live, other);
        with(other, v -> { // a higher generation
            for (int i = 0; i < 5; i++) {
                v.add(draft("x" + i + ".example", ""), PasswordPolicy.DEFAULT);
            }
        });
        String[] first = new String[1];
        with(live, v -> {
            UUID id = v.add(draft("new.example", "one"), PasswordPolicy.DEFAULT).id();
            v.update(id, draft("new.example", "two"));
            first[0] = deviceOf(v.extForTest(id));
        });
        Files.copy(other, live, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        with(live, v -> {
            UUID id = idOf(v, "a.example");
            v.update(id, draft("a.example", "two"));
            assertFalse(first[0].equals(deviceOf(v.extForTest(id))));
        });
    }

    /** Two computers taking turns on one file (nothing is ever set aside) keep their two ids. */
    @Test
    void takingTurnsOnOneFileUsesNoNewDeviceIds() throws Exception {
        Path b = newVault(v -> v.addStored(draft("e.example", "first"), "p0".toCharArray()));
        Path a = Files.createDirectories(dir.resolve("a")).resolve("vault.db");
        Path[] files = {b, a};
        for (int i = 0; i < 8; i++) {
            Path file = files[i % 2];
            String note = "turn " + i;
            with(file, v -> {
                v.update(idOf(v, "e.example"), draft("e.example", note));
                UUID purged = v.add(draft("t.example", "x"), PasswordPolicy.DEFAULT).id();
                v.moveToTrash(purged);
                v.delete(purged);
            });
            Files.copy(file, files[(i + 1) % 2], java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        }
        with(b, v -> assertTrue(v.extForTest(idOf(v, "e.example")).matches(
                ".*\"vv\":\\{\"[0-9a-f]{8}\":4,\"[0-9a-f]{8}\":4}.*"), v.extForTest(idOf(v, "e.example"))));
    }

    /** The local file with this device's id and counters for a vault. */
    private static Path configOf(Path file) throws Exception {
        try (VaultLock lock = VaultLock.acquire(file)) {
            return lock.syncConfig();
        }
    }

    private static String deviceAfterAnEdit(Path file, String note) throws Exception {
        try (SqliteVault vault = openUnlocked(file)) {
            UUID id = idOf(vault, "a.example");
            Set<String> before = devicesOf(vault.extForTest(id));
            vault.update(id, draft("a.example", note));
            Set<String> added = devicesOf(vault.extForTest(id));
            added.removeAll(before);
            return added.isEmpty() ? null : added.iterator().next(); // null: no new device
        }
    }

    private static Set<String> devicesOf(String ext) {
        Set<String> out = new HashSet<>();
        java.util.regex.Matcher vv = java.util.regex.Pattern.compile("\"vv\":\\{([^}]*)}").matcher(ext);
        if (vv.find()) {
            java.util.regex.Matcher m = java.util.regex.Pattern.compile("\"([0-9a-f]{8})\":").matcher(vv.group(1));
            while (m.find()) {
                out.add(m.group(1));
            }
        }
        return out;
    }

    @Test
    void aRenamedVaultKeepsItsDeviceId() throws Exception {
        Path file = newVault(v -> v.add(draft("a.example", "one"), PasswordPolicy.DEFAULT));
        assertTrue(deviceAfterAnEdit(file, "1") != null);
        Path old = configOf(file);
        VaultDirectory vaults = new VaultDirectory(dir);

        vaults.rename("vault", "private");
        Path renamed = dir.resolve("private.db");
        assertFalse(Files.exists(old), "nothing stays under the old name");
        assertEquals(null, deviceAfterAnEdit(renamed, "2"));

        try (SwitchableVault open = new SwitchableVault(vaults, "private", new FastTestKdf(), RANDOM)) {
            open.rename("private", "vault"); // the open vault, and back to a name it had
        }
        assertFalse(Files.exists(configOf(renamed)));
        assertEquals(null, deviceAfterAnEdit(file, "3"));
    }

    @Test
    void aRenameThatFailsLeavesTheLocalFiles() throws Exception {
        Path file = newVault(v -> v.add(draft("a.example", "one"), PasswordPolicy.DEFAULT));
        assertTrue(deviceAfterAnEdit(file, "1") != null);
        Files.writeString(dir.resolve("vault.db-journal"), "x".repeat(600));
        assertThrows(RuntimeException.class, () -> new VaultDirectory(dir).rename("vault", "private"));
        Files.delete(dir.resolve("vault.db-journal"));
        assertEquals(null, deviceAfterAnEdit(file, "2"));
    }

    @Test
    void aDamagedOrMissingLocalFileGivesANewDeviceIdAndNamesNoEntry() throws Exception {
        Path file = newVault(v -> v.add(draft("a.example", "one"), PasswordPolicy.DEFAULT));
        assertTrue(deviceAfterAnEdit(file, "1") != null);
        assertEquals(null, deviceAfterAnEdit(file, "2"));
        Path config = configOf(file);
        String text = Files.readString(config);
        with(file, v -> assertFalse(text.contains(idOf(v, "a.example").toString()), "the entry id is hashed"));
        for (String damaged : List.of(text.substring(0, text.length() - 9), text.replace(":2}", ":3}"), "", "{}\n")) {
            Files.writeString(config, damaged);
            assertTrue(deviceAfterAnEdit(file, "after " + damaged.length()) != null, damaged);
        }
        Files.delete(config);
        assertTrue(deviceAfterAnEdit(file, "y") != null);
        assertEquals(null, deviceAfterAnEdit(file, "z"));
    }

    /** The counter is on disk before the vault has the edit: a crash in between can only cost an id. */
    @Test
    void anEditWhoseCounterCannotBeRecordedIsNotWritten() throws Exception {
        Path file = newVault(v -> v.add(draft("a.example", "one"), PasswordPolicy.DEFAULT));
        Path config = configOf(file);
        try (SqliteVault vault = openUnlocked(file)) {
            UUID id = idOf(vault, "a.example");
            vault.update(id, draft("a.example", "two"));
            byte[] counted = Files.readAllBytes(config);
            Files.delete(config);
            Files.createDirectories(config.resolve("in the way"));
            String before = NewerFormats.sha256(file);
            assertThrows(VaultStorageException.class, () -> vault.update(id, draft("a.example", "three")));
            assertEquals(before, NewerFormats.sha256(file));
            Files.delete(config.resolve("in the way"));
            Files.delete(config);
            Files.write(config, counted);
            vault.update(id, draft("a.example", "three"));
        }
        assertEquals(null, deviceAfterAnEdit(file, "four"), "the same id");
    }

    /** Crash between the record and the commit: the local file is one ahead of the vault. */
    @Test
    void aLocalFileAheadOfTheVaultGivesANewDeviceId() throws Exception {
        Path file = newVault(v -> v.add(draft("a.example", "one"), PasswordPolicy.DEFAULT));
        deviceAfterAnEdit(file, "two");
        byte[] vaultBefore = Files.readAllBytes(file);
        deviceAfterAnEdit(file, "three");
        Files.write(file, vaultBefore);
        assertTrue(deviceAfterAnEdit(file, "four") != null);
    }

    /** An old local file came back with the current vault: it does not know the last counters. */
    @Test
    void aLocalFileBehindTheVaultGivesANewDeviceId() throws Exception {
        Path file = newVault(v -> v.add(draft("a.example", "one"), PasswordPolicy.DEFAULT));
        deviceAfterAnEdit(file, "two");
        Path config = configOf(file);
        byte[] old = Files.readAllBytes(config);
        deviceAfterAnEdit(file, "three");
        Files.write(config, old);
        assertTrue(deviceAfterAnEdit(file, "four") != null);
    }

    /** A write refused because the file was replaced under the open vault costs no id. */
    @Test
    void aRefusedWriteKeepsTheDeviceId() throws Exception {
        Path file = newVault(v -> v.add(draft("a.example", "one"), PasswordPolicy.DEFAULT));
        Path other = Files.createDirectories(dir.resolve("a")).resolve("vault.db");
        deviceAfterAnEdit(file, "two");
        Files.copy(file, other);
        with(other, v -> v.add(draft("b.example", ""), PasswordPolicy.DEFAULT));
        try (SqliteVault vault = openUnlocked(file)) {
            UUID id = idOf(vault, "a.example");
            Files.copy(other, file, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            assertThrows(VaultStorageException.class, () -> vault.update(id, draft("a.example", "three")));
        }
        assertEquals(null, deviceAfterAnEdit(file, "four"));
    }

    /** A copy with edits counted under this device's id that it did not make: the id is not used any more. */
    @Test
    void aCopyWithCountersOfThisIdFromElsewhereGivesANewDeviceId() throws Exception {
        Path file = newVault(v -> v.add(draft("a.example", "one"), PasswordPolicy.DEFAULT));
        deviceAfterAnEdit(file, "two");
        Path cloned = Files.createDirectories(dir.resolve("clone")).resolve("vault.db");
        Files.copy(file, cloned);
        Files.copy(configOf(file), configOf(cloned)); // a cloned computer
        assertEquals(null, deviceAfterAnEdit(cloned, "by the clone"));
        with(file, v -> v.mergeCopy(cloned));
        assertTrue(deviceAfterAnEdit(file, "after the merge") != null);
    }

    // ------------------------------------------------------------------ with folder sync (concept 3.3)

    /** A vault with a sync id and one counted edit, that this computer syncs through a folder. */
    private Path syncedVault() throws Exception {
        Path file = newVault(v -> v.add(draft("a.example", "one"), PasswordPolicy.DEFAULT));
        Path copy = copyOf(file);
        with(copy, v -> v.add(draft("b.example", "there"), PasswordPolicy.DEFAULT));
        with(file, v -> {
            v.mergeCopy(copy); // makes the sync id
            v.setUpSync(Files.createDirectories(dir.resolve("Dropbox")), "vault", "Mac");
            v.update(idOf(v, "a.example"), draft("a.example", "two"));
        });
        return file;
    }

    private static String deviceNow(Path file) throws Exception {
        try (SqliteVault vault = openUnlocked(file)) {
            return vault.identityForTest().device();
        }
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(booleans = {false, true})
    void everyKindOfCommitReachesTheHighWaterFileAndKeepsTheId(boolean rekeyedByAnOlderVersion) throws Exception {
        Path file = syncedVault();
        Path config = configOf(file);
        Path high = config.resolveSibling(config.getFileName().toString().replace(".json", ".hw"));
        String device = deviceNow(file);
        String master = "a long master passphrase";
        for (VaultAction change : List.<VaultAction>of(
                v -> v.update(idOf(v, "a.example"), draft("a.example", "three")),
                v -> v.setBrowserAccess(false),
                v -> {
                    if (rekeyedByAnOlderVersion) {
                        v.rekeyLikeAnOldVersionForTest();
                    } else {
                        v.allowRekeyWhileSyncingForTest();
                    }
                    RekeyTest.rekey(v, master, RekeyTest.NEW, null, null, false);
                })) {
            with(file, v -> {
                change.run(v);
                assertEquals(v.liveStateForTest().generation(),
                        app.hatchlock.sync.HighWater.parse(Files.readString(high)).generation());
                assertEquals(device, v.identityForTest().device());
            });
        }
        // after an older version's, the new epoch is not in the vault's chain yet: that alone costs no id
        try (SqliteVault vault = SqliteVault.open(file, new FastTestKdf(), RANDOM)) {
            vault.unlockVault(RekeyTest.master(RekeyTest.NEW));
            assertEquals(rekeyedByAnOlderVersion ? 1 : 2, app.hatchlock.sync.LocalMerge.epochs(vault.stateForTest().json()).size());
            vault.update(idOf(vault, "a.example"), draft("a.example", "four"));
            assertEquals(device, vault.identityForTest().device());
        }
    }

    /** Neither an edit nor a re-key is committed while an old high-water file stays; a merge may take a new id. */
    @Test
    void whileTheHighWaterFileCannotBeReplacedNothingMoreIsCommitted() throws Exception {
        Path file = syncedVault();
        Path config = configOf(file);
        Path high = config.resolveSibling(config.getFileName().toString().replace(".json", ".hw"));
        with(file, v -> {
            v.setBrowserAccess(true);
            v.setBrowserAccess(false);
            Files.delete(high);
            Files.createDirectories(high.resolve("in the way"));
            v.setBrowserAccess(true); // committed; what follows is refused
            String after = NewerFormats.sha256(file);
            assertThrows(VaultStorageException.class, () -> v.setBrowserAccess(false));
            v.allowRekeyWhileSyncingForTest();
            assertThrows(RecoveryCodeNotSavedException.class,
                    () -> RekeyTest.rekey(v, "a long master passphrase", RekeyTest.NEW, null, null, false));
            assertEquals(after, NewerFormats.sha256(file));
            Files.delete(high.resolve("in the way"));
            Files.delete(high);
            v.setBrowserAccess(false);
        });
        String device = deviceNow(file);
        Path cloned = Files.createDirectories(dir.resolve("clone")).resolve("vault.db");
        Files.copy(file, cloned);
        Path clonedConfig = configOf(cloned);
        Files.copy(config, clonedConfig);
        Files.copy(high, clonedConfig.resolveSibling(clonedConfig.getFileName().toString().replace(".json", ".hw")));
        assertEquals(null, deviceAfterAnEdit(cloned, "by the clone"));
        with(file, v -> v.mergeCopy(cloned));
        assertFalse(device.equals(deviceNow(file)));
        with(file, v -> assertEquals(dir.resolve("Dropbox").toRealPath().toString(), v.identityForTest().record().folder().folder()));
    }

    /** A setting counts nothing, but its commit would lift the restored vault past the high-water file. */
    @Test
    void aSettingChangedInARestoredVaultGivesANewIdBeforeItsCommit() throws Exception {
        Path file = syncedVault();
        String first = deviceNow(file);
        byte[] before = Files.readAllBytes(file);
        byte[] configBefore = Files.readAllBytes(configOf(file));
        with(file, v -> v.setBrowserAccess(false));
        Files.write(file, before);
        Files.write(configOf(file), configBefore); // the backup brought both back, not the high-water file
        with(file, v -> {
            v.setBrowserAccess(false);
            v.setBrowserAccess(true);
        });
        assertFalse(first.equals(deviceNow(file)));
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
     * A second version that B edited is kept by A while B edits the entry itself: B's edit of the entry stays, since
     * its count on the second version says nothing about the entry.
     */
    @Test
    void keepingASecondVersionLeavesAConcurrentEditOfTheEntryAConflict() throws Exception {
        Path a = newVault(v -> v.add(draft("a.example", "first"), PasswordPolicy.DEFAULT));
        Path elsewhere = copyOf(a);
        with(elsewhere, v -> v.update(idOf(v, "a.example"), draft("a.example", "there")));
        later();
        UUID[] ids = new UUID[2];
        with(a, v -> {
            ids[0] = idOf(v, "a.example");
            v.update(ids[0], draft("a.example", "here, later"));
            ids[1] = v.mergeCopy(elsewhere).copies().getFirst();
        });
        Path b = Files.createDirectories(dir.resolve("b")).resolve("vault.db");
        Files.copy(a, b);
        with(b, v -> v.update(ids[1], draft("a.example", "the second version, edited by B")));
        Files.copy(b, a, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        with(b, v -> v.update(ids[0], draft("a.example", "the entry, edited by B")));
        later();
        with(a, v -> {
            v.keepConflictVersion(ids[1]);
            v.mergeCopy(b);
            Set<String> notes = new HashSet<>();
            v.entries().forEach(e -> notes.add(v.details(e.id()).notes()));
            assertEquals(Set.of("the second version, edited by B", "the entry, edited by B"), notes);
        });
    }

    /**
     * The entry's attachment came from its second version, kept on another computer: here that attachment still
     * belongs to the second version. The merge seals its header for the entry (docs/sync-1.md 7.5).
     */
    @Test
    void aVersionKeptOnOneComputerMergesIntoTheOther() throws Exception {
        byte[] content = new byte[20_000];
        RANDOM.nextBytes(content);
        Path a = newVault(v -> v.addStored(draft("a.example", "first"), "p".toCharArray()));
        Path there = copyOf(a);
        with(there, v -> v.attach(idOf(v, "a.example"), "there.bin", content));
        later();
        UUID[] ids = new UUID[2];
        with(a, v -> {
            ids[0] = idOf(v, "a.example");
            v.update(ids[0], draft("a.example", "here, later"));
            ids[1] = v.mergeCopy(there).copies().getFirst();
        });
        Path b = Files.createDirectories(dir.resolve("b")).resolve("vault.db");
        Files.copy(a, b);
        Path before = dir.resolve("before.db");
        Files.copy(a, before);
        with(a, v -> v.keepConflictVersion(ids[1]));
        for (int i = 0; i < 2; i++) { // into the other computer's vault, then an old file into the vault that kept it
            Path into = i == 0 ? b : a;
            Path from = i == 0 ? a : before;
            with(into, v -> v.mergeCopy(from));
            with(into, v -> { // verified by the unlock
                assertEquals(1, v.entries().size());
                AttachmentInfo info = v.attachments(ids[0]).getFirst();
                assertEquals("there.bin", info.name());
                org.junit.jupiter.api.Assertions.assertArrayEquals(content, v.attachment(ids[0], info.id()));
                assertFalse(v.mergeCopy(from).changed());
            });
        }
    }

    /** A second version without the re-prompt flag does not take it off the entry, nor the other way round. */
    @Test
    void keepingAVersionNeverTakesTheRepromptFlagOff() throws Exception {
        for (boolean onMain : List.of(true, false)) {
            Path folder = Files.createDirectories(dir.resolve("reprompt-" + onMain));
            Path live = folder.resolve("vault.db");
            try (SqliteVault vault = SqliteVault.open(live, new FastTestKdf(), RANDOM)) {
                TestVaults.create(vault, master());
                vault.addStored(draft("a.example", "first"), "p".toCharArray());
            }
            Path copy = copyOf(live);
            with(copy, v -> flag(v, "there", !onMain));
            later();
            with(live, v -> flag(v, "here, later", onMain));
            with(live, v -> {
                EntryDetails kept = v.keepConflictVersion(v.mergeCopy(copy).copies().getFirst());
                assertEquals("there", kept.notes());
                assertTrue(kept.reprompt(), "flag on the entry: " + onMain);
            });
        }
    }

    private static void flag(SqliteVault vault, String notes, boolean reprompt) {
        vault.editEntry(idOf(vault, "a.example"), new EntryContent("login", "a.example", "user", List.of(), notes,
                List.of(), false, null, reprompt));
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

    /** Pages of the file are garbage, its header is not: SQLite fails while it reads the copy. */
    @Test
    void aCopyThatSqliteCannotReadIsRefusedAsDamaged() throws Exception {
        Path live = newVault(v -> {
            for (int i = 0; i < 40; i++) {
                v.add(draft("site" + i + ".example", ""), PasswordPolicy.DEFAULT);
            }
        });
        Path copy = copyOf(live);
        byte[] bytes = Files.readAllBytes(copy);
        for (int i = 4096; i < bytes.length; i++) {
            bytes[i] = (byte) 0xA5;
        }
        Files.write(copy, bytes);
        assertRefused(live, copy, "damaged");
    }

    /** Reading it would finish the transaction, so neither the copy nor its journal is touched. */
    @Test
    void aCopyWithAHotJournalIsRefusedAsUnfinished() throws Exception {
        Path live = newVault(v -> v.add(draft("a.example", "one"), PasswordPolicy.DEFAULT));
        Path copy = copyOf(live);
        Path journal = Files.writeString(copy.resolveSibling(copy.getFileName() + "-journal"), "hot");
        String before = NewerFormats.sha256(copy);
        assertRefused(live, copy, "unfinished");
        assertEquals(before, NewerFormats.sha256(copy));
        assertEquals("hot", Files.readString(journal));
    }

    @Test
    void aCopyAbove128MiBIsRefusedBeforeItIsRead() throws Exception {
        Path live = newVault(v -> v.add(draft("a.example", "one"), PasswordPolicy.DEFAULT));
        Path copy = copyOf(live);
        try (var file = new java.io.RandomAccessFile(copy.toFile(), "rw")) {
            file.setLength(134_217_728L + 1); // sparse
        }
        assertRefused(live, copy, "too-large");
    }

    @Test
    void aMergeWithoutEnoughFreeMemoryIsRefused() throws Exception {
        Path live = newVault(v -> v.add(draft("a.example", "one"), PasswordPolicy.DEFAULT));
        Path copy = copyOf(live);
        with(copy, v -> {
            v.attach(idOf(v, "a.example"), "a.bin", new byte[1_000_000]);
            v.attach(idOf(v, "a.example"), "b.bin", new byte[1_000_000]);
        });
        String before = NewerFormats.sha256(live);
        long max = 1L << 30;
        try (SqliteVault vault = openUnlocked(live)) {
            for (long free : new long[] {1_000_000, 5_500_000}) { // too little for the records, then for the attachment
                HeapCheck.setForTest(() -> max / 5 * 4 - free, () -> max);
                assertThrows(HeapCheck.Refused.class, () -> vault.mergeCopy(copy), free + " bytes");
            }
            HeapCheck.resetForTest();
            assertEquals(before, NewerFormats.sha256(live));
            assertTrue(vault.mergeCopy(copy).changed());
        } finally {
            HeapCheck.resetForTest();
        }
    }

    /** A merge that was killed left its temporary copy: the next merge of this vault removes it, and nothing else. */
    @Test
    void theTemporaryCopyOfAKilledMergeIsRemovedByTheNextOne() throws Exception {
        Path live = newVault(v -> v.add(draft("a.example", "one"), PasswordPolicy.DEFAULT));
        Path copy = copyOf(live);
        Path config = configOf(live);
        String vault = config.getFileName().toString().replace(".json", "");
        Path folder = Files.createDirectories(config.resolveSibling("tmp"));
        String leftover = ".merge-" + vault + "-" + UUID.randomUUID() + ".tmp";
        String other = ".merge-" + "0".repeat(64) + "-" + UUID.randomUUID() + ".tmp"; // another vault's, maybe running
        Path target = Files.writeString(dir.resolve("target"), "not to be touched");
        List<Path> gone = List.of(folder.resolve(leftover), folder.resolve(leftover + "-journal"));
        Path link = folder.resolve(".merge-" + vault + "-" + UUID.randomUUID() + ".tmp");
        List<Path> kept = List.of(folder.resolve(other), folder.resolve("notes-" + vault + ".tmp"), link);
        for (Path file : gone) {
            Files.writeString(file, "x");
        }
        Files.writeString(kept.get(0), "x");
        Files.writeString(kept.get(1), "x");
        Files.createSymbolicLink(link, target);
        try {
            with(live, v -> v.mergeCopy(copy));
            gone.forEach(file -> assertFalse(Files.exists(file), file.toString()));
            kept.forEach(file -> assertTrue(Files.exists(file), file.toString()));
            assertEquals("not to be touched", Files.readString(target));
        } finally {
            for (Path file : kept) {
                Files.deleteIfExists(file);
            }
        }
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

    /** Hints are off in the copy and on here, where they were changed last: a card taken from the copy has its hint. */
    @Test
    void aCardFromACopyWithoutHintsGetsItsHint() throws Exception {
        Path live = newVault(v -> v.add(draft("a.example", "one"), PasswordPolicy.DEFAULT));
        Path first = dir.resolve("first.db");
        Files.copy(live, first);
        with(first, v -> v.add(draft("b.example", "there"), PasswordPolicy.DEFAULT));
        with(live, v -> v.mergeCopy(first)); // makes the sync id: settings are counted from here on
        Path copy = copyOf(live);
        UUID card = UUID.randomUUID();
        with(live, v -> {
            v.setCardNumberHint(false);
            v.setCardNumberHint(true);
        });
        with(copy, v -> {
            v.setCardNumberHint(false);
            TestVaults.insertRawEntry(v, "card", "Visa", "[{\"id\":\"" + UUID.randomUUID() + "\",\"kind\":\"hidden\","
                    + "\"label\":\"Number\",\"role\":\"card.number\",\"secret\":\"" + card + "\",\"hint\":\"\",\"ext\":{},"
                    + "\"crit\":[]}]", Map.of(card, "4111 1111 1111 4242".getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        });
        with(live, v -> {
            v.mergeCopy(copy);
            assertTrue(v.cardNumberHint());
            assertTrue(v.logicalEntriesForTest().values().stream().anyMatch(json -> json.contains("\"hint\":\"4242\"")));
            assertFalse(v.mergeCopy(copy).changed());
        });
    }
}
