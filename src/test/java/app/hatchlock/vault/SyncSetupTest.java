package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.message.InvalidInputException;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.sync.LocalMerge;
import app.hatchlock.message.RefusedException;
import app.hatchlock.sync.SyncSetupException;
import app.hatchlock.sync.SyncSetupException.Problem;
import app.hatchlock.vault.JsonValue.Obj;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.SecureRandom;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** Setting folder sync up and the device registry of an open vault (concept folder-sync 3.1, 3.3, 8.1). */
class SyncSetupTest {

    private static final SecureRandom RANDOM = new SecureRandom();

    @TempDir
    Path dir;
    private Path file;
    private Path config;
    private Path cloud;

    @BeforeEach
    void vault() throws Exception {
        cloud = Files.createDirectory(dir.resolve("cloud"));
        file = newVault("vault.db");
        config = configOf(file);
    }

    private static Secret master() {
        return Secret.fromPassphrase("a long master passphrase".toCharArray());
    }

    private static EntryDraft draft(String site, String notes) {
        return new EntryDraft(site, "", "user", notes);
    }

    private Path newVault(String name) throws Exception {
        Path made = Files.createDirectories(dir.resolve("vaults")).resolve(name);
        try (SqliteVault vault = SqliteVault.open(made, new FastTestKdf(), RANDOM)) {
            TestVaults.create(vault, master());
            vault.add(draft("a.example", "one"), PasswordPolicy.DEFAULT);
        }
        return made;
    }

    private static SqliteVault open(Path file) throws Exception {
        SqliteVault vault = SqliteVault.open(file, new FastTestKdf(), RANDOM);
        vault.unlockVault(master());
        return vault;
    }

    private static Path configOf(Path file) throws Exception {
        try (VaultLock lock = VaultLock.acquire(file)) {
            return lock.syncConfig();
        }
    }

    private static void edit(SqliteVault vault, String notes) {
        vault.update(vault.entries().getFirst().id(), draft("a.example", notes));
    }

    private static Obj devices(SqliteVault vault) {
        return (Obj) ((Obj) vault.stateForTest().json().get("sync")).get("devices");
    }

    private static boolean removed(SqliteVault vault, String device) {
        return ((Obj) devices(vault).get(device)).has("removed");
    }

    private static String label(SqliteVault vault, String device) {
        return ((JsonValue.Str) ((Obj) devices(vault).get(device)).get("label")).value();
    }

    private static String device(SqliteVault vault) {
        return vault.identityForTest().device();
    }

    private static Problem refused(org.junit.jupiter.api.function.Executable call) {
        return assertThrows(SyncSetupException.class, call).problem();
    }

    private static SqliteVault.SnapshotFile snapshot(SqliteVault vault) throws Exception {
        SqliteVault.SnapshotFile made = vault.makeSnapshot();
        Files.delete(made.file());
        return made;
    }

    @Test
    void aSetUpVaultKnowsItsFolderAndNamesThisDevice() throws Exception {
        String device;
        try (SqliteVault vault = open(file)) {
            edit(vault, "two");
            String before = device(vault);
            vault.setUpSync(cloud, "family", "MacBook");
            device = device(vault);
            assertNotEquals(before, device);
            assertEquals(Set.of(device), Set.copyOf(devices(vault).keys()));
            assertEquals("MacBook", label(vault, device));
            assertEquals(1, snapshot(vault).sequence());
            edit(vault, "three");
        }
        assertTrue(Files.isDirectory(cloud.resolve("family")));
        try (SqliteVault vault = open(file)) {
            assertEquals(device, device(vault));
            assertEquals(cloud.toRealPath().toString(), vault.identityForTest().record().folder().folder());
            assertEquals("family", vault.identityForTest().record().folder().exchange());
            assertEquals("three", vault.entries().getFirst().draft().notes());
            long generation = vault.generationForTest();
            vault.registerDevice(Set.of());
            assertEquals(generation, vault.generationForTest(), "nothing to write");
        }
    }

    // ------------------------------------------------------------------ in parts, as the app does it

    @Test
    void aSetUpOfAnEarlierUnlockIsRefused() throws Exception {
        try (SqliteVault vault = open(file)) {
            SqliteVault.SetUp setUp = vault.beginSetUp("family", "Mac");
            Path folder = setUp.checkFolder(cloud);
            assertThrows(RefusedException.class, () -> {
                vault.lockVault();
                vault.unlockVault(master());
                vault.setUpSync(setUp, folder);
            });
            assertNull(vault.identityForTest().record().folder());
            assertTrue(vault.liveStateForTest().devices().isEmpty());
        }
    }

    @Test
    void whatWasEditedMeanwhileIsKept() throws Exception {
        try (SqliteVault vault = open(file)) {
            SqliteVault.SetUp setUp = vault.beginSetUp("family", "Mac");
            Path folder = setUp.checkFolder(cloud);
            edit(vault, "meanwhile");
            boolean hint = !vault.cardNumberHint();
            vault.setCardNumberHint(hint); // in the state record, as the registry
            vault.setUpSync(setUp, folder);
            assertEquals("meanwhile", vault.entries().getFirst().draft().notes());
            assertEquals(hint, vault.cardNumberHint());
            assertEquals(Set.of(device(vault)), Set.copyOf(devices(vault).keys()));
        }
    }

    @Test
    void aFullRegistryLeavesNoFolderBehind() throws Exception {
        try (SqliteVault vault = open(file)) {
            for (int i = 0; ; i++) {
                assertTrue(i < 200, "never full");
                String exchange = "x" + i;
                try {
                    vault.setUpSync(cloud, exchange, "Mac");
                } catch (SyncSetupException e) {
                    assertEquals(Problem.REGISTRY_FULL, e.problem());
                    assertFalse(Files.exists(cloud.resolve(exchange)));
                    return;
                }
            }
        }
    }

    // ------------------------------------------------------------------ the folder

    @Test
    void aFolderThatHoldsTheVaultOrTheLocalFilesIsRefused() throws Exception {
        Path vaults = file.getParent();
        try (SqliteVault vault = open(file)) {
            String before = NewerFormats.sha256(file);
            assertEquals(Problem.VAULT_IN_FOLDER, refused(() -> vault.setUpSync(vaults, "x", "Mac")));
            assertEquals(Problem.VAULT_IN_FOLDER, refused(() -> vault.setUpSync(dir, "x", "Mac")));
            assertEquals(Problem.VAULT_IN_FOLDER, refused(() -> vault.setUpSync(config.getParent(), "x", "Mac")));
            assertEquals(Problem.FOLDER, refused(() -> vault.setUpSync(dir.resolve("none"), "x", "Mac")));
            assertEquals(Problem.FOLDER, refused(() -> vault.setUpSync(file, "x", "Mac")));
            assertThrows(InvalidInputException.class, () -> vault.setUpSync(cloud, "../vaults", "Mac"));
            assertEquals(Problem.LABEL, refused(() -> vault.setUpSync(cloud, "x", " ")));
            assertEquals(before, NewerFormats.sha256(file));
            assertNull(vault.liveStateForTest().syncId());
        }
        assertFalse(Files.exists(vaults.resolve("x")));
        assertFalse(Files.exists(cloud.resolve("x")));
    }

    @Test
    void linksDoNotHideWhereTheVaultIs() throws Exception {
        Path link = dir.resolve("link");
        link(link, file.getParent());
        Path linked = dir.resolve("linked.db");
        Path real = Files.move(newVault("second.db"), cloud.resolve("second.db"));
        link(linked, real);
        try (SqliteVault vault = open(file)) {
            assertEquals(Problem.VAULT_IN_FOLDER, refused(() -> vault.setUpSync(link, "x", "Mac")));
            link(cloud.resolve("vaults"), file.getParent());
            assertEquals(Problem.EXCHANGE, refused(() -> vault.setUpSync(cloud, "vaults", "Mac")));
            Files.createFile(cloud.resolve("afile"));
            assertEquals(Problem.EXCHANGE, refused(() -> vault.setUpSync(cloud, "afile", "Mac")));
        }
        SyncSetupException refused = assertThrows(SyncSetupException.class,
                () -> SyncFolderCheck.requireOutside(cloud.toRealPath(), linked));
        assertEquals(Problem.VAULT_IN_FOLDER, refused.problem());
    }

    /** A whole drive or network share can be the sync folder. */
    @Test
    void aFolderWithoutAParentLiesInNoOther() throws Exception {
        SyncFolderCheck.requireOutside(config.getParent(), dir.toRealPath().getRoot());
    }

    private static void link(Path link, Path target) throws Exception {
        try {
            Files.createSymbolicLink(link, target);
        } catch (java.io.IOException | UnsupportedOperationException e) {
            assumeTrue(false, "no links here: " + e);
        }
    }

    @Test
    void anotherVaultsExchangeFolderIsRefused() throws Exception {
        for (String name : List.of("3f9c01ab.hlsync", "3f9c01ab (conflicted copy).hlsync", "3f9c01ab.HLSYNC",
                "3f9c01ab.hlsync (1)", ".3f9c01ab.hlsync.icloud")) {
            Path taken = Files.createDirectory(cloud.resolve("x"));
            Files.createFile(taken.resolve(name));
            try (SqliteVault vault = open(file)) {
                assertEquals(Problem.EXCHANGE_TAKEN, refused(() -> vault.setUpSync(cloud, "x", "Mac")), name);
                assertNull(vault.liveStateForTest().syncId());
            }
            Files.delete(taken.resolve(name));
            Files.delete(taken);
        }
        Path harmless = Files.createDirectory(cloud.resolve("y"));
        Files.createFile(harmless.resolve("desktop.ini"));
        try (SqliteVault vault = open(file)) {
            vault.setUpSync(cloud, "y", "Mac");
        }
    }

    /** A manual merge gives each computer's vault a sync id of its own: they would never merge through one folder. */
    @Test
    void aVaultWithAnIdFromAManualMergeDoesNotTakeAUsedFolderEither() throws Exception {
        Path copy = file.resolveSibling("vault (conflicted copy).db");
        Files.copy(file, copy);
        try (SqliteVault vault = open(copy)) {
            vault.add(draft("b.example", "there"), PasswordPolicy.DEFAULT);
        }
        Files.createFile(Files.createDirectory(cloud.resolve("x")).resolve("3f9c01ab.hlsync"));
        try (SqliteVault vault = open(file)) {
            vault.mergeCopy(copy);
            String id = vault.liveStateForTest().syncId();
            assertEquals(Problem.EXCHANGE_TAKEN, refused(() -> vault.setUpSync(cloud, "x", "Mac")));
            vault.setUpSync(cloud, "own", "Mac");
            assertEquals(id, vault.liveStateForTest().syncId());
            vault.setUpSync(cloud, "x", "Mac"); // with a registry, the files may be those of its own devices
        }
    }

    /** The copy's devices sync under another id: they say nothing about this vault's folder. */
    @Test
    void theRegistryOfACopyWithAnotherSyncIdIsNotTakenOver() throws Exception {
        Path there = Files.createDirectory(dir.resolve("there")).resolve("vault.db");
        Files.copy(file, there);
        try (SqliteVault vault = open(there)) {
            vault.setUpSync(cloud, "family", "iMac");
            edit(vault, "there");
        }
        Files.createFile(cloud.resolve("family").resolve("3f9c01ab.hlsync"));
        try (SqliteVault vault = open(file)) {
            vault.mergeCopy(there);
            assertEquals(Set.of(), vault.liveStateForTest().devices());
            assertEquals(Problem.EXCHANGE_TAKEN, refused(() -> vault.setUpSync(cloud, "family", "Mac")));
        }
    }

    @Test
    void theFoldersThatTheLocalFilesAreInAreNoSyncFolder() throws Exception {
        Path temporaries = Files.createDirectories(config.resolveSibling("tmp").resolve("mine")); // emptied by every cycle
        try (SqliteVault vault = open(file)) {
            assertEquals(Problem.VAULT_IN_FOLDER, refused(() -> vault.setUpSync(temporaries, "x", "Mac")));
        } finally {
            Files.delete(temporaries);
        }
    }

    // ------------------------------------------------------------------ ids that are given up

    /**
     * Two computers take turns on one vault file, and the file service put the other one's file in the place of this
     * computer's: a new entry has no counter that would show that it is gone, and only this computer's snapshot has it.
     */
    @Test
    void anIdWhoseLastSnapshotTheVaultDoesNotHoldIsNotMarkedByAMove() throws Exception {
        String old;
        try (SqliteVault vault = open(file)) {
            vault.setUpSync(cloud, "one", "Mac");
            old = device(vault);
            snapshot(vault);
        }
        Path there = Files.createDirectory(dir.resolve("there")).resolve("vault.db");
        Files.copy(file, there);
        try (SqliteVault vault = open(there)) {
            vault.setUpSync(cloud, "one", "iMac");
            snapshot(vault);
            vault.setBrowserAccess(false);
            vault.setBrowserAccess(true);
            vault.setBrowserAccess(false);
        }
        try (SqliteVault vault = open(file)) {
            vault.add(draft("only.example", "in the snapshot"), PasswordPolicy.DEFAULT);
            snapshot(vault);
        }
        Files.copy(there, file, StandardCopyOption.REPLACE_EXISTING);
        try (SqliteVault vault = open(file)) {
            assertEquals(1, vault.entries().size());
            vault.setUpSync(cloud, "two", "Mac");
            assertFalse(removed(vault, old));
            vault.registerDevice(Set.of(old));
            assertTrue(removed(vault, old));
        }
    }

    @Test
    void anotherFolderMarksTheOldIdAtOnce() throws Exception {
        try (SqliteVault vault = open(file)) {
            vault.setUpSync(cloud, "one", "Mac");
            String old = device(vault);
            snapshot(vault);
            edit(vault, "after the snapshot");
            vault.setUpSync(cloud, "two", "Mac mini");
            assertTrue(removed(vault, old));
            assertEquals("Mac mini", label(vault, device(vault)));
            assertEquals(1, snapshot(vault).sequence());
            vault.setUpSync(cloud, "three", "Mac mini");
            String unpublished = device(vault);
            vault.setUpSync(cloud, "four", "Mac mini");
            assertTrue(removed(vault, unpublished));
            assertEquals(4, devices(vault).keys().size());
        }
    }

    /** A restored vault lacks what the old id's snapshot still holds: a mark would make every device ignore that file. */
    @Test
    void afterARestoreTheOldIdIsMarkedOnlyOnceItsSnapshotWasMerged() throws Exception {
        Path backup = dir.resolve("backup.db");
        String old;
        try (SqliteVault vault = open(file)) {
            vault.setUpSync(cloud, "one", "Mac");
            old = device(vault);
            snapshot(vault);
        }
        Files.copy(file, backup);
        try (SqliteVault vault = open(file)) {
            edit(vault, "after the backup");
            snapshot(vault);
        }
        Files.copy(backup, file, StandardCopyOption.REPLACE_EXISTING);
        try (SqliteVault vault = open(file)) {
            vault.registerDevice(Set.of()); // its file is not there (yet)
            String renewed = device(vault);
            assertNotEquals(old, renewed);
            assertFalse(removed(vault, old));
            assertEquals("Mac", label(vault, renewed));
            vault.registerDevice(Set.of("00000001"));
            assertEquals(Set.of(old, renewed), Set.copyOf(devices(vault).keys()), "not an id of this computer");
            vault.registerDevice(Set.of(old)); // it arrived and was merged
            assertTrue(removed(vault, old));
            assertFalse(removed(vault, renewed));
        }
    }

    @Test
    void aSetUpRightAfterARestoreDoesNotMarkTheOldIdEither() throws Exception {
        Path backup = dir.resolve("backup.db");
        String old;
        try (SqliteVault vault = open(file)) {
            vault.setUpSync(cloud, "one", "Mac");
            old = device(vault);
            snapshot(vault);
        }
        Files.copy(file, backup);
        try (SqliteVault vault = open(file)) {
            edit(vault, "after the backup");
        }
        Files.copy(backup, file, StandardCopyOption.REPLACE_EXISTING);
        try (SqliteVault vault = open(file)) {
            vault.setUpSync(cloud, "one", "Mac");
            assertFalse(removed(vault, old));
            vault.registerDevice(Set.of(old));
            assertTrue(removed(vault, old));
        }
    }

    /** Another device removed this computer; a restore, and so a new id, must not undo that. */
    @Test
    void aNewIdDoesNotBringARemovedComputerBack() throws Exception {
        try (SqliteVault vault = open(file)) {
            vault.setUpSync(cloud, "one", "Mac");
            snapshot(vault);
            String old = device(vault);
            Obj state = vault.stateForTest().json();
            vault.rewriteStateForTest(VaultState.parse(LocalMerge.registered(state, "a07e55d2", "iMac", Set.of(old),
                    "2026-12-30T08:00:00Z").canonical()));
            assertThrows(IllegalStateException.class, vault::makeSnapshot);
            assertEquals(Problem.REMOVED, refused(() -> vault.registerDevice(Set.of())));
            assertFalse(vault.syncsWellThrough(cloud.toRealPath(), "one"), "the same folder is a way back");
        }
        Files.delete(config.resolveSibling(config.getFileName().toString().replace(".json", ".hw")));
        try (SqliteVault vault = open(file)) {
            assertEquals(Problem.REMOVED, refused(() -> vault.registerDevice(Set.of())));
            vault.setUpSync(cloud, "one", "Mac"); // on purpose
            assertTrue(vault.syncsWellThrough(cloud.toRealPath(), "one"));
            assertFalse(vault.syncsWellThrough(cloud.toRealPath(), "two"));
            assertFalse(removed(vault, device(vault)));
        }
    }

    // ------------------------------------------------------------------ between the configuration and the commit

    /** Lets the next commit fail: the vault file is not what this instance wrote. */
    private void failingCommit(SqliteVault vault, org.junit.jupiter.api.function.Executable call) throws Exception {
        byte[] good = Files.readAllBytes(file);
        try (java.sql.Connection connection = java.sql.DriverManager.getConnection("jdbc:sqlite:" + file);
             java.sql.Statement statement = connection.createStatement()) {
            statement.executeUpdate("UPDATE vault SET manifest_record = zeroblob(length(manifest_record))");
        }
        assertThrows(RuntimeException.class, call);
        Files.write(file, good);
    }

    @Test
    void aFirstSetUpThatWasNotSavedIsDroppedAndCanBeRepeated() throws Exception {
        Path copy = file.resolveSibling("vault (conflicted copy).db");
        Files.copy(file, copy);
        String device;
        try (SqliteVault vault = open(file)) {
            failingCommit(vault, () -> vault.setUpSync(cloud, "one", "Mac"));
            assertNull(vault.liveStateForTest().syncId());
            assertThrows(IllegalStateException.class, () -> vault.registerDevice(Set.of()));
            edit(vault, "after the failure");
            vault.mergeCopy(copy); // makes a sync id, which is not the one of the set-up
            assertThrows(IllegalStateException.class, () -> vault.registerDevice(Set.of()));
            assertThrows(IllegalStateException.class, vault::makeSnapshot);
            device = device(vault);
        }
        try (SqliteVault vault = open(file)) {
            edit(vault, "the next day");
            assertNotEquals(device, device(vault));
            assertNull(vault.identityForTest().record().folder());
            vault.setUpSync(cloud, "one", "Mac");
            assertEquals(1, snapshot(vault).sequence());
            assertEquals("the next day", vault.entries().getFirst().draft().notes());
        }
    }

    @Test
    void aMoveThatWasNotSavedIsCompletedByTheNextCycle() throws Exception {
        String old;
        String device;
        try (SqliteVault vault = open(file)) {
            vault.setUpSync(cloud, "one", "Mac");
            old = device(vault);
            failingCommit(vault, () -> vault.setUpSync(cloud, "two", "Mac"));
            device = device(vault);
            assertNotEquals(old, device);
            assertThrows(IllegalStateException.class, vault::makeSnapshot, "not registered");
        }
        try (SqliteVault vault = open(file)) {
            vault.registerDevice(Set.of());
            assertEquals(device, device(vault));
            assertEquals("Mac", label(vault, device));
            assertFalse(removed(vault, old));
            assertEquals(1, snapshot(vault).sequence());
        }
    }
}
