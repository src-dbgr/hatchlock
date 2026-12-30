package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.sync.SyncModel.PendingSlot;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.function.Consumer;

import static app.hatchlock.vault.SyncedDevices.device;
import static app.hatchlock.vault.SyncedDevices.draft;
import static app.hatchlock.vault.SyncedDevices.edit;
import static app.hatchlock.vault.SyncedDevices.id;
import static app.hatchlock.vault.SyncedDevices.notes;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The sync index of a vault (concept folder-sync 5.5, 5.8 step 4): entries purged by a version without sync, and unlock
 * methods that wait for the user. Wherever the vault may not be the one that the index describes, a purge gets no vector:
 * a wrong one could delete an edit that nobody saw.
 */
class SyncIndexTest {

    @TempDir
    Path dir;
    private SyncedDevices devices;
    private SqliteVault mac;
    private SqliteVault pc;
    private UUID purged;

    /** Two devices that know each other; the mac has merged and published last. */
    @BeforeEach
    void twoDevices() throws Exception {
        devices = new SyncedDevices(dir);
        mac = devices.first("mac", "a.example", "b.example");
        pc = devices.join("pc", "mac");
        devices.cycle(pc);
        devices.cycle(mac);
        pc.mergeSnapshots(devices.pullAll(pc));
        purged = id(mac, "a.example");
    }

    @AfterEach
    void close() {
        mac.close();
        pc.close();
    }

    private static Path beside(Path config, String suffix) {
        return config.resolveSibling(config.getFileName().toString().replace(".json", suffix));
    }

    /** The mac's local configuration; the mac is closed. */
    private Path config() {
        try (VaultLock lock = VaultLock.acquire(devices.file("mac"))) {
            return lock.syncConfig();
        }
    }

    /** Closes the mac, lets a version without sync write its vault, and opens it again. */
    private void withoutSync(Consumer<SqliteVault> change) throws Exception {
        mac.close();
        try (SqliteVault old = new SqliteVault(devices.file("mac"), new FastTestKdf(), SyncedDevices.RANDOM)) {
            old.unlockVault(SyncedDevices.master());
            change.accept(old);
        }
        mac = SyncedDevices.open(devices.file("mac"));
    }

    private void purge(SqliteVault vault) {
        vault.moveToTrash(purged);
        vault.delete(purged);
    }

    private boolean purgeHasAVector() {
        return mac.tombstoneForTest(purged.toString()).ext().has("sync");
    }

    private void assertFallback() throws Exception {
        assertFalse(purgeHasAVector());
        mac.mergeSnapshots(List.of());
        assertFalse(purgeHasAVector());
    }

    // ------------------------------------------------------------------ purges without sync

    @Test
    void anEditThatAPurgeWithoutSyncHasNotSeenSurvives() throws Exception {
        edit(pc, "a.example", "on the pc");
        withoutSync(this::purge); // later than the edit, with a larger rev: the fallback would delete it
        mac.mergeSnapshots(List.of(devices.pull(mac, devices.publish(pc))));
        assertTrue(purgeHasAVector());
        assertEquals("[on the pc]", notes(mac, "a.example"));
        mac.registerDevice(Set.of());
        pc.mergeSnapshots(List.of(devices.pull(pc, devices.publish(mac))));
        assertEquals("[on the pc]", notes(pc, "a.example"));
        assertEquals(mac.logicalEntriesForTest(), pc.logicalEntriesForTest());
    }

    @Test
    void aPurgeWithoutSyncDeletesWhatItHasSeen() throws Exception {
        withoutSync(this::purge);
        mac.mergeSnapshots(List.of(devices.pull(mac, device(pc) + ".hlsync")));
        assertTrue(purgeHasAVector());
        pc.mergeSnapshots(List.of(devices.pull(pc, devices.publish(mac))));
        assertEquals("[]", notes(pc, "a.example"));
    }

    @Test
    void aManualMergeUsesTheIndexToo() throws Exception {
        mac.close();
        Path copy = Files.copy(devices.file("mac"), dir.resolve("copy.db"));
        mac = SyncedDevices.open(devices.file("mac"));
        withoutSync(this::purge);
        mac.mergeCopy(copy);
        assertTrue(purgeHasAVector());
        assertEquals("[]", notes(mac, "a.example"));
    }

    /** The copy brings an entry and nothing for the state record: only the new nonce tells the vaults apart. */
    @Test
    void aManualMergeTiesItsIndexToItsCommit() throws Exception {
        edit(pc, "a.example", "on the pc");
        Path copy = Files.copy(devices.file("pc"), dir.resolve("copy.db"));
        mac.close();
        Path before = Files.copy(devices.file("mac"), dir.resolve("before.db"));
        mac = SyncedDevices.open(devices.file("mac"));
        String device = device(mac);
        JsonValue.Obj state = mac.stateForTest().json();
        SyncIndexFile.Index old = mac.syncIndexForTest();
        assertEquals(1, mac.mergeCopy(copy).updated());
        assertEquals(state, mac.stateForTest().json());
        SyncIndexFile.Index index = mac.syncIndexForTest();
        assertFalse(java.util.Arrays.equals(old.state(), index.state()));
        String vector = new String(index.vectorsOf(Set.of(purged.toString())).get(purged.toString()), UTF_8);
        assertTrue(vector.contains("\"" + device(pc) + "\":1"), vector);

        // a crash before the commit: the vault as it was, beside the new index
        byte[] ahead = index.raw();
        mac.close();
        Path file = beside(config(), ".idx");
        Files.copy(before, devices.file("mac"), StandardCopyOption.REPLACE_EXISTING);
        Path high = beside(config(), ".hw"); // the commit raised it; without that commit it is as it was before
        Files.writeString(high, app.hatchlock.sync.HighWater.parse(Files.readString(high)) instanceof app.hatchlock.sync.HighWater h
                ? new app.hatchlock.sync.HighWater(h.device(), h.epoch(), h.sequence(), h.given(), h.generation() - 1).toText() : "");
        withoutSync(this::purge);
        assertEquals(device, device(mac), "only the state record tells");
        assertArrayEquals(ahead, Files.readAllBytes(file));
        assertFallback();
    }

    /** As after a crash between the index and the commit, or with a backup. The generation catches up. */
    @Test
    void aVaultFromBeforeTheIndexGetsNoVectors() throws Exception {
        mac.close();
        Path backup = Files.copy(devices.file("mac"), dir.resolve("backup.db"));
        mac = SyncedDevices.open(devices.file("mac"));
        edit(pc, "a.example", "on the pc");
        mac.mergeSnapshots(List.of(devices.pull(mac, devices.publish(pc))));
        long later = mac.generationForTest();
        mac.close();
        Files.copy(backup, devices.file("mac"), StandardCopyOption.REPLACE_EXISTING);
        mac = SyncedDevices.open(devices.file("mac"));
        withoutSync(old -> {
            while (old.generationForTest() <= later) {
                old.add(draft("more.example", ""), PasswordPolicy.DEFAULT);
            }
            purge(old);
        });
        assertFallback();
    }

    /** Two files that merged the same snapshots say the same of them, but only one has the edits of its computer. */
    @Test
    void theIndexOfAnotherForkIsNotUsed() throws Exception {
        edit(pc, "b.example", "on the pc");
        var pulled = devices.pull(mac, devices.publish(pc));
        mac.close();
        Path config = config();
        List<Path> all = List.of(devices.file("mac"), config, beside(config, ".hw"), beside(config, ".idx"));
        for (Path path : all) {
            Files.copy(path, dir.resolve("saved " + path.getFileName()));
        }
        mac = SyncedDevices.open(devices.file("mac"));
        mac.mergeSnapshots(List.of(pulled));
        mac.close();
        Path fork = Files.copy(beside(config, ".idx"), dir.resolve("fork.idx"));
        for (Path path : all) {
            Files.copy(dir.resolve("saved " + path.getFileName()), path, StandardCopyOption.REPLACE_EXISTING);
        }
        mac = SyncedDevices.open(devices.file("mac"));
        String device = device(mac);
        mac.mergeSnapshots(List.of(pulled));
        withoutSync(this::purge);
        mac.close();
        Files.copy(fork, beside(config, ".idx"), StandardCopyOption.REPLACE_EXISTING);
        mac = SyncedDevices.open(devices.file("mac"));
        assertFallback();
        assertEquals(device, device(mac), "only the state record tells");
    }

    @Test
    void anEntryEditedAfterTheIndexGetsNoVector() throws Exception {
        edit(mac, "a.example", "after the index");
        withoutSync(this::purge);
        assertFallback();
    }

    @Test
    void aChangedStateEndsTheIndex() throws Exception {
        mac.setCardNumberHint(false);
        withoutSync(this::purge);
        assertFallback();
    }

    /** The counters of the old id may stand for two contents: this computer went back with all its files. */
    @Test
    void aMergeThatTakesANewIdUsesNoVectors() throws Exception {
        mac.close();
        Path config = config();
        List<Path> all = List.of(devices.file("mac"), config, beside(config, ".hw"), beside(config, ".idx"));
        for (Path path : all) {
            Files.copy(path, dir.resolve("saved " + path.getFileName()));
        }
        mac = SyncedDevices.open(devices.file("mac"));
        edit(mac, "b.example", "lost here");
        pc.mergeSnapshots(List.of(devices.pull(pc, devices.publish(mac))));
        mac.close();
        for (Path path : all) {
            Files.copy(dir.resolve("saved " + path.getFileName()), path, StandardCopyOption.REPLACE_EXISTING);
        }
        mac = SyncedDevices.open(devices.file("mac"));
        withoutSync(this::purge);
        assertTrue(mac.mergeSnapshots(List.of(devices.pull(mac, devices.publish(pc)))).newId());
        assertFalse(purgeHasAVector());
    }

    // ------------------------------------------------------------------ files that fail

    /** A folder in its place: the index can neither be read nor written. */
    @Test
    void onlyAMergeOfSnapshotsNeedsTheIndex() throws Exception {
        mac.close();
        Path copy = Files.copy(devices.file("mac"), dir.resolve("copy.db"));
        try (SqliteVault old = new SqliteVault(copy, new FastTestKdf(), SyncedDevices.RANDOM)) {
            old.unlockVault(SyncedDevices.master());
            old.add(draft("copy.example", ""), PasswordPolicy.DEFAULT);
        }
        Path index = beside(config(), ".idx");
        Files.delete(index);
        Files.createDirectories(index.resolve("in the way"));
        mac = SyncedDevices.open(devices.file("mac"));
        String device = device(mac);
        edit(pc, "a.example", "on the pc");
        String name = devices.publish(pc);
        long before = mac.generationForTest();
        assertThrows(VaultStorageException.class, () -> mac.mergeSnapshots(List.of(devices.pull(mac, name))));
        assertEquals(before, mac.generationForTest(), "nothing was written");
        assertEquals("[one]", notes(mac, "a.example"));

        assertEquals(1, mac.mergeCopy(copy).added());
        devices.publish(mac);
        Files.delete(index.resolve("in the way"));
        Files.delete(index);
        mac.mergeSnapshots(List.of(devices.pull(mac, name)));
        assertEquals("[on the pc]", notes(mac, "a.example"));
        mac.close();
        mac = SyncedDevices.open(devices.file("mac"));
        assertEquals(device, device(mac), "the failure cost no id");
    }

    @Test
    void anIndexThatCannotBeReadIsNotReplaced() throws Exception {
        mac.close();
        Path index = beside(config(), ".idx");
        Files.delete(index);
        try {
            Files.createSymbolicLink(index, index.getFileName()); // a link to itself: an error, not "no file"
        } catch (UnsupportedOperationException | java.io.IOException e) {
            org.junit.jupiter.api.Assumptions.abort("no symbolic links here");
        }
        mac = SyncedDevices.open(devices.file("mac"));
        devices.publish(mac);
        assertTrue(Files.isSymbolicLink(index));
        assertThrows(VaultStorageException.class, () -> mac.mergeSnapshots(List.of()));
        Files.delete(index);
    }

    /** What the manual merge took over is not in the index; the purge must not get the vector from before it. */
    @Test
    void aManualMergeEndsAnIndexThatItCannotRead() throws Exception {
        edit(pc, "a.example", "on the pc");
        Path copy = Files.copy(devices.file("pc"), dir.resolve("copy.db"));
        mac.close();
        Path index = beside(config(), ".idx");
        byte[] before = Files.readAllBytes(index);
        Files.delete(index);
        try {
            Files.createSymbolicLink(index, index.getFileName());
        } catch (UnsupportedOperationException | java.io.IOException e) {
            org.junit.jupiter.api.Assumptions.abort("no symbolic links here");
        }
        mac = SyncedDevices.open(devices.file("mac"));
        assertEquals(1, mac.mergeCopy(copy).updated());
        Files.delete(index);
        Files.write(index, before);
        withoutSync(this::purge);
        assertFallback();
        mac.mergeSnapshots(List.of(devices.pull(mac, devices.publish(pc))));
        assertEquals("[]", notes(mac, "a.example"), "the purge had seen the pc's edit");
    }

    @Test
    void leftoversOfAKilledRunGo() throws Exception {
        mac.close();
        Path index = beside(config(), ".idx");
        Path left = Files.write(index.resolveSibling("." + index.getFileName() + "-" + UUID.randomUUID() + ".tmp"), new byte[9]);
        Path other = Files.write(index.resolveSibling(".other.idx-" + UUID.randomUUID() + ".tmp"), new byte[9]);
        mac = SyncedDevices.open(devices.file("mac"));
        devices.publish(mac);
        assertFalse(Files.exists(left));
        assertTrue(Files.exists(other), "another vault's");
    }

    /** Another program writes the vault just before the commit. */
    @Test
    void aMergeThatDoesNotCommitLeavesTheOldIndex() throws Exception {
        edit(pc, "a.example", "on the pc");
        String name = devices.publish(pc);
        mac.close();
        Path index = beside(config(), ".idx");
        mac = SyncedDevices.open(devices.file("mac"));
        byte[] before = Files.readAllBytes(index);
        try (SqliteVault other = new SqliteVault(devices.file("mac"), new FastTestKdf(), SyncedDevices.RANDOM)) {
            other.unlockVault(SyncedDevices.master());
            other.add(draft("other.example", ""), PasswordPolicy.DEFAULT);
        }
        assertThrows(VaultStorageException.class, () -> mac.makeSnapshot());
        assertArrayEquals(before, Files.readAllBytes(index));
        assertThrows(VaultStorageException.class, () -> mac.mergeSnapshots(List.of(devices.pull(mac, name))));
        assertArrayEquals(before, Files.readAllBytes(index));
    }

    @Test
    void theIndexFollowsARenamedVault() throws Exception {
        mac.close();
        Path from = config();
        byte[] index = Files.readAllBytes(beside(from, ".idx"));
        Path to = from.resolveSibling("renamed.json");
        DeviceIdentity.follow(from, to);
        assertArrayEquals(index, Files.readAllBytes(beside(to, ".idx")));
        assertFalse(Files.exists(beside(from, ".idx")));
        Files.write(from, new byte[] {1}); // a vault that never had one, renamed to the same name
        DeviceIdentity.follow(from, to);
        assertFalse(Files.exists(beside(to, ".idx")));
        mac = SyncedDevices.open(devices.file("mac"));
    }

    // ------------------------------------------------------------------ unlock methods that wait for the user

    private static Slot passkey(SqliteVault vault, int n) {
        return vault.slotForTest(SlotKind.PASSKEY, new SlotParams.Passkey(new byte[] {(byte) n}, new byte[32]).encode());
    }

    private List<PendingSlot> pending() {
        SnapshotsOutcome outcome = mac.mergeSnapshots(List.of());
        assertEquals(mac.slotsForTest().stream().map(Slot::idHex).sorted().toList(), outcome.slots().live());
        return outcome.slots().pending();
    }

    private void sync(SqliteVault from, SqliteVault to) throws Exception {
        from.mergeSnapshots(List.of());
        to.mergeSnapshots(List.of(devices.pull(to, devices.publish(from))));
    }

    @Test
    void aNewUnlockMethodWaitsUntilItsDeviceRemovesIt() throws Exception {
        Slot added = passkey(pc, 1);
        List<PendingSlot> expected = List.of(new PendingSlot("add", added.idHex(), 2, List.of(device(pc))));
        pc.changeSlotsForTest(List.of(), List.of(added));
        sync(pc, mac);
        assertEquals(expected, pending());
        devices.publish(mac);
        mac.close();
        mac = SyncedDevices.open(devices.file("mac"));
        assertEquals(expected, pending(), "after a publish and an unlock");
        edit(pc, "a.example", "something else");
        sync(pc, mac);
        assertEquals(expected, pending(), "once");

        Slot second = passkey(pc, 2);
        pc.changeSlotsForTest(List.of(added), List.of(second));
        sync(pc, mac);
        assertEquals(List.of(new PendingSlot("add", second.idHex(), 2, List.of(device(pc)))), pending());
    }

    @Test
    void ofTwoSnapshotsOfADeviceTheLaterOneCounts() throws Exception {
        try (SqliteVault tablet = devices.join("tablet", "mac")) {
            pc.changeSlotsForTest(List.of(), List.of(passkey(pc, 1)));
            pc.mergeSnapshots(List.of());
            String name = devices.publish(pc);
            List<app.hatchlock.sync.ExchangeFolder.Pulled> onMac = new java.util.ArrayList<>(List.of(devices.pull(mac, name)));
            List<app.hatchlock.sync.ExchangeFolder.Pulled> onTablet = new java.util.ArrayList<>(List.of(devices.pull(tablet, name)));
            Slot second = passkey(pc, 2);
            pc.changeSlotsForTest(List.of(), List.of(second));
            pc.mergeSnapshots(List.of());
            devices.publish(pc);
            onMac.add(devices.pull(mac, name));
            onTablet.addFirst(devices.pull(tablet, name));
            assertEquals(2, mac.mergeSnapshots(onMac).slots().pending().size());
            assertEquals(2, tablet.mergeSnapshots(onTablet).slots().pending().size());
        }
    }

    @Test
    void theHeldSlotIsKeptAsItIsStored() throws Exception {
        Slot added = passkey(pc, 1);
        pc.changeSlotsForTest(List.of(), List.of(added));
        sync(pc, mac);
        SyncIndexFile.Held held = mac.syncIndexForTest().held().get(device(pc));
        assertEquals(List.of(added), held.added());
        assertTrue(held.at().startsWith("20"));
        mac.changeSlotsForTest(List.of(), List.of(added)); // as a confirmation will do
        assertEquals(List.of(), pending());
    }

    @Test
    void anUnlockMethodRemovedElsewhereWaitsToo() throws Exception {
        Slot shared = passkey(mac, 1);
        mac.changeSlotsForTest(List.of(), List.of(shared));
        sync(mac, pc);
        pc.changeSlotsForTest(List.of(), List.of(shared));
        pc.mergeSnapshots(List.of());
        pc.changeSlotsForTest(List.of(shared), List.of());
        sync(pc, mac);
        List<PendingSlot> expected = List.of(new PendingSlot("remove", shared.idHex(), 2, List.of(device(pc))));
        assertEquals(expected, pending());
        assertEquals(expected, pending());
        mac.changeSlotsForTest(List.of(shared), List.of());
        assertEquals(List.of(), pending());
    }

    /** A restored computer marks its old id, whose last snapshot may have brought the only copy of a new recovery slot. */
    @Test
    void whatARemovedDeviceBroughtStillWaits() throws Exception {
        Slot added = passkey(pc, 1);
        pc.changeSlotsForTest(List.of(), List.of(added));
        sync(pc, mac);
        String before = new String(mac.stateForTest().json().canonical(), UTF_8);
        String after = before.replaceFirst("\"" + device(pc) + "\":\\{\"label\":[^}]*}",
                "\"" + device(pc) + "\":{\"removed\":\"2026-12-30T00:00:00Z\"}");
        assertNotEquals(before, after);
        mac.rewriteStateForTest(VaultState.parse(after.getBytes(UTF_8)));
        assertEquals(1, pending().size());
    }
}
