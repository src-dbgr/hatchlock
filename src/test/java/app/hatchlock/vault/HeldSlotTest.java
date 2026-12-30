package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.vault.SlotChangeException.Problem;
import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import static app.hatchlock.vault.SyncedDevices.device;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Passkeys, device slots and recovery codes of another device, taken over once the user says so. */
class HeldSlotTest extends HeldSlots {

    @Test
    void anAddedPasskeyWaitsAndIsTakenOverAsItIsStored() throws Exception {
        Slot added = passkey(pc, 1);
        pc.changeSlotsForTest(List.of(), List.of(added));
        everywhere();
        HeldSlotChange change = only(mac);
        assertTrue(change.added() && change.possible());
        assertFalse(change.conflict() || change.needsKeyFile() || change.dropsKeyFile());
        assertEquals(added.idHex(), change.slot().id());
        assertEquals("test", change.slot().label());
        assertEquals(device(pc), change.from().getFirst().device());
        assertEquals("pc", change.from().getFirst().label());
        assertTrue(change.from().getFirst().at().startsWith("20"));
        assertEquals(2, mac.slotsForTest().size(), "never without the user");

        assertThrows(WrongMasterException.class,
                () -> mac.confirmSlotChange(new ReEntry.Master(secret("another passphrase"), null), change.token()));
        assertEquals(change, only(mac));
        mac.confirmSlotChange(reEntry(), change.token());
        assertTrue(mac.slotsForTest().contains(added));
        assertTrue(mac.syncIndexForTest().held().get(device(pc)).added().contains(added),
                "after a crash between the index and the commit it would still wait");
        assertProblem(Problem.GONE, () -> mac.confirmSlotChange(reEntry(), change.token()));
        assertSettled();
        reopen(SyncedDevices.master());
        assertTrue(mac.slotsForTest().contains(added));
    }

    @Test
    void aConfirmationIsPublished() throws Exception {
        pc.changeSlotsForTest(List.of(), List.of(passkey(pc, 1)));
        everywhere();
        assertFalse(mac.syncView().unpublished());
        mac.confirmSlotChange(reEntry(), only(mac).token());
        assertTrue(mac.syncView().unpublished());
    }

    @Test
    void aRemovedPasskeyWaitsToo() throws Exception {
        Slot shared = passkey(mac, 1);
        mac.changeSlotsForTest(List.of(), List.of(shared));
        everywhere();
        pc.confirmSlotChange(reEntry(), only(pc).token());
        pc.changeSlotsForTest(List.of(shared), List.of());
        everywhere();
        HeldSlotChange change = only(mac);
        assertFalse(change.added());
        assertTrue(change.possible());
        assertEquals("pc", change.from().getFirst().label());
        mac.confirmSlotChange(reEntry(), change.token());
        assertFalse(mac.slotsForTest().contains(shared));
        assertSettled();
    }

    @Test
    void aNewRecoveryCodeReplacesTheOldOneAndOneOnOffer() throws Exception {
        Slot old = slot(mac, SlotKind.RECOVERY);
        newRecoveryCode(pc, reEntry());
        everywhere();
        HeldSlotChange change = only(mac);
        assertTrue(change.possible());
        assertFalse(change.conflict());
        try (RecoveryCodeOffer offer = mac.offerRecoveryCode(reEntry())) {
            mac.confirmSlotChange(reEntry(), change.token());
            assertThrows(RecoveryCodeExpiredException.class, () -> mac.commitRecoveryCode(TestVaults.confirm(offer)));
        }
        assertEquals(slot(pc, SlotKind.RECOVERY), slot(mac, SlotKind.RECOVERY));
        assertEquals(Set.of(old.idHex()), removed(mac));
        assertSettled();
    }

    /** The user sees one slot; before the answer the same device publishes another one under its id. */
    @Test
    void onlyWhatTheUserSawIsTakenOver() throws Exception {
        Slot shown = passkey(pc, 1);
        pc.changeSlotsForTest(List.of(), List.of(shown));
        everywhere();
        String token = only(mac).token();
        Slot other = passkey(pc, 2);
        Slot planted = new Slot(shown.id(), shown.kind(), other.params(), other.wrapped(), shown.meta());
        pc.changeSlotsForTest(List.of(shown), List.of(planted));
        // as if it had never been removed
        String state = new String(pc.stateForTest().json().canonical(), UTF_8);
        pc.rewriteStateForTest(VaultState.parse(state.replace("\"" + shown.idHex() + "\"", "\"" + "0".repeat(32) + "\"").getBytes(UTF_8)));
        devices.publish(pc);
        mac.mergeSnapshots(devices.pullAll(mac));
        assertEquals(shown.idHex(), only(mac).slot().id());
        assertProblem(Problem.GONE, () -> mac.confirmSlotChange(reEntry(), token));
        assertEquals(2, mac.slotsForTest().size());
    }

    @Test
    void theMasterIsNeverOnlyRemoved() throws Exception {
        Slot passkey = passkey(mac, 1);
        mac.changeSlotsForTest(List.of(), List.of(passkey));
        everywhere();
        pc.confirmSlotChange(reEntry(), only(pc).token());
        pc.changeSlotsForTest(List.of(slot(pc, SlotKind.MASTER)), List.of());
        everywhere();
        HeldSlotChange change = only(mac);
        assertEquals("master", change.slot().kind());
        assertFalse(change.added() || change.possible());
        assertProblem(Problem.NOT_POSSIBLE, () -> mac.confirmSlotChange(reEntry(), change.token()));
        reopen(SyncedDevices.master());
    }

    /** Taken over, it would make the vault read-only for this version. */
    @Test
    void aSlotOfANewerVersionIsNotTakenOver() throws Exception {
        byte[] params = passkey(pc, 1).params();
        params[0] = 9;
        Slot newer = pc.slotForTest(SlotKind.PASSKEY, params);
        mac.holdSlotForTest(device(pc), newer);
        HeldSlotChange change = only(mac);
        assertTrue(change.slot().newer());
        assertFalse(change.possible());
        assertProblem(Problem.NOT_POSSIBLE, () -> mac.confirmSlotChange(reEntry(), change.token()));
    }

    @Test
    void aRemovalWithoutSyncJustBeforeStillTravels() throws Exception {
        Slot shared = passkey(mac, 1);
        mac.changeSlotsForTest(List.of(), List.of(shared));
        everywhere();
        pc.confirmSlotChange(reEntry(), only(pc).token());
        Slot second = passkey(pc, 2);
        pc.changeSlotsForTest(List.of(), List.of(second));
        everywhere();
        mac.close();
        try (SqliteVault old = new SqliteVault(devices.file("mac"), new FastTestKdf(), SyncedDevices.RANDOM)) {
            old.unlockVault(SyncedDevices.master());
            old.changeSlotsForTest(List.of(shared), List.of());
        }
        mac = SyncedDevices.open(devices.file("mac"));
        mac.confirmSlotChange(reEntry(), only(mac).token());
        assertTrue(removed(mac).contains(shared.idHex()));
        everywhere();
        assertEquals(shared.idHex(), only(pc).slot().id());
        assertFalse(only(pc).added());
    }

    @Test
    void anUnreadableIndexIsAnErrorAndNoEmptyList() throws Exception {
        pc.changeSlotsForTest(List.of(), List.of(passkey(pc, 1)));
        everywhere();
        mac.close();
        Path index;
        try (VaultLock lock = VaultLock.acquire(devices.file("mac"))) {
            Path config = lock.syncConfig();
            index = config.resolveSibling(config.getFileName().toString().replace(".json", ".idx"));
        }
        mac = SyncedDevices.open(devices.file("mac"));
        org.junit.jupiter.api.Assumptions.assumeTrue(index.toFile().setReadable(false) && !Files.isReadable(index));
        assertThrows(VaultStorageException.class, mac::heldSlotChanges);
        assertTrue(index.toFile().setReadable(true));
        only(mac);
    }

    /** A confirmation is no reason to publish what came after it as it is, if no file can be merged. */
    @Test
    void aChangeAfterAConfirmationIsRecordedThoughNoFileCanBeMerged() throws Exception {
        pc.changeSlotsForTest(List.of(), List.of(passkey(pc, 1)));
        everywhere();
        mac.confirmSlotChange(reEntry(), only(mac).token());
        Slot old = slot(mac, SlotKind.MASTER);
        mac.setMaster(reEntry(), secret("a new master passphrase"), null);
        SyncedDevices.edit(pc, "a.example", "on the pc");
        var file = devices.pull(mac, devices.publish(pc));
        VaultRepository.Records own = new VaultRepository(devices.file("mac"), true).records();
        HeapCheck.setForTest(() -> 0, () -> SqliteVault.mergeRecordCost(own.count(), own.bytes()) * 5 / 4 + 50_000);
        try {
            SnapshotsOutcome outcome = mac.mergeSnapshots(List.of(file));
            assertEquals(List.of(SnapshotsOutcome.Verdict.NO_MEMORY), SyncedDevices.verdicts(outcome));
            assertEquals(List.of(), outcome.slots().pending());
        } finally {
            HeapCheck.resetForTest();
        }
        assertTrue(removed(mac).contains(old.idHex()));
        pc.mergeSnapshots(List.of(devices.pull(pc, devices.publish(mac))));
        assertFalse(only(pc).conflict());
    }

    @Test
    void aComputerThatWasRemovedDecidesNothing() throws Exception {
        pc.changeSlotsForTest(List.of(), List.of(passkey(pc, 1)));
        everywhere();
        String token = only(mac).token();
        String before = new String(mac.stateForTest().json().canonical(), UTF_8);
        String after = before.replaceFirst("\"" + device(mac) + "\":\\{\"label\":[^}]*}",
                "\"" + device(mac) + "\":{\"removed\":\"2026-12-30T00:00:00Z\"}");
        assertFalse(before.equals(after));
        mac.rewriteStateForTest(VaultState.parse(after.getBytes(UTF_8)));
        assertThrows(app.hatchlock.sync.SyncSetupException.class, () -> mac.confirmSlotChange(reEntry(), token));
    }

    /** With 64 removals recorded; then with 64 of which the vault does not know the last yet. */
    @Test
    void aFullListOfRemovalsRefusesAndChangesNothing() throws Exception {
        Slot extra = passkey(mac, 1);
        mac.changeSlotsForTest(List.of(), List.of(extra));
        newRecoveryCode(pc, reEntry());
        everywhere();
        HeldSlotChange change = mac.heldSlotChanges().stream().filter(c -> c.slot().kind().equals("recovery")).findFirst()
                .orElseThrow();
        List<String> ids = new ArrayList<>(removed(mac));
        for (int i = 0; ids.size() < 64; i++) {
            ids.add(String.format("%032x", i));
        }
        String list = String.join("\",\"", ids.stream().sorted().toList());
        String state = new String(mac.stateForTest().json().canonical(), UTF_8);
        mac.rewriteStateForTest(VaultState.parse(
                state.replaceFirst("\"removedSlots\":\\[[^]]*]", "\"removedSlots\":[\"" + list + "\"]").getBytes(UTF_8)));
        assertEquals(64, removed(mac).size());
        mac.changeSlotsForTest(List.of(extra), List.of());
        List<Slot> before = mac.slotsForTest();
        assertProblem(Problem.REMOVED_FULL, () -> mac.confirmSlotChange(reEntry(), change.token()));
        assertEquals(before, mac.slotsForTest());
        assertEquals(change.token(), only(mac).token());
    }

    @Test
    void aVaultThatDoesNotSyncHoldsNothing() throws Exception {
        try (SqliteVault alone = SqliteVault.open(dir.resolve("alone.db"), new FastTestKdf(), SyncedDevices.RANDOM)) {
            TestVaults.create(alone, SyncedDevices.master());
            assertThrows(IllegalStateException.class, alone::heldSlotChanges);
        }
    }
}
