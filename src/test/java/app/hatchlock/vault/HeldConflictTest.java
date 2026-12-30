package app.hatchlock.vault;

import app.hatchlock.vault.SlotChangeException.Problem;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Devices that changed the same unlock method while apart: the user decides, and then all agree. */
class HeldConflictTest extends HeldSlots {

    private static ReEntry with(String master) {
        return new ReEntry.Master(secret(master), null);
    }

    private void bothSetAMaster() throws Exception {
        mac.setMaster(reEntry(), secret("the one of the mac"), null);
        pc.setMaster(reEntry(), secret("the one of the pc"), null);
        everywhere();
        assertTrue(only(mac).conflict() && only(mac).possible());
        assertTrue(only(pc).conflict() && only(pc).possible());
    }

    @Test
    void takingTheOtherMasterSettlesItEverywhere() throws Exception {
        bothSetAMaster();
        mac.takeOverMaster(only(mac).token(), secret("the one of the pc"), null);
        assertSettled();
    }

    @Test
    void keepingOnesOwnMasterAsksTheOtherDevice() throws Exception {
        bothSetAMaster();
        String token = only(mac).token();
        assertThrows(WrongMasterException.class, () -> mac.keepOwnSlot(with("the one of the pc"), token));
        assertEquals(token, only(mac).token(), "nothing was decided");
        mac.keepOwnSlot(with("the one of the mac"), token);
        assertEquals(List.of(), mac.heldSlotChanges());
        assertProblem(Problem.GONE, () -> mac.keepOwnSlot(with("the one of the mac"), token));
        everywhere();
        assertFalse(only(pc).conflict(), "the mac decided");
        pc.takeOverMaster(only(pc).token(), secret("the one of the mac"), null);
        assertSettled();
    }

    /** What this device recorded of an entry is used before the decision ends it: the purge must not delete the edit. */
    @Test
    void aPurgeWithoutSyncJustBeforeADecisionDeletesNoUnseenEdit() throws Exception {
        bothSetAMaster();
        SyncedDevices.edit(pc, "a.example", "on the pc");
        mac.close();
        try (SqliteVault old = new SqliteVault(devices.file("mac"), new app.hatchlock.FastTestKdf(), SyncedDevices.RANDOM)) {
            old.unlockVault(secret("the one of the mac"));
            java.util.UUID purged = SyncedDevices.id(old, "a.example");
            old.moveToTrash(purged);
            old.delete(purged);
        }
        reopen(secret("the one of the mac"));
        mac.keepOwnSlot(with("the one of the mac"), only(mac).token());
        everywhere();
        assertEquals("[on the pc]", SyncedDevices.notes(mac, "a.example"));
        assertEquals("[on the pc]", SyncedDevices.notes(pc, "a.example"));
    }

    /** Nothing is left to take over then: a new one on either device ends it. */
    @Test
    void whenBothKeepTheirOwnANewOneSettlesIt() throws Exception {
        bothSetAMaster();
        mac.keepOwnSlot(with("the one of the mac"), only(mac).token());
        pc.keepOwnSlot(with("the one of the pc"), only(pc).token());
        everywhere();
        assertFalse(only(mac).added() || only(mac).possible());
        assertFalse(only(pc).added() || only(pc).possible());
        mac.setMaster(with("the one of the mac"), secret("the last one"), null);
        everywhere();
        assertEquals(List.of(), mac.heldSlotChanges());
        pc.takeOverMaster(only(pc).token(), secret("the last one"), null);
        assertSettled();
    }

    @Test
    void whenBothTakeTheOthersRecoveryCodeANewOneSettlesIt() throws Exception {
        newRecoveryCode(mac, reEntry());
        newRecoveryCode(pc, reEntry());
        everywhere();
        assertTrue(only(mac).conflict());
        mac.confirmSlotChange(reEntry(), only(mac).token());
        pc.confirmSlotChange(reEntry(), only(pc).token());
        everywhere();
        assertFalse(only(mac).added() || only(mac).possible());
        newRecoveryCode(pc, reEntry());
        everywhere();
        mac.confirmSlotChange(reEntry(), only(mac).token());
        assertSettled();
    }

    @Test
    void aPasskeyIsNoConflict() throws Exception {
        mac.changeSlotsForTest(List.of(), List.of(passkey(mac, 1)));
        pc.changeSlotsForTest(List.of(), List.of(passkey(pc, 2)));
        everywhere();
        assertFalse(only(mac).conflict());
        assertProblem(Problem.NOT_POSSIBLE, () -> mac.keepOwnSlot(reEntry(), only(mac).token()));
        mac.confirmSlotChange(reEntry(), only(mac).token());
        pc.confirmSlotChange(reEntry(), only(pc).token());
        assertSettled();
        assertEquals(4, mac.slotsForTest().size());
    }

    /** A third device is offered both masters; after it took one, the other is a conflict. */
    @Test
    void threeDevicesAgree() throws Exception {
        try (SqliteVault tablet = devices.join("tablet", "mac")) {
            devices.cycle(tablet);
            everywhere();
            devices.cycle(tablet);
            mac.setMaster(reEntry(), secret("the one of the mac"), null);
            pc.setMaster(reEntry(), secret("the one of the pc"), null);
            everywhere();
            devices.cycle(tablet);
            List<HeldSlotChange> both = tablet.heldSlotChanges();
            assertEquals(2, both.size());
            assertTrue(both.stream().allMatch(change -> change.added() && change.possible() && !change.conflict()));
            String macs = slot(mac, SlotKind.MASTER).idHex();
            tablet.takeOverMaster(both.stream().filter(c -> c.slot().id().equals(macs)).findFirst().orElseThrow().token(),
                    secret("the one of the mac"), null);
            assertTrue(only(tablet).conflict());
            tablet.keepOwnSlot(with("the one of the mac"), only(tablet).token());
            devices.cycle(tablet);
            everywhere();
            assertEquals(List.of(), mac.heldSlotChanges(), "decided on the tablet");
            pc.takeOverMaster(only(pc).token(), secret("the one of the mac"), null);
            assertSettled();
            devices.cycle(tablet);
            assertEquals(List.of(), tablet.heldSlotChanges());
            assertEquals(Set.copyOf(mac.slotsForTest()), Set.copyOf(tablet.slotsForTest()));
        }
    }
}
