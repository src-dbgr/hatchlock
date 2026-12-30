package app.hatchlock.vault;

import app.hatchlock.crypto.KeyFile;
import app.hatchlock.crypto.Secret;
import app.hatchlock.vault.SlotChangeException.Problem;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** A master passphrase that another device set, taken over by typing it. */
class HeldMasterTest extends HeldSlots {

    private static final String NEW = "a new master passphrase";

    @Test
    void theOldOneOpensUntilTheNewOneIsTypedAndNotAfter() throws Exception {
        Slot old = slot(mac, SlotKind.MASTER);
        pc.setMaster(reEntry(), secret(NEW), null);
        everywhere();
        reopen(SyncedDevices.master());
        HeldSlotChange change = only(mac);
        assertTrue(change.added() && change.possible());
        assertFalse(change.conflict() || change.needsKeyFile() || change.dropsKeyFile());
        assertThrows(WrongMasterException.class, () -> mac.takeOverMaster(change.token(), SyncedDevices.master(), null));
        assertThrows(IllegalArgumentException.class, () -> mac.confirmSlotChange(reEntry(), change.token()));
        assertEquals(old, slot(mac, SlotKind.MASTER));

        mac.takeOverMaster(change.token(), secret(NEW), null);
        assertEquals(slot(pc, SlotKind.MASTER), slot(mac, SlotKind.MASTER));
        assertEquals(Set.of(old.idHex()), removed(mac));
        assertProblem(Problem.GONE, () -> mac.takeOverMaster(change.token(), secret(NEW), null));
        assertSettled();
        assertThrows(WrongMasterException.class, () -> reopen(SyncedDevices.master()));
        mac.unlockVault(secret(NEW));
    }

    /** The recovery sets a new master and a new code in a vault that stays open. */
    @Test
    void aRecoveryIsTakenOverToo() throws Exception {
        String code;
        try (RecoveryCodeOffer offer = pc.offerRecoveryCode(reEntry())) {
            code = new String(offer.text());
            pc.commitRecoveryCode(TestVaults.confirm(offer));
        }
        everywhere();
        mac.confirmSlotChange(reEntry(), only(mac).token());
        assertSettled();
        pc.lockVault();
        try (RecoveryCodeOffer offer = pc.startRecovery(code.toCharArray())) {
            pc.finishRecovery(secret(NEW), null, TestVaults.confirm(offer));
        }
        everywhere();
        assertEquals(2, mac.heldSlotChanges().size());
        mac.confirmSlotChange(reEntry(), mac.heldSlotChanges().getLast().token());
        mac.takeOverMaster(only(mac).token(), secret(NEW), null);
        assertSettled();
    }

    @Test
    void aKeyFileIsAskedForAndItsLossIsShown() throws Exception {
        KeyFile keyFile = KeyFile.generate(SyncedDevices.RANDOM);
        pc.setMaster(reEntry(), SyncedDevices.master(), keyFile);
        everywhere();
        HeldSlotChange change = only(mac);
        assertTrue(change.needsKeyFile());
        assertThrows(KeyFileRequiredException.class,
                () -> mac.takeOverMaster(change.token(), SyncedDevices.master(), null));
        assertThrows(WrongKeyFileException.class, () -> mac.takeOverMaster(change.token(), SyncedDevices.master(),
                KeyFile.generate(SyncedDevices.RANDOM)));
        mac.takeOverMaster(change.token(), SyncedDevices.master(), keyFile);
        assertSettled();

        pc.setMaster(new ReEntry.Master(SyncedDevices.master(), keyFile), SyncedDevices.master(), null);
        everywhere();
        assertTrue(only(mac).dropsKeyFile());
        assertFalse(only(mac).needsKeyFile());
    }

    /** It opens with what the user types, but not to the key of this vault: they could never unlock it again. */
    @Test
    void aSlotWithAnotherKeyNeverReplacesTheMaster() throws Exception {
        Slot planted = pc.masterSlotForTest(secret(NEW), Secret.wrap(new byte[64]));
        pc.changeSlotsForTest(List.of(slot(pc, SlotKind.MASTER)), List.of(planted));
        everywhere();
        HeldSlotChange change = only(mac);
        List<Slot> before = mac.slotsForTest();
        assertThrows(WrongMasterException.class, () -> mac.takeOverMaster(change.token(), secret(NEW), null));
        assertEquals(before, mac.slotsForTest());
    }
}
