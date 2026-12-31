package app.hatchlock.vault;

import app.hatchlock.vault.SqliteVault.MasterAtUnlock;
import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** The list of held unlock methods is read once, follows every change, and tells when it may be another one. */
class HeldListTest extends HeldSlots {

    private int news;

    private void listen() {
        mac.syncEvents(new SqliteVault.SyncEvents() {
            @Override
            public void unlocked() {
            }

            @Override
            public void committed() {
            }

            @Override
            public void merged() {
            }

            @Override
            public void slotChanges() {
                news++;
            }

            @Override
            public void locked() {
            }
        });
    }

    private Path index() {
        try (VaultLock lock = VaultLock.acquire(devices.file("mac"))) {
            Path config = lock.syncConfig();
            return config.resolveSibling(config.getFileName().toString().replace(".json", ".idx"));
        }
    }

    @Test
    void theIndexIsReadOnceInAnUnlock() throws Exception {
        pc.changeSlotsForTest(List.of(), List.of(passkey(pc, 1)));
        everywhere();
        mac.close();
        Path index = index();
        mac = SyncedDevices.open(devices.file("mac"));
        HeldSlotChange change = only(mac);
        byte[] content = Files.readAllBytes(index);
        Files.delete(index);
        assertEquals(change, only(mac), "from memory");
        mac.lockVault();
        assertThrows(IllegalStateException.class, mac::heldSlotChanges);
        mac.unlockVault(SyncedDevices.master());
        assertEquals(List.of(), mac.heldSlotChanges(), "a lock forgets it");
        Files.write(index, content);
        mac.lockVault();
        mac.unlockVault(SyncedDevices.master());
        assertEquals(change, only(mac));
    }

    @Test
    void itTellsWhenItIsAnotherOne() throws Exception {
        listen();
        SyncedDevices.edit(pc, "a.example", "an edit");
        everywhere();
        assertEquals(0, news, "an entry is no unlock method");

        pc.changeSlotsForTest(List.of(), List.of(passkey(pc, 1)));
        everywhere();
        assertNotEquals(0, news);
        devices.cycle(mac); // the time of the last file of the pc is part of the list
        news = 0;
        List<HeldSlotChange> known = mac.heldSlotChanges();
        SyncedDevices.edit(mac, "a.example", "another edit");
        devices.cycle(mac);
        assertEquals(known, mac.heldSlotChanges());
        assertEquals(0, news, "nor is a publish");

        mac.confirmSlotChange(reEntry(), only(mac).token());
        assertEquals(List.of(), mac.heldSlotChanges());
        assertEquals(mac.heldInIndexForTest(), mac.heldSlotChanges());
        assertEquals(1, news);
    }

    /** The own new recovery code turns the one that waits into a conflict, without a merge. */
    @Test
    void anOwnChangeIsJudgedAtOnce() throws Exception {
        newRecoveryCode(pc, reEntry());
        everywhere();
        assertEquals(false, only(mac).conflict());
        listen();
        newRecoveryCode(mac, reEntry());
        assertEquals(1, news);
        assertEquals(true, only(mac).conflict());
        assertEquals(mac.heldInIndexForTest(), mac.heldSlotChanges());
    }

    @Test
    void leavingEndsIt() throws Exception {
        pc.changeSlotsForTest(List.of(), List.of(passkey(pc, 1)));
        everywhere();
        only(mac);
        mac.forgetSync(mac.syncToken());
        assertThrows(IllegalStateException.class, mac::heldSlotChanges);
        assertEquals(false, mac.isSyncing());
    }

    /** "Still the old one for a re-entry" is wrong once the vault has another master. */
    @Test
    void whatTheUnlockLedToEndsWithTheMaster() throws Exception {
        pc.setMaster(reEntry(), secret("a new master passphrase"), null);
        everywhere();
        mac.close();
        mac = SqliteVault.open(devices.file("mac"), new app.hatchlock.FastTestKdf(), SyncedDevices.RANDOM, false); // takes nothing over
        assertEquals(SqliteVault.Waiting.WAITS, mac.waitingMaster());
        mac.unlockVault(secret("a new master passphrase"));
        assertEquals(MasterAtUnlock.WAITS, mac.masterAtUnlock());
        assertEquals(SqliteVault.Waiting.NONE, mac.waitingMaster(), "only for the lock screen");
        SyncedDevices.edit(mac, "a.example", "an edit");
        newRecoveryCode(mac, reEntry());
        assertEquals(MasterAtUnlock.WAITS, mac.masterAtUnlock());
        mac.takeOverMaster(mac.heldSlotChanges().stream().filter(c -> c.slot().kind().equals("master")).findFirst().orElseThrow()
                .token(), secret("a new master passphrase"), null);
        assertNull(mac.masterAtUnlock());
    }

    /** The user was asked about a new code, not about the one that they made since. */
    @Test
    void anOwnCodeMadeMeanwhileIsNotReplacedUnasked() throws Exception {
        newRecoveryCode(pc, reEntry());
        everywhere();
        String asked = only(mac).token();
        newRecoveryCode(mac, reEntry());
        Slot own = slot(mac, SlotKind.RECOVERY);
        assertProblem(SlotChangeException.Problem.GONE, () -> mac.confirmSlotChange(reEntry(), asked));
        assertEquals(own, slot(mac, SlotKind.RECOVERY));
        assertEquals(true, only(mac).conflict());
    }

    /** Nor is a key file that they gave the vault since dropped. */
    @Test
    void anOwnKeyFileSetMeanwhileIsNotDroppedUnasked() throws Exception {
        pc.setMaster(reEntry(), secret("a new master passphrase"), null);
        everywhere();
        HeldSlotChange asked = only(mac);
        assertEquals(false, asked.dropsKeyFile());
        try (app.hatchlock.crypto.KeyFile keyFile = app.hatchlock.crypto.KeyFile.generate(SyncedDevices.RANDOM)) {
            mac.setMaster(reEntry(), SyncedDevices.master(), keyFile);
            assertProblem(SlotChangeException.Problem.GONE,
                    () -> mac.takeOverMaster(asked.token(), secret("a new master passphrase"), null));
        }
        assertEquals(true, only(mac).dropsKeyFile());
        assertEquals(true, mac.requiresKeyFile());
    }

    @Test
    void whatCouldNotBeWrittenIsNotKnown() throws Exception {
        Path index = devices.file("mac");
        try (SqliteVault ignored = pc) {
            pc.changeSlotsForTest(List.of(), List.of(passkey(pc, 1)));
            mac.close();
            index = index();
            mac = SyncedDevices.open(devices.file("mac"));
            var file = devices.pull(mac, devices.publish(pc));
            assertEquals(List.of(), mac.heldSlotChanges());
            Files.deleteIfExists(index);
            Files.createDirectory(index);
            Files.writeString(index.resolve("in the way"), "");
            assertThrows(VaultStorageException.class, () -> mac.mergeSnapshots(List.of(file)));
            assertEquals(mac.heldInIndexForTest(), mac.heldSlotChanges());
        }
    }

    /** What waited since the unlock is over when the computer leaves the sync. */
    @Test
    void whatTheUnlockLedToEndsWithTheSync() throws Exception {
        pc.setMaster(reEntry(), secret("a new master passphrase"), null);
        everywhere();
        mac.close();
        mac = SqliteVault.open(devices.file("mac"), new app.hatchlock.FastTestKdf(), SyncedDevices.RANDOM, false);
        mac.unlockVault(secret("a new master passphrase"));
        assertEquals(MasterAtUnlock.WAITS, mac.masterAtUnlock());
        mac.forgetSync(mac.syncToken());
        assertNull(mac.masterAtUnlock());
    }

    @Test
    void theOwnOneKeptMovesTheNumberToo() throws Exception {
        newRecoveryCode(pc, reEntry());
        newRecoveryCode(mac, reEntry());
        everywhere();
        String token = only(mac).token();
        listen();
        mac.keepOwnSlot(reEntry(), token);
        assertEquals(List.of(), mac.heldSlotChanges());
        assertNotEquals(0, news);
    }

    /** The index is written before the vault: if that fails, the list is the one of the index that was put back. */
    @Test
    void aCommitThatFailsLeavesTheListOfTheIndex() throws Exception {
        pc.changeSlotsForTest(List.of(), List.of(passkey(pc, 1)));
        everywhere();
        HeldSlotChange change = only(mac);
        byte[] good = Files.readAllBytes(devices.file("mac"));
        try (java.sql.Connection connection = java.sql.DriverManager.getConnection("jdbc:sqlite:" + devices.file("mac"));
             java.sql.Statement statement = connection.createStatement()) {
            statement.executeUpdate("UPDATE vault SET manifest_record = zeroblob(length(manifest_record))");
        }
        assertThrows(VaultStorageException.class, () -> mac.confirmSlotChange(reEntry(), change.token()));
        Files.write(devices.file("mac"), good);
        assertEquals(change, only(mac));
        assertEquals(mac.heldInIndexForTest(), mac.heldSlotChanges());
        mac.confirmSlotChange(reEntry(), change.token());
        assertEquals(List.of(), mac.heldSlotChanges());
    }

    /** A copy that was merged by hand says that an unlock method was removed: that now waits as well. */
    @Test
    void aCopyMergedByHandMovesTheNumber() throws Exception {
        Slot shared = passkey(mac, 1);
        mac.changeSlotsForTest(List.of(), List.of(shared));
        everywhere();
        pc.confirmSlotChange(reEntry(), only(pc).token());
        everywhere();
        pc.changeSlotsForTest(List.of(shared), List.of());
        devices.cycle(pc); // records the removal
        Path copy = dir.resolve("copy.db");
        Files.copy(devices.file("pc"), copy);
        assertEquals(List.of(), mac.heldSlotChanges());
        listen();
        mac.mergeCopy(copy);
        assertEquals(false, only(mac).added());
        assertNotEquals(0, news);
    }

    @Test
    void aVaultThatNeverSyncedGetsNoLocalFilesByBeingAsked() throws Exception {
        Path file = devices.file("mac").resolveSibling("plain.db");
        try (SqliteVault plain = SqliteVault.open(file, new app.hatchlock.FastTestKdf(), SyncedDevices.RANDOM)) {
            TestVaults.create(plain, SyncedDevices.master());
        }
        try (VaultLock lock = VaultLock.acquire(file)) {
            Files.deleteIfExists(lock.syncConfig());
        }
        try (SqliteVault plain = SqliteVault.open(file, new app.hatchlock.FastTestKdf(), SyncedDevices.RANDOM)) {
            plain.unlockVault(SyncedDevices.master());
            assertEquals(false, plain.isSyncing());
        }
        try (VaultLock lock = VaultLock.acquire(file)) {
            assertEquals(false, Files.exists(lock.syncConfig()));
        }
    }
}
