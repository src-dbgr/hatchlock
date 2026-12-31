package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.KeyFile;
import app.hatchlock.crypto.Secret;
import app.hatchlock.sync.LocalRecord;
import app.hatchlock.sync.WaitingMaster;
import app.hatchlock.vault.SqliteVault.MasterAtUnlock;
import app.hatchlock.vault.SqliteVault.Waiting;
import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** The unlock with a master passphrase that another device set (concept folder-sync 5.8 step 4). */
class WaitingMasterTest extends HeldSlots {

    private static final String NEW = "a new master passphrase";
    private FastTestKdf kdf;

    private void newMasterOnThePc() throws Exception {
        pc.setMaster(reEntry(), secret(NEW), null);
        everywhere();
    }

    /** The mac closed and opened again, still locked. */
    private void locked(boolean interactive) {
        mac.close();
        kdf = new FastTestKdf();
        mac = SqliteVault.open(devices.file("mac"), kdf, SyncedDevices.RANDOM, interactive);
    }

    private Path config() {
        try (VaultLock lock = VaultLock.acquire(devices.file("mac"))) {
            return lock.syncConfig();
        }
    }

    private static WaitingMaster copyOf(Slot slot) {
        HexFormat hex = HexFormat.of();
        return new WaitingMaster(slot.idHex(), hex.formatHex(slot.params()), hex.formatHex(slot.wrapped()));
    }

    /** Someone writes this copy into the local configuration of the closed mac. */
    private void plant(WaitingMaster copy) throws Exception {
        mac.close();
        Path config = config();
        Files.writeString(config, LocalRecord.parse(Files.readString(config)).waitingFor(copy).toText());
        locked(true);
    }

    private WaitingMaster waiting() {
        return mac.identityForTest().record().waiting();
    }

    private void assertRefused(String typed, int runs) {
        int before = kdf.calls();
        assertThrows(WrongMasterException.class, () -> mac.unlockVault(secret(typed)));
        assertEquals(VaultService.State.LOCKED, mac.state());
        assertEquals(runs, kdf.calls() - before);
    }

    // ------------------------------------------------------------------ the copy

    @Test
    void theCopyFollowsWhatIsHeld() throws Exception {
        assertNull(waiting());
        newMasterOnThePc();
        WaitingMaster first = copyOf(slot(pc, SlotKind.MASTER));
        assertEquals(first, waiting());
        SyncedDevices.edit(mac, "a.example", "an edit");
        newRecoveryCode(mac, reEntry());
        everywhere();
        assertEquals(first, waiting());

        pc.setMaster(new ReEntry.Master(secret(NEW), null), secret("a newer one"), null);
        everywhere();
        assertEquals(copyOf(slot(pc, SlotKind.MASTER)), waiting());
        mac.takeOverMaster(mac.heldSlotChanges().stream().filter(HeldSlotChange::added).findFirst().orElseThrow().token(),
                secret("a newer one"), null);
        assertNull(waiting());
    }

    @Test
    void anOwnNewMasterEndsIt() throws Exception {
        newMasterOnThePc();
        mac.setMaster(reEntry(), secret("the one of the mac"), null);
        assertNull(waiting());
        everywhere();
        assertNull(waiting(), "a conflict is decided in the open vault");
        mac.keepOwnSlot(new ReEntry.Master(secret("the one of the mac"), null), only(mac).token());
        assertNull(waiting());
        locked(true);
        assertRefused(NEW, 1);
    }

    @Test
    void ofTwoTheUserChoosesInTheOpenVault() throws Exception {
        try (SqliteVault tablet = devices.join("tablet", "mac")) {
            devices.cycle(tablet);
            everywhere();
            devices.cycle(tablet);
            tablet.setMaster(reEntry(), secret("the one of the tablet"), null);
            pc.setMaster(reEntry(), secret(NEW), null);
            devices.cycle(tablet);
            everywhere();
        }
        assertEquals(2, mac.heldSlotChanges().size());
        assertNull(waiting());
    }

    @Test
    void itGoesWithARenamedVault() throws Exception {
        newMasterOnThePc();
        WaitingMaster copy = waiting();
        mac.close();
        Path renamed = devices.file("mac").resolveSibling("renamed.db");
        Path from = config();
        Files.move(devices.file("mac"), renamed);
        try (VaultLock lock = VaultLock.acquire(renamed)) {
            DeviceIdentity.follow(from, lock.syncConfig());
        }
        try (SqliteVault vault = SqliteVault.open(renamed, new FastTestKdf(), SyncedDevices.RANDOM)) {
            assertEquals(Waiting.WAITS, vault.waitingMaster());
            vault.unlockVault(secret(NEW));
            assertEquals(MasterAtUnlock.TAKEN_OVER, vault.masterAtUnlock());
            assertEquals(copy, copyOf(slot(vault, SlotKind.MASTER)));
        }
    }

    /** A folder stands where the configuration goes: the merge is done all the same, and the next one tries again. */
    @Test
    void aConfigurationThatCannotBeWrittenFailsNothing() throws Exception {
        String device = SyncedDevices.device(mac);
        pc.setMaster(reEntry(), secret(NEW), null);
        devices.cycle(pc);
        Path config = mac.syncConfigForTest();
        Path aside = config.resolveSibling(java.util.UUID.randomUUID() + ".aside");
        Files.move(config, aside);
        Files.createDirectories(config.resolve("in the way"));
        assertEquals(2, mac.mergeSnapshots(devices.pullAll(mac)).slots().pending().size(), "the new one and the removal");
        assertNull(waiting());
        Files.delete(config.resolve("in the way"));
        Files.delete(config);
        Files.move(aside, config);
        mac.close(); // the write that failed left an older file, which still agrees with the vault
        locked(true);
        mac.unlockVault(SyncedDevices.master());
        assertEquals(device, SyncedDevices.device(mac));
        SyncedDevices.edit(pc, "a.example", "an edit");
        everywhere();
        assertEquals(copyOf(slot(pc, SlotKind.MASTER)), waiting());
        assertEquals(device, SyncedDevices.device(mac));
        locked(true);
        mac.unlockVault(SyncedDevices.master());
        assertEquals(device, SyncedDevices.device(mac), "the counters are there too");
    }

    // ------------------------------------------------------------------ the unlock

    @Test
    void theNewOneOpensAndIsTakenOver() throws Exception {
        Slot old = slot(mac, SlotKind.MASTER);
        newMasterOnThePc();
        locked(true);
        assertEquals(Waiting.WAITS, mac.waitingMaster());
        assertRefused("a wrong one", 2);
        mac.unlockVault(secret(NEW));
        assertEquals(MasterAtUnlock.TAKEN_OVER, mac.masterAtUnlock());
        assertEquals(slot(pc, SlotKind.MASTER), slot(mac, SlotKind.MASTER));
        assertEquals(Set.of(old.idHex()), removed(mac));
        assertNull(waiting());
        assertSettled();

        locked(true);
        assertEquals(Waiting.NONE, mac.waitingMaster());
        assertRefused("a long master passphrase", 1);
        mac.unlockVault(secret(NEW));
        assertNull(mac.masterAtUnlock());
    }

    @Test
    void theOldOneOpensUntilThen() throws Exception {
        newMasterOnThePc();
        locked(true);
        mac.unlockVault(SyncedDevices.master());
        assertNull(mac.masterAtUnlock());
        assertEquals(1, mac.heldSlotChanges().size());
        mac.lockVault();
        mac.unlockVault(secret(NEW));
        assertEquals(MasterAtUnlock.TAKEN_OVER, mac.masterAtUnlock());
    }

    @Test
    void aScriptOpensButDecidesNothing() throws Exception {
        newMasterOnThePc();
        Slot old = slot(mac, SlotKind.MASTER);
        locked(false);
        mac.unlockVault(secret(NEW));
        assertEquals(MasterAtUnlock.WAITS, mac.masterAtUnlock());
        assertEquals(old, slot(mac, SlotKind.MASTER));
        assertThrows(WrongMasterException.class, () -> mac.verifyReEntry(new ReEntry.Master(secret(NEW), null)));
        mac.verifyReEntry(reEntry());
        assertEquals(1, mac.heldSlotChanges().size());
    }

    @Test
    void aKeyFileMustBeGiven() throws Exception {
        KeyFile first = KeyFile.generate(SyncedDevices.RANDOM);
        KeyFile second = KeyFile.generate(SyncedDevices.RANDOM);
        pc.setMaster(reEntry(), secret(NEW), first);
        everywhere();
        locked(true);
        assertEquals(Waiting.WAITS_WITH_KEY_FILE, mac.waitingMaster());
        assertRefused(NEW, 1);
        assertThrows(WrongMasterException.class, () -> mac.unlockVault(secret(NEW), second));
        mac.unlockVault(secret(NEW), first);
        assertEquals(MasterAtUnlock.TAKEN_OVER, mac.masterAtUnlock());
        everywhere();

        pc.setMaster(new ReEntry.Master(secret(NEW), first), secret(NEW), second);
        everywhere();
        locked(true);
        assertThrows(KeyFileRequiredException.class, () -> mac.unlockVault(secret(NEW)));
        mac.unlockVault(secret(NEW), second);
        assertEquals(MasterAtUnlock.TAKEN_OVER, mac.masterAtUnlock());
        everywhere();

        pc.setMaster(new ReEntry.Master(secret(NEW), second), secret(NEW), null);
        everywhere();
        assertNull(waiting(), "the loss of the key file is decided where it is shown");
        plant(copyOf(slot(pc, SlotKind.MASTER)));
        assertThrows(KeyFileRequiredException.class, () -> mac.unlockVault(secret(NEW)));
        assertThrows(WrongKeyFileException.class, () -> mac.unlockVault(secret(NEW), first));
        assertEquals(0, kdf.calls());
    }

    // ------------------------------------------------------------------ a copy that is not to be believed

    @Test
    void aCopyThatTheIndexDoesNotHoldOpensNothing() throws Exception {
        Slot former = slot(mac, SlotKind.MASTER);
        mac.setMaster(reEntry(), secret("the second one"), null);
        everywhere();
        plant(copyOf(former));
        assertRefused("a long master passphrase", 2);

        mac.unlockVault(secret("the second one"));
        Slot anotherKey = mac.masterSlotForTest(secret(NEW), Secret.wrap(new byte[64]));
        Slot sameKey = mac.masterSlotForTest(secret(NEW), Secret.wrap(mac.dataKeyForTest()));
        plant(copyOf(anotherKey));
        assertRefused(NEW, 2);
        plant(copyOf(sameKey));
        assertRefused(NEW, 2);
        plant(new WaitingMaster(sameKey.idHex(), "02ff", "00"));
        assertEquals(Waiting.NONE, mac.waitingMaster());
        assertRefused(NEW, 1);
    }

    /** Something else waits, so that the vault's own master is recorded as removed. */
    @Test
    void aFormerMasterOpensNothingWhileANewOneWaits() throws Exception {
        Slot former = slot(mac, SlotKind.MASTER);
        mac.setMaster(reEntry(), secret("the second one"), null);
        everywhere();
        pc.takeOverMaster(only(pc).token(), secret("the second one"), null);
        pc.setMaster(new ReEntry.Master(secret("the second one"), null), secret(NEW), null);
        everywhere();
        assertNotEquals(null, waiting());
        plant(copyOf(former));
        assertRefused("a long master passphrase", 2);
    }

    /** The app ended between the decision and the write of the configuration. */
    @Test
    void aRejectedOrSupersededMasterOpensNothingThroughACopyThatStayed() throws Exception {
        newMasterOnThePc();
        WaitingMaster copy = waiting();
        mac.setMaster(reEntry(), secret("the one of the mac"), null);
        plant(copy);
        assertRefused(NEW, 2);
        mac.unlockVault(secret("the one of the mac"));
        everywhere();
        mac.keepOwnSlot(new ReEntry.Master(secret("the one of the mac"), null), only(mac).token());
        plant(copy);
        assertRefused(NEW, 2);
    }

    /** Someone puts the local files back as they were before the other device changed its master once more. */
    @Test
    void anOldIndexBringsNoSupersededMasterBack() throws Exception {
        newMasterOnThePc();
        WaitingMaster copy = waiting();
        Path index = DeviceIdentity.indexFile(mac.syncConfigForTest());
        byte[] old = Files.readAllBytes(index);
        pc.setMaster(new ReEntry.Master(secret(NEW), null), secret("a newer one"), null);
        everywhere();
        plant(copy);
        Files.write(index, old);
        assertRefused(NEW, 2);
        mac.unlockVault(SyncedDevices.master());
    }

    @Test
    void aCopyLeftAfterTheTakeOverChangesNothing() throws Exception {
        newMasterOnThePc();
        WaitingMaster copy = waiting();
        mac.takeOverMaster(only(mac).token(), secret(NEW), null);
        plant(copy);
        assertRefused("a long master passphrase", 2);
        mac.unlockVault(secret(NEW));
        assertNull(mac.masterAtUnlock());
        assertSettled();
        assertNull(waiting());
    }

    @Test
    void withoutTheIndexOnlyTheOldOneOpens() throws Exception {
        newMasterOnThePc();
        mac.close();
        Path index = DeviceIdentity.indexFile(config());
        byte[] damaged = Files.readAllBytes(index);
        damaged[damaged.length - 1] ^= 1;
        Files.write(index, damaged);
        locked(true);
        assertRefused(NEW, 2);
        mac.close();
        Files.delete(index);
        locked(true);
        assertRefused(NEW, 2);
        assertRefused(NEW, 1); // the whole vault was read for it, which costs memory that is never freed
        mac.unlockVault(SyncedDevices.master());
        SyncedDevices.edit(pc, "a.example", "an edit");
        everywhere();
        locked(true);
        mac.unlockVault(secret(NEW));
        assertEquals(MasterAtUnlock.TAKEN_OVER, mac.masterAtUnlock());
    }

    @Test
    void aVaultThatDoesNotSyncHasNone() throws Exception {
        Path file = dir.resolve("alone.db");
        Path config;
        try (SqliteVault alone = SqliteVault.open(file, new FastTestKdf(), SyncedDevices.RANDOM)) {
            TestVaults.create(alone, SyncedDevices.master());
            config = alone.syncConfigForTest();
            WaitingMaster copy = copyOf(alone.masterSlotForTest(secret(NEW), Secret.wrap(alone.dataKeyForTest())));
            Path macs = mac.syncConfigForTest();
            Files.createDirectories(config.getParent());
            Files.writeString(config, LocalRecord.parse(Files.readString(macs)).waitingFor(copy).toText());
        }
        try (SqliteVault alone = SqliteVault.open(file, new FastTestKdf(), SyncedDevices.RANDOM)) {
            assertThrows(WrongMasterException.class, () -> alone.unlockVault(secret(NEW)));
            alone.unlockVault(SyncedDevices.master());
        }
    }

    // ------------------------------------------------------------------ what can go wrong after it opened

    @Test
    void aTakeOverThatFailsLeavesTheVaultOpen() throws Exception {
        newMasterOnThePc();
        locked(true);
        Path index = DeviceIdentity.indexFile(mac.syncConfigForTest());
        kdf = new FastTestKdf();
        mac.beforeTakeOverForTest(() -> {
            try {
                Files.delete(index);
            } catch (java.io.IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
        });
        mac.unlockVault(secret(NEW));
        assertEquals(VaultService.State.UNLOCKED, mac.state());
        assertEquals(MasterAtUnlock.WAITS, mac.masterAtUnlock());
        mac.verifyReEntry(reEntry());
        assertFalse(only(mac).added(), "the new one comes back with the next snapshot");
    }

    @Test
    void aFullListOfRemovalsLeavesTheVaultOpen() throws Exception {
        Slot extra = passkey(mac, 1);
        mac.changeSlotsForTest(List.of(), List.of(extra));
        newMasterOnThePc();
        List<String> ids = new ArrayList<>(removed(mac));
        for (int i = 0; ids.size() < 64; i++) {
            ids.add(String.format("%032x", i));
        }
        rewriteState("\"removedSlots\":\\[[^]]*]",
                "\"removedSlots\":[\"" + String.join("\",\"", ids.stream().sorted().toList()) + "\"]");
        mac.changeSlotsForTest(List.of(extra), List.of());
        opensAndWaits();
    }

    @Test
    void aComputerThatWasRemovedFromSyncOpensToo() throws Exception {
        newMasterOnThePc();
        String own = SyncedDevices.device(mac);
        rewriteState("\"" + own + "\":\\{[^}]*}", "\"" + own + "\":{\"removed\":\"2026-12-30T10:00:00Z\"}");
        opensAndWaits();
    }

    @Test
    void aReadOnlyVaultOpensToo() throws Exception {
        newMasterOnThePc();
        mac.addRawSlotForTest(new byte[16], 99, new byte[] {1}, new byte[161]);
        opensAndWaits();
    }

    private void rewriteState(String what, String with) {
        String before = new String(mac.stateForTest().json().canonical(), UTF_8);
        String after = before.replaceFirst(what, with);
        assertNotEquals(before, after);
        mac.rewriteStateForTest(VaultState.parse(after.getBytes(UTF_8)));
    }

    private void opensAndWaits() throws Exception {
        Slot own = slot(mac, SlotKind.MASTER);
        locked(true);
        mac.unlockVault(secret(NEW));
        assertEquals(VaultService.State.UNLOCKED, mac.state());
        assertEquals(MasterAtUnlock.WAITS, mac.masterAtUnlock());
        assertEquals(own, slot(mac, SlotKind.MASTER));
    }

    // ------------------------------------------------------------------ vaults without sync

    @Test
    void aVaultWithoutSyncChangesItsMasterAsBefore() throws Exception {
        Path file = dir.resolve("plain.db");
        try (SqliteVault plain = SqliteVault.open(file, new FastTestKdf(), SyncedDevices.RANDOM)) {
            String code;
            try (RecoveryCodeOffer offer = plain.offerRecoveryCode(null)) {
                code = new String(offer.text());
                plain.create(SyncedDevices.master(), null, TestVaults.confirm(offer));
            }
            KeyFile keyFile = KeyFile.generate(SyncedDevices.RANDOM);
            plain.setMaster(reEntry(), secret(NEW), keyFile);
            plain.setMaster(new ReEntry.Master(secret(NEW), keyFile), secret(NEW), null);
            plain.lockVault();
            assertEquals(Waiting.NONE, plain.waitingMaster());
            try (RecoveryCodeOffer offer = plain.startRecovery(code.toCharArray())) {
                plain.finishRecovery(secret("after the recovery"), null, TestVaults.confirm(offer));
            }
            assertEquals(VaultService.State.UNLOCKED, plain.state());
            ReEntry recovered = new ReEntry.Master(secret("after the recovery"), null);
            try (RecoveryCodeOffer offer = plain.offerRekey(recovered, secret("after the re-key"), null, false)) {
                plain.rekey(new ReEntry.Master(secret("after the recovery"), null), secret("after the re-key"), null, false,
                        TestVaults.confirm(offer));
            }
            plain.lockVault();
            plain.unlockVault(secret("after the re-key"));
        }
    }

    /** With the right key of this vault, damage is damage and not a wrong passphrase. */
    @Test
    void aDamagedVaultIsReportedAsDamaged() throws Exception {
        newMasterOnThePc();
        mac.close();
        try (var db = java.sql.DriverManager.getConnection("jdbc:sqlite:" + devices.file("mac"));
             var statement = db.createStatement()) {
            assertEquals(1, statement.executeUpdate("DELETE FROM entries"));
        }
        locked(true);
        assertThrows(VaultCorruptedException.class, () -> mac.unlockVault(secret(NEW)));
        assertEquals(VaultService.State.LOCKED, mac.state());
    }
}
