package app.hatchlock.vault;

import app.hatchlock.message.Code;
import app.hatchlock.message.RefusedException;
import app.hatchlock.sync.ExchangeFolder;
import app.hatchlock.sync.LocalMerge;
import app.hatchlock.vault.SqliteVault.SyncMode;
import app.hatchlock.vault.SyncCycle.Problem;
import app.hatchlock.vault.SyncCycle.Report;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Set;

import static app.hatchlock.vault.SyncedDevices.device;
import static app.hatchlock.vault.SyncedDevices.edit;
import static app.hatchlock.vault.SyncedDevices.notes;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** A computer stops syncing (concept folder-sync 8.3): the others get its last edits and learn it, and the vault stays. */
class SyncLeaveTest {

    @TempDir
    Path dir;
    private SyncedDevices devices;
    private Duration later = Duration.ZERO;
    private SqliteVault mac;
    private SqliteVault pc;
    private SyncCycle macs;
    private SyncCycle pcs;

    @BeforeEach
    void twoDevices() throws Exception {
        devices = new SyncedDevices(dir);
        mac = devices.first("mac", "a.example", "b.example");
        pc = devices.join("pc", "mac");
        macs = cycle(mac);
        pcs = cycle(pc);
        for (int i = 0; i < 3; i++) {
            ok(macs.run());
            ok(pcs.run());
        }
    }

    @AfterEach
    void close() {
        HeapCheck.resetForTest();
        mac.close();
        pc.close();
    }

    private SyncCycle cycle(SqliteVault vault) {
        return new SyncCycle(vault, () -> Instant.now().plus(later));
    }

    private static Report ok(Report report) {
        assertNull(report.problem(), report.detail());
        return report;
    }

    private Path own(SqliteVault vault) {
        return devices.exchange().resolve(ExchangeFolder.nameOf(device(vault)));
    }

    private static boolean isMarked(SqliteVault vault, String id) {
        return LocalMerge.isRemoved(vault.stateForTest().json(), id);
    }

    private static Report leave(SyncCycle cycle, SqliteVault vault) {
        return cycle.leave(vault.syncToken());
    }

    private static Path beside(SqliteVault vault, String suffix) {
        Path config = vault.syncConfigForTest();
        return config.resolveSibling(config.getFileName().toString().replace(".json", suffix));
    }

    private void left(SqliteVault vault, String formerId) {
        assertEquals(SyncMode.OFF, vault.syncMode());
        assertNotEquals(formerId, device(vault));
        assertNull(DeviceIdentity.recorded(vault.syncConfigForTest()).folder());
        assertFalse(Files.exists(beside(vault, ".hw")));
        assertFalse(Files.exists(beside(vault, ".idx")));
    }

    @Test
    void theOthersGetTheLastEditsAndLearnIt() throws Exception {
        edit(pc, "b.example", "by pc");
        ok(pcs.run());
        edit(mac, "a.example", "the last one");
        String id = device(mac);
        assertTrue(ok(leave(macs, mac)).published());
        left(mac, id);
        assertEquals("[by pc]", notes(mac, "b.example"), "what was there is taken in first");

        ok(pcs.run());
        assertEquals("[the last one]", notes(pc, "a.example"));
        assertTrue(isMarked(pc, id));
        assertFalse(isMarked(pc, device(pc)));

        // the vault is an ordinary one, also after the next unlock
        String next = device(mac);
        mac.lockVault();
        mac.unlockVault(SyncedDevices.master());
        edit(mac, "a.example", "alone");
        assertEquals(next, device(mac));
        assertEquals(SyncMode.OFF, mac.syncMode());
        ok(pcs.run());
        assertEquals("[the last one]", notes(pc, "a.example"));
    }

    @Test
    void aThirdDeviceLearnsItFromAnother() throws Exception {
        try (SqliteVault nas = devices.join("nas", "pc")) {
            SyncCycle third = cycle(nas);
            for (int i = 0; i < 2; i++) {
                ok(third.run());
                ok(macs.run());
                ok(pcs.run());
            }
            edit(mac, "a.example", "the last one");
            String id = device(mac);
            Path file = own(mac);
            ok(leave(macs, mac));
            ok(pcs.run());
            Files.delete(file);
            ok(third.run());
            assertTrue(isMarked(nas, id));
            assertEquals("[the last one]", notes(nas, "a.example"));
        }
    }

    /** Whether the snapshot got out before the crash is not known, and the others take nothing more from a marked id. */
    @Test
    void editsAfterALeaveThatACrashEndedAreNotLost() throws Exception {
        edit(mac, "a.example", "before");
        String id = device(mac);
        SqliteVault.SnapshotFile last = mac.makeLastSnapshot(mac.syncToken());
        try (ExchangeFolder folder = ExchangeFolder.open(devices.exchange())) {
            folder.publish(last.device(), last.file());
        }
        ok(pcs.run());
        assertTrue(isMarked(pc, id));
        mac.close();
        mac = SyncedDevices.open(devices.file("mac"));
        macs = cycle(mac);
        assertEquals(Problem.LEAVING, macs.run().problem());
        edit(mac, "a.example", "after the crash");

        assertTrue(ok(leave(macs, mac)).published());
        left(mac, id);
        ok(pcs.run());
        assertEquals("[after the crash]", notes(pc, "a.example"));
    }

    @Test
    void anUnchangedVaultRepeatsItUnderTheSameId() throws Exception {
        String id = device(mac);
        Files.delete(mac.makeLastSnapshot(mac.syncToken()).file());
        assertEquals(Problem.LEAVING, macs.run().problem());
        assertTrue(ok(leave(macs, mac)).published());
        ok(pcs.run());
        assertTrue(isMarked(pc, id));
        assertEquals(2, pc.liveStateForTest().devices().size(), "no id was used up");
    }

    @Test
    void aComputerThatAnotherOneRemovedIsNotToldThatItIsOut() throws Exception {
        VaultState state = VaultState.parse(LocalMerge.registered(mac.stateForTest().json(), device(mac),
                "mac", Set.of(device(pc)), "2026-01-01T00:00:00Z").canonical());
        mac.rewriteStateForTest(state);
        ok(macs.run());
        edit(pc, "b.example", "by pc");
        byte[] before = Files.readAllBytes(own(pc));
        assertEquals(Problem.REMOVED, leave(pcs, pc).problem());
        assertEquals(Problem.REMOVED, leave(pcs, pc).problem());
        assertArrayEquals(before, Files.readAllBytes(own(pc)));
        String id = device(pc);
        pc.forgetSync(pc.syncToken());
        left(pc, id);
        assertEquals("[by pc]", notes(pc, "b.example"));
    }

    /** Such an edit is in no snapshot that the others take: another round brings it, or this computer has not left. */
    @Test
    void anEditWhileTheLastSnapshotIsCopiedGoesOutToo() throws Exception {
        int[] round = {0};
        macs.beforePublishForTest(() -> {
            if (round[0]++ == 0) {
                assertDoesNotThrow(() -> edit(mac, "a.example", "during it"));
            }
        });
        String id = device(mac);
        assertTrue(ok(leave(macs, mac)).published());
        assertEquals(2, round[0]);
        left(mac, id);
        ok(pcs.run());
        assertEquals("[during it]", notes(pc, "a.example"));
    }

    @Test
    void editsWithoutEndAreNotReportedAsOut() throws Exception {
        int[] round = {0};
        macs.beforePublishForTest(() -> assertDoesNotThrow(() -> edit(mac, "a.example", "edit " + round[0]++)));
        assertEquals(Problem.LEAVING, leave(macs, mac).problem());
        assertEquals(3, round[0]);
        assertEquals(SyncMode.ON, mac.syncMode());
        macs.beforePublishForTest(() -> {
        });
        assertTrue(ok(leave(macs, mac)).published());
        ok(pcs.run());
        assertEquals("[edit 2]", notes(pc, "a.example"));
    }

    /** The first last snapshot is out: a repeat that fails here must not go on as if the others still listened to this id. */
    @Test
    void aRepeatThatFailsHereStaysUnfinished() throws Exception {
        SqliteVault.SnapshotFile last = mac.makeLastSnapshot(mac.syncToken());
        try (ExchangeFolder folder = ExchangeFolder.open(devices.exchange())) {
            folder.publish(last.device(), last.file());
        }
        ok(pcs.run());
        SqliteVault.SnapshotSteps none = new SqliteVault.SnapshotSteps() {
        };
        assertThrows(ExchangeFolder.TooLargeException.class, () -> mac.makeLastSnapshot(mac.syncToken(), 1, none));
        assertTrue(mac.isLeaving(), "under the same id");
        assertEquals(Problem.LEAVING, macs.run().problem());

        edit(mac, "a.example", "after it");
        assertThrows(ExchangeFolder.TooLargeException.class, () -> mac.makeLastSnapshot(mac.syncToken(), 1, none));
        assertTrue(mac.isLeaving(), "under a new id");
        assertEquals(Problem.LEAVING, macs.run().problem());
        mac.lockVault();
        mac.unlockVault(SyncedDevices.master());
        assertEquals(Problem.LEAVING, macs.run().problem());

        assertTrue(ok(leave(macs, mac)).published());
        ok(pcs.run());
        assertEquals("[after it]", notes(pc, "a.example"));
    }

    @Test
    void whatFailsBeforeTheFolderLeavesTheSyncAsItWas() throws Exception {
        edit(mac, "a.example", "by mac");
        String id = device(mac);
        assertThrows(ExchangeFolder.TooLargeException.class, () -> mac.makeLastSnapshot(mac.syncToken(), 1,
                new SqliteVault.SnapshotSteps() {
                }));
        assertFalse(isMarked(mac, id));
        assertTrue(ok(macs.run()).published());
        ok(pcs.run());
        assertEquals("[by mac]", notes(pc, "a.example"));
        assertFalse(isMarked(pc, id));
    }

    @Test
    void withoutTheFolderNothingChangesUnlessTheUserLeavesAllTheSame() throws Exception {
        Path away = dir.resolve("away");
        Files.move(devices.exchange(), away);
        String id = device(mac);
        assertEquals(Problem.NO_FOLDER, leave(macs, mac).problem());
        assertEquals(SyncMode.ON, mac.syncMode());
        assertFalse(isMarked(mac, id));
        mac.forgetSync(mac.syncToken());
        left(mac, id);
        assertFalse(isMarked(mac, id), "nobody was told");
    }

    /** The user asked: what waits after an earlier failure is tried at once. */
    @Test
    void anEarlierFailureDoesNotHoldIt() throws Exception {
        edit(mac, "a.example", "by mac");
        HeapCheck.setForTest(() -> 1000, () -> 1000);
        assertEquals(Problem.NO_MEMORY, macs.run().problem());
        HeapCheck.resetForTest();
        assertEquals(Problem.NO_MEMORY, macs.run().problem(), "a cycle waits");
        assertTrue(ok(leave(macs, mac)).published());
    }

    /** A clone of the mac: its vault and its local files on another computer. */
    private Path twin() throws Exception {
        Path twin = Files.createDirectories(dir.resolve("twin")).resolve("vault.db");
        mac.close();
        Files.copy(devices.file("mac"), twin);
        Path config;
        Path to;
        try (VaultLock lock = VaultLock.acquire(devices.file("mac")); VaultLock other = VaultLock.acquire(twin)) {
            config = lock.syncConfig();
            to = other.syncConfig();
        }
        for (String suffix : List.of(".json", ".hw")) {
            Files.copy(config.resolveSibling(config.getFileName().toString().replace(".json", suffix)),
                    to.resolveSibling(to.getFileName().toString().replace(".json", suffix)));
        }
        mac = SyncedDevices.open(devices.file("mac"));
        macs = cycle(mac);
        return twin;
    }

    /** The pc has edits of a clone under the mac's id: found out in the middle of the last cycle. */
    @Test
    void aNewIdOnTheWayIsTheOneThatLeaves() throws Exception {
        try (SqliteVault clone = SyncedDevices.open(twin())) {
            edit(clone, "b.example", "by the clone");
            ok(cycle(clone).run());
        }
        ok(pcs.run());
        edit(mac, "a.example", "by mac");
        assertTrue(ok(leave(macs, mac)).published());
        assertEquals(SyncMode.OFF, mac.syncMode());
        assertEquals("[by the clone]", notes(mac, "b.example"));
        ok(pcs.run());
        assertEquals("[by mac]", notes(pc, "a.example"));
        assertEquals(3, pc.liveStateForTest().devices().size());
    }

    @Test
    void nothingIsPutOverTheFileOfAClone() throws Exception {
        Path twin = twin();
        try (SqliteVault clone = SyncedDevices.open(twin)) {
            assertEquals(device(mac), device(clone));
            edit(clone, "b.example", "by the clone");
            ok(cycle(clone).run());
            byte[] file = Files.readAllBytes(own(clone));
            edit(mac, "a.example", "by mac");
            assertEquals(Problem.SPLIT, leave(macs, mac).problem());
            assertArrayEquals(file, Files.readAllBytes(own(mac)));
            assertFalse(isMarked(mac, device(mac)));
        }
    }

    /** Set up again, it goes on where it was, under a new id, and nothing of either side is lost. */
    @Test
    void itCanBeSetUpAgainThroughTheSameFolder() throws Exception {
        String id = device(mac);
        ok(leave(macs, mac));
        edit(mac, "a.example", "meanwhile here");
        ok(pcs.run());
        edit(pc, "b.example", "meanwhile there");
        ok(pcs.run());
        mac.setUpSync(devices.exchange().getParent(), "family", "mac");
        assertNotEquals(id, device(mac));
        for (int i = 0; i < 2; i++) {
            ok(macs.run());
            ok(pcs.run());
        }
        for (SqliteVault vault : List.of(mac, pc)) {
            assertEquals("[meanwhile here]", notes(vault, "a.example"));
            assertEquals("[meanwhile there]", notes(vault, "b.example"));
        }
        assertFalse(isMarked(pc, device(mac)));
    }

    @Test
    void aLeaveOfAnEarlierSetUpTouchesNoLaterOne() throws Exception {
        long old = mac.syncToken();
        mac.forgetSync(old);
        mac.setUpSync(Files.createDirectory(dir.resolve("other cloud")), "family", "mac");
        String id = device(mac);
        for (org.junit.jupiter.api.function.Executable late : List.<org.junit.jupiter.api.function.Executable>of(
                () -> mac.makeLastSnapshot(old), () -> mac.forgetSync(old), () -> macs.leave(old))) {
            assertEquals(Code.VAULT_STATE, assertThrows(RefusedException.class, late).code());
        }
        assertEquals(id, device(mac));
        assertEquals(SyncMode.ON, mac.syncMode());
        assertFalse(isMarked(mac, id));

        long unlock = mac.syncToken();
        mac.lockVault();
        mac.unlockVault(SyncedDevices.master());
        assertThrows(RefusedException.class, () -> mac.forgetSync(unlock));
    }

    /** What cannot be deleted costs a new id at the next unlock, and never brings the set-up back. */
    @Test
    void aHighWaterFileThatStaysDoesNotBringTheSetUpBack() throws Exception {
        Path high = beside(mac, ".hw");
        byte[] old = Files.readAllBytes(high);
        mac.forgetSync(mac.syncToken());
        String id = device(mac);
        mac.lockVault();
        Files.write(high, old);
        mac.unlockVault(SyncedDevices.master());
        assertEquals(SyncMode.OFF, mac.syncMode());
        assertNotEquals(id, device(mac));
        assertFalse(Files.exists(high));
    }

    @Test
    void ifItCannotBeRecordedNothingIsForgotten() throws Exception {
        Path config = mac.syncConfigForTest();
        byte[] before = Files.readAllBytes(config);
        String id = device(mac);
        Files.delete(config);
        Files.createDirectories(config.resolve("in the way"));
        assertThrows(VaultStorageException.class, () -> mac.forgetSync(mac.syncToken()));
        assertEquals(id, device(mac));
        assertEquals(SyncMode.ON, mac.syncMode());
        Files.delete(config.resolve("in the way"));
        Files.delete(config);
        Files.write(config, before);
        assertTrue(ok(leave(macs, mac)).published());
        left(mac, id);
    }

    /** The others have the first mark; it comes back from them after a repeat that did not end either. */
    @Test
    void aLeaveRepeatedTwiceIsNotTakenForARemovalElsewhere() throws Exception {
        SqliteVault.SnapshotFile one = mac.makeLastSnapshot(mac.syncToken());
        try (ExchangeFolder folder = ExchangeFolder.open(devices.exchange())) {
            folder.publish(one.device(), one.file());
        }
        ok(pcs.run());
        Thread.sleep(5);
        Files.delete(mac.makeLastSnapshot(mac.syncToken()).file()); // the repeat ended in a crash too
        assertTrue(mac.isLeaving());
        edit(pc, "b.example", "by pc");
        ok(pcs.run());
        edit(mac, "a.example", "last");
        ok(leave(macs, mac));
        ok(pcs.run());
        assertEquals("[last]", notes(pc, "a.example"));
    }

    /** An ordinary cycle hung in the old folder while the user left and chose another one. */
    @Test
    void aLateCyclePutsNothingIntoTheFolderThatWasLeft() throws Exception {
        edit(pc, "b.example", "by pc");
        ok(pcs.run());
        edit(mac, "a.example", "private");
        Path other = Files.createDirectory(dir.resolve("other cloud"));
        boolean[] once = {false};
        macs.beforeReadForTest(name -> {
            if (!once[0]) {
                once[0] = true;
                mac.forgetSync(mac.syncToken());
                mac.setUpSync(other, "family", "mac");
            }
        });
        assertThrows(RefusedException.class, macs::run);
        assertTrue(once[0]);
        assertFalse(Files.exists(own(mac)), "new id's file in the folder that was left");
    }

    /** The registry holds 32 ids for ever. */
    @Test
    void failedRepeatsUseUpOneIdAtMost() throws Exception {
        SqliteVault.SnapshotSteps none = new SqliteVault.SnapshotSteps() {
        };
        Files.delete(mac.makeLastSnapshot(mac.syncToken()).file());
        edit(mac, "a.example", "x");
        for (int i = 0; i < 5; i++) {
            assertThrows(ExchangeFolder.TooLargeException.class, () -> mac.makeLastSnapshot(mac.syncToken(), 1, none));
        }
        assertEquals(3, mac.liveStateForTest().devices().size());
    }

    /** What a cycle of the set-up before ran into is no reason to wait. */
    @Test
    void aCycleThatTheLeaveOvertookDoesNotHoldTheNextSetUpBack() throws Exception {
        edit(mac, "a.example", "x");
        macs.beforePublishForTest(() -> mac.forgetSync(mac.syncToken()));
        assertThrows(RefusedException.class, macs::run);
        macs.beforePublishForTest(() -> {
        });
        mac.setUpSync(Files.createDirectory(dir.resolve("other cloud")), "family", "mac");
        Report r = macs.run();
        assertNull(r.problem(), r.detail());
        assertTrue(r.published());
    }
}
