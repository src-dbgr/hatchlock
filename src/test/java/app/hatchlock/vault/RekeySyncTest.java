package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.sync.ExchangeFolder;
import app.hatchlock.sync.LocalMerge;
import app.hatchlock.vault.SyncCycle.Report;
import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.InstantSource;
import java.util.List;
import java.util.Set;

import static app.hatchlock.vault.SyncedDevices.device;
import static app.hatchlock.vault.SyncedDevices.edit;
import static app.hatchlock.vault.SyncedDevices.notes;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The re-key of a vault that syncs, on the computer that makes it (concept folder-sync 7.2, docs/sync-1.md 13.1). */
class RekeySyncTest extends HeldSlots {

    private static final String MASTER = "a long master passphrase";

    private static void rekey(SqliteVault vault) throws Exception {
        vault.allowRekeyWhileSyncingForTest();
        RekeyTest.rekey(vault, MASTER, RekeyTest.NEW, null, null, false);
    }

    private static JsonValue.Obj sync(SqliteVault vault) {
        return (JsonValue.Obj) vault.stateForTest().json().get("sync");
    }

    private static String epoch(SqliteVault vault) {
        return vault.liveStateForTest().epoch();
    }

    private static Report run(SqliteVault vault) {
        Report report = new SyncCycle(vault, InstantSource.system()).run();
        assertNull(report.problem(), report.detail());
        return report;
    }

    private static List<String> texts(JsonValue array) {
        return ((JsonValue.Arr) array).items().stream().map(item -> ((JsonValue.Str) item).value()).toList();
    }

    private Path indexOfTheMac() {
        return DeviceIdentity.indexFile(mac.syncConfigForTest());
    }

    @Test
    void theStateIsThatOfANewEpoch() throws Exception {
        mac.setBrowserAccess(false); // recorded with a count
        newRecoveryCode(mac, reEntry()); // a removed slot
        everywhere();
        assertFalse(removed(mac).isEmpty());
        assertFalse(LocalMerge.seenIn(mac.stateForTest().json(), epoch(mac)).isEmpty());
        String former = epoch(mac);
        JsonValue devicesBefore = sync(mac).get("devices");

        rekey(mac);

        JsonValue.Obj state = mac.stateForTest().json();
        assertNotEquals(former, epoch(mac));
        assertEquals(List.of(former, epoch(mac)), LocalMerge.epochs(state));
        String since = mac.rotation().orElseThrow().since().toString();
        assertEquals(new JsonValue.Str(since), ((JsonValue.Obj) sync(mac).get("epoch")).get("since"));
        assertEquals(Set.of(), removed(mac));
        assertEquals(mac.slotsForTest().stream().map(Slot::idHex).sorted().toList(), texts(sync(mac).get("slots")));
        JsonValue.Obj setting = (JsonValue.Obj) ((JsonValue.Obj) sync(mac).get("lww")).get("browserAccess");
        assertEquals(JsonValue.Num.of(0), setting.get("n"));
        assertEquals("{\"dev\":\"" + device(mac) + "\",\"epoch\":\"" + epoch(mac) + "\",\"seq\":0,\"seen\":{}}",
                new String(sync(mac).get("pub").canonical(), java.nio.charset.StandardCharsets.UTF_8));
        assertEquals(devicesBefore, sync(mac).get("devices"));
        assertFalse(mac.browserAccess());
    }

    @Test
    void theNextCyclePublishesUnderTheNewKeyAndReadsNoFileOfTheFormer() throws Exception {
        String device = device(mac);
        String former = epoch(mac);
        edit(pc, "a.example", "by someone with the former key");
        run(pc);
        rekey(mac);
        Report report = run(mac);
        assertTrue(report.published());
        assertEquals("[one]", notes(mac, "a.example"));
        assertEquals(SyncDetails.DeviceFile.OTHER_KEY, found(mac).get(device(pc)));
        assertEquals(device, device(mac));
        assertEquals(1, mac.liveStateForTest().sequence(), "the numbers start anew");
        assertEquals(epoch(mac), devices.pull(mac, ExchangeFolder.nameOf(device)).header().epochHex());
        assertEquals(List.of(former, epoch(mac)), LocalMerge.epochs(mac.stateForTest().json()), "recorded once");
        assertTrue(mac.rotation().isPresent());

        // and the vault goes on under it
        edit(mac, "a.example", "by mac");
        assertTrue(run(mac).published());
        assertEquals(2, mac.liveStateForTest().sequence());
        // the other one cannot read it, and keeps what it has
        assertEquals(SyncCycle.Problem.OTHER_KEY, new SyncCycle(pc, InstantSource.system()).run().problem());
        assertEquals("[by someone with the former key]", notes(pc, "a.example"));
    }

    private static java.util.Map<String, SyncDetails.DeviceFile> found(SqliteVault vault) {
        SyncCycle cycle = new SyncCycle(vault, InstantSource.system());
        cycle.run();
        return cycle.found().files();
    }

    /** What another computer changed under the former key and the user has not confirmed is nothing any more. */
    @Test
    void whatWaitedForTheUserIsGone() throws Exception {
        pc.setMaster(reEntry(), secret("the one of the pc"), null);
        everywhere();
        assertEquals(1, mac.heldSlotChanges().size());
        assertNotNull(mac.identityForTest().record().waiting());
        assertTrue(Files.exists(indexOfTheMac()));

        rekey(mac);

        assertEquals(List.of(), mac.heldSlotChanges());
        assertNull(mac.identityForTest().record().waiting());
        assertFalse(Files.exists(indexOfTheMac()));
        run(mac);
        assertEquals(List.of(), mac.heldSlotChanges());
        reopen(secret(RekeyTest.NEW));
        assertEquals(List.of(), mac.heldSlotChanges());
    }

    /**
     * Killed after the commit, before this computer's own files follow: they are put back as they were. The id stays, and
     * the master passphrase that waited opens nothing.
     */
    @Test
    void killedRightAfterTheCommit() throws Exception {
        pc.setMaster(reEntry(), secret("the one of the pc"), null);
        everywhere();
        String device = device(mac);
        Path config = mac.syncConfigForTest();
        List<Path> files = List.of(config, config.resolveSibling(config.getFileName().toString().replace(".json", ".hw")),
                indexOfTheMac());
        List<byte[]> before = new java.util.ArrayList<>();
        for (Path file : files) {
            before.add(Files.readAllBytes(file));
        }
        rekey(mac);
        String epoch = epoch(mac);
        mac.close();
        for (int i = 0; i < files.size(); i++) {
            Files.write(files.get(i), before.get(i));
        }
        mac = SqliteVault.open(devices.file("mac"), new FastTestKdf(), SyncedDevices.RANDOM);
        for (String former : List.of("the one of the pc", MASTER)) {
            try (Secret typed = secret(former)) {
                assertThrows(WrongMasterException.class, () -> mac.unlockVault(typed));
            }
        }
        mac.unlockVault(secret(RekeyTest.NEW));
        assertEquals(epoch, epoch(mac));
        assertEquals(List.of(), mac.heldSlotChanges());
        assertTrue(run(mac).published());
        assertEquals(device, device(mac));
        assertEquals(1, mac.liveStateForTest().sequence());
        assertNull(mac.identityForTest().record().waiting(), "the first cycle ends it");
    }

    /** It ends before the commit, after the local files were reserved: nothing happened. */
    @Test
    void aReKeyThatFailsLeavesTheSyncAsItWas() throws Exception {
        mac.attach(SyncedDevices.id(mac, "a.example"), "a.bin", new byte[100]);
        everywhere();
        String device = device(mac);
        String former = epoch(mac);
        byte[] index = Files.readAllBytes(indexOfTheMac());
        mac.rekeyChunkHookForTest(n -> {
            throw new IllegalStateException("killed here");
        });
        assertThrows(RecoveryCodeNotSavedException.class, () -> rekey(mac));
        assertEquals(former, epoch(mac));
        assertArrayEquals(index, Files.readAllBytes(indexOfTheMac()));
        reopen(SyncedDevices.master());
        edit(pc, "a.example", "by pc");
        run(pc);
        run(mac);
        assertEquals("[by pc]", notes(mac, "a.example"));
        assertEquals(device, device(mac));
    }

    /** A version without sync re-keyed first: its epoch is not left out of the chain. */
    @Test
    void anEpochThatNobodyRecordedGoesIntoTheChain() throws Exception {
        String first = epoch(mac);
        mac.rekeyLikeAnOldVersionForTest();
        RekeyTest.rekey(mac, MASTER, RekeyTest.NEW, null, null, false);
        String second = epoch(mac);
        assertEquals(List.of(first), LocalMerge.epochs(mac.stateForTest().json()));
        reopen(secret(RekeyTest.NEW));
        mac.allowRekeyWhileSyncingForTest();
        RekeyTest.rekey(mac, RekeyTest.NEW, "a third master passphrase", null, null, false);
        assertEquals(List.of(first, second, epoch(mac)), LocalMerge.epochs(mac.stateForTest().json()));
        assertTrue(run(mac).published());
    }

    /** A clock that ran ahead wrote an entry, and its rotation was finished: the next list must outlive a merge. */
    @Test
    void theRotationListOutlivesAMergeWhateverTheForgetStepBefore() throws Exception {
        Instant ahead = Instant.now().plus(java.time.Duration.ofDays(1));
        mac.rewriteEntryForTest(SyncedDevices.id(mac, "a.example"), v2 -> new EntryV2(v2.kind(), v2.title(), v2.username(),
                v2.urls(), v2.token(), v2.secret(), v2.history(), v2.notes(), v2.fields(), v2.attachments(), v2.tags(),
                v2.favorite(), v2.expires(), v2.reprompt(), v2.trashed(), v2.rev(), ahead, v2.updated(), v2.ext(), v2.crit()));
        rekey(mac);
        mac.rotationDone(SyncedDevices.id(mac, "a.example"));
        mac.forgetBeforeRekey(new ReEntry.Master(secret(RekeyTest.NEW), null));
        run(mac);
        RekeyTest.rekey(mac, RekeyTest.NEW, "a third master passphrase", null, null, false);
        assertEquals(1, mac.rotationSummary().orElseThrow().open());
        edit(mac, "a.example", "two");
        run(mac);
        assertEquals(1, mac.rotationSummary().orElseThrow().open());
    }

    /** The list was finished before any merge: a copy from before that does not bring it back. */
    @Test
    void aFinishedListStaysFinished() throws Exception {
        rekey(mac);
        mac.close();
        Path copy = Files.copy(devices.file("mac"), dir.resolve("copy.db"));
        mac = SqliteVault.open(devices.file("mac"), new FastTestKdf(), SyncedDevices.RANDOM);
        mac.unlockVault(secret(RekeyTest.NEW));
        mac.rotationDone(SyncedDevices.id(mac, "a.example"));
        mac.forgetBeforeRekey(new ReEntry.Master(secret(RekeyTest.NEW), null));
        mac.mergeCopy(copy);
        assertTrue(mac.rotation().isEmpty());
    }

    /** A vault that left the sync keeps its sync state: a later set-up, or a merge of a copy, finds the epoch in it. */
    @Test
    void aVaultThatNoLongerSyncsRecordsItAsWell() throws Exception {
        assertNull(new SyncCycle(mac, InstantSource.system()).leave(mac.syncToken()).problem());
        String former = epoch(mac);
        RekeyTest.rekey(mac, MASTER, RekeyTest.NEW, null, null, false);
        assertEquals(List.of(former, epoch(mac)), LocalMerge.epochs(mac.stateForTest().json()));
        mac.setUpSync(Files.createDirectories(dir.resolve("another cloud")), "family", "mac");
        assertTrue(run(mac).published());
    }

    /** The re-key lands while a cycle runs: what that one made is of the former epoch, and the next one publishes anew. */
    @Test
    void aReKeyDuringACycleIsTakenUpByTheNext() throws Exception {
        for (int moment = 0; moment < 3; moment++) {
            String current = moment == 0 ? MASTER : RekeyTest.NEW + moment;
            String next = RekeyTest.NEW + (moment + 1);
            boolean[] done = {false};
            Runnable rekey = () -> {
                if (!done[0]) {
                    done[0] = true;
                    try {
                        mac.allowRekeyWhileSyncingForTest();
                        RekeyTest.rekey(mac, current, next, null, null, false);
                    } catch (Exception e) {
                        throw new AssertionError(e);
                    }
                }
            };
            SyncCycle cycle = new SyncCycle(mac, InstantSource.system());
            switch (moment) {
                case 0 -> cycle.beforeMergeForTest(files -> rekey.run());
                case 1 -> cycle.beforePublishForTest(rekey);
                default -> cycle.afterPublishForTest(rekey);
            }
            edit(pc, "a.example", "by pc " + moment);
            devices.publish(pc);
            edit(mac, "a.example", "by mac " + moment);
            Report first = cycle.run();
            assertTrue(done[0], "moment " + moment);
            assertTrue(first.more() || first.published(), "moment " + moment + ": " + first);
            cycle.run();
            assertFalse(mac.syncView().unpublished());
            assertEquals(epoch(mac), devices.pull(mac, ExchangeFolder.nameOf(device(mac))).header().epochHex());
            assertEquals("[by mac " + moment + "]", notes(mac, "a.example"));
            assertFalse(cycle.run().published());
        }
    }
}
