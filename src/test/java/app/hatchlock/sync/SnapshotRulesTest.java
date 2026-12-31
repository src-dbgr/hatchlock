package app.hatchlock.sync;

import app.hatchlock.sync.Sequences.OwnVerdict;
import app.hatchlock.sync.Sequences.PeerVerdict;
import app.hatchlock.sync.SyncFixtures.Ent;
import app.hatchlock.sync.SyncFixtures.Snap;
import app.hatchlock.vault.JsonValue.Obj;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;

import static app.hatchlock.sync.SyncFixtures.A;
import static app.hatchlock.sync.SyncFixtures.B;
import static app.hatchlock.sync.SyncFixtures.EPOCH;
import static app.hatchlock.sync.SyncFixtures.NOW;
import static app.hatchlock.sync.SyncFixtures.VAULT;
import static app.hatchlock.sync.SyncFixtures.VAULT_ID;
import static app.hatchlock.sync.SyncFixtures.hex;
import static app.hatchlock.sync.SyncFixtures.uuid;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The decisions about snapshots that need no file (concept folder-sync 3.4 step 4, 3.6 step 6, 3.7, 6.2). */
class SnapshotRulesTest {

    private static final String OTHER_EPOCH = "00000000000000bb";
    private static final String E1 = uuid("entry/1");
    private static final long FAR = Sequences.PLAUSIBLE_STEP + 9;

    private static Snap with(String device, long seq, String notes) {
        return new Snap(device, seq).entry(E1, new Ent("Mail", null).notes(notes));
    }

    // ------------------------------------------------------------------ numbers

    @Test
    void whatWasSeenOfAPeerCountsOnlyInItsEpoch() {
        Snap live = with(A, 0, "");
        live.state.seen(B, 5, hex("x", 32));
        Obj state = live.build(true).state();
        assertEquals(PeerVerdict.OLDER, LocalMerge.classifyPeer(state, EPOCH, B, 4, hex("y", 32)));
        assertEquals(PeerVerdict.KNOWN, LocalMerge.classifyPeer(state, EPOCH, B, 5, hex("x", 32)));
        assertEquals(PeerVerdict.REUSED, LocalMerge.classifyPeer(state, EPOCH, B, 5, hex("y", 32)));
        assertEquals(PeerVerdict.MERGE, LocalMerge.classifyPeer(state, EPOCH, B, 6, hex("y", 32)));
        assertEquals(PeerVerdict.MERGE, LocalMerge.classifyPeer(state, OTHER_EPOCH, B, 4, hex("y", 32)), "re-keyed since");
    }

    @Test
    void ownPublishesOfAFormerEpochSayNothing() {
        LiveState live = new LiveState(VAULT_ID, EPOCH, List.of(EPOCH), A, 3, 20, Set.of());
        LocalRecord record = new LocalRecord(DeviceCounters.none("0000beef"), null)
                .syncingThrough(A, "/cloud", "vault", "Mac", live).published(live, hex("x", 32));
        assertEquals(OwnVerdict.OWN_COPY, record.classifyOwn(live, 3, hex("x", 32)));
        assertEquals(OwnVerdict.SPLIT, record.classifyOwn(live, 3, hex("y", 32)));
        assertEquals(OwnVerdict.ROLLBACK, record.classifyOwn(live, 2, hex("y", 32)));
        LiveState rekeyed = new LiveState(VAULT_ID, OTHER_EPOCH, List.of(EPOCH, OTHER_EPOCH), A, 0, 21, Set.of());
        assertEquals(OwnVerdict.IMPLAUSIBLE, record.classifyOwn(rekeyed, FAR, hex("y", 32)));
        LocalRecord far = new LocalRecord(DeviceCounters.none("0000beef"), null).syncingThrough(A, "/cloud", "vault", "Mac",
                live).published(new LiveState(VAULT_ID, EPOCH, List.of(EPOCH), A, FAR, 20, Set.of()), hex("x", 32));
        assertEquals(OwnVerdict.IMPLAUSIBLE, far.classifyOwn(rekeyed, FAR, hex("y", 32)), "no split over an old number");
    }

    /** Of two files of one device the plausible number is recorded (docs/sync-1.md 8.3). */
    @Test
    void anImplausibleFileDoesNotKeepThePlausibleNumberOut() {
        LocalMerge.SnapshotMerge merge = LocalMerge.mergeSnapshots(with(A, 0, "").build(true),
                List.of(with(B, 7, "").build(false), with(B, FAR, "").build(false)), VAULT, A, NOW, null);
        assertEquals(List.of("implausible-seq " + B), merge.result().notices());
        assertEquals(7, SyncState.of(merge.result().state()).pub().seen().get(B).seq());
    }

    // ------------------------------------------------------------------ the payload's state

    private static String problem(java.util.function.Consumer<Snap> change) {
        Snap peer = with(B, 7, "");
        change.accept(peer);
        return LocalMerge.snapshotProblem(peer.build(false).state(), VAULT_ID, EPOCH, B, 7);
    }

    @Test
    void theStateMustSayWhatTheHeaderSays() {
        assertNull(problem(p -> {
        }));
        assertEquals("damaged-state", problem(p -> p.tamper = s -> Json.without(s, "sync")));
        assertEquals("other-vault", problem(p -> p.state.vault = "ab".repeat(32)));
        assertEquals("epoch", problem(p -> p.state.chain.add(OTHER_EPOCH)));
        assertEquals("epoch", problem(p -> p.state.pubEpoch = OTHER_EPOCH));
        assertEquals("publisher", problem(p -> p.state.pubDev = A));
        assertEquals("publisher", problem(p -> p.state.pubSeq = 8));
        assertEquals("unregistered", problem(p -> p.state.devices.remove(B)), "it would change entries here unannounced");
    }

    // ------------------------------------------------------------------ a reason to publish

    private static boolean news(Snap live, Snap... peers) {
        return LocalMerge.mergeSnapshots(live.build(true),
                java.util.Arrays.stream(peers).map(p -> p.build(false)).toList(), VAULT, A, NOW, null).news();
    }

    @Test
    void onlyWhatCameFromAnotherDeviceIsNews() {
        assertFalse(news(with(A, 0, "")), "materialisation alone");
        assertFalse(news(with(A, 0, ""), with(B, 1, "")), "a heartbeat: only its number is new");
        assertTrue(news(with(A, 0, ""), with(B, 1, "other")));
        assertTrue(news(with(A, 0, ""), with(B, 1, "").entry(uuid("entry/2"), new Ent("New", null))));
        Snap tombstone = new Snap(B, 1);
        tombstone.tombstones.put(uuid("entry/3"), SyncFixtures.tombstone(NOW, 2, "{}"));
        assertTrue(news(with(A, 0, ""), tombstone));
        Snap removed = with(B, 1, "");
        removed.state.removed.add("ab".repeat(16));
        assertTrue(news(with(A, 0, ""), removed), "a slot removed elsewhere travels on");
    }

    // ------------------------------------------------------------------ slots that several merges brought

    private static SyncModel.SlotOutcome held(java.util.Map<String, Integer> live, List<String> removed,
                                              SyncModel.PendingSlot... brought) {
        return SyncMerge.held(live, removed, List.of(brought));
    }

    @Test
    void aHeldSlotThatIsRemovedOrLiveIsNotPending() {
        java.util.Map<String, Integer> live = java.util.Map.of("m", 1, "r", 3);
        SyncModel.PendingSlot byB = new SyncModel.PendingSlot("add", "p", 2, List.of(B));
        SyncModel.PendingSlot byA = new SyncModel.PendingSlot("add", "p", 2, List.of(A));
        assertEquals(List.of(), held(live, List.of("p"), byB).pending());
        SyncModel.SlotOutcome both = held(live, List.of(), byB, byA);
        assertEquals(List.of(new SyncModel.PendingSlot("add", "p", 2, List.of(A, B))), both.pending(), "once");
        assertNull(both.decision());
        assertEquals(List.of("m", "r"), both.live());
        SyncModel.PendingSlot master = new SyncModel.PendingSlot("add", "m2", 1, List.of(B));
        SyncModel.PendingSlot gone = new SyncModel.PendingSlot("remove", "m", 1, List.of(B));
        assertEquals("two-masters", held(live, List.of(), master).decision());
        assertNull(held(live, List.of("m"), master, gone).decision());
        assertEquals(List.of(), held(java.util.Map.of("p", 2, "r", 3), List.of("m"), byB, gone).pending(), "both were applied since");
        assertEquals("slot-set", held(live, List.of("m"), gone).decision());
        assertEquals(List.of(gone), held(live, List.of("m"), gone).pending());
        assertEquals(List.of(), held(live, List.of(), gone).pending(), "nothing records it as removed");
    }
}
