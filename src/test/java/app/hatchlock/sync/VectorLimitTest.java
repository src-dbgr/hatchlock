package app.hatchlock.sync;

import app.hatchlock.sync.SyncFixtures.Ent;
import app.hatchlock.sync.SyncModel.MergeResult;
import app.hatchlock.sync.SyncModel.Snapshot;
import app.hatchlock.vault.JsonValue.Num;
import app.hatchlock.vault.JsonValue.Obj;
import app.hatchlock.vault.JsonValue.Str;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.stream.Collectors;

import static app.hatchlock.sync.SyncFixtures.A;
import static app.hatchlock.sync.SyncFixtures.B;
import static app.hatchlock.sync.SyncFixtures.EPOCH;
import static app.hatchlock.sync.SyncFixtures.M1;
import static app.hatchlock.sync.SyncFixtures.R1;
import static app.hatchlock.sync.SyncFixtures.VAULT;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A version vector holds at most 32 devices (docs/sync-1.md 3.1): what an edit and a purge by a 33rd one write (3.2)
 * is a valid {@code ext.sync}, and no version is lost in a later merge.
 */
class VectorLimitTest {

    private static final String ID = SyncFixtures.uuid("limit/entry");
    private static final String BASE = "0123456789abcdef";

    /** An entry edited by 32 devices, none of them A or B. */
    private static Obj full(String notes) {
        TreeMap<String, Long> vv = new TreeMap<>();
        for (int i = 0; i < 32; i++) {
            vv.put(String.format("%08x", 0xf0000000 + i), 1L + i);
        }
        return new Ent("site", null).notes(notes).rev(40).sync(vv, List.of(BASE), 40).obj();
    }

    private static Obj edit(Obj before, String notes, String device) {
        long rev = EntryRefs.rev(before) + 1;
        Obj next = Json.with(Json.with(Json.with(before, "notes", new Str(notes)), "rev", Num.of(rev)), "updated",
                new Str("2026-12-02T10:00:" + rev + "Z"));
        return Json.with(next, "ext", LocalMerge.extAfterEdit(before, next, device));
    }

    private static MergeResult merge(Obj liveEntry, Obj liveTombstone, Obj copy) {
        return LocalMerge.mergeCopy(snapshot(A, liveEntry, liveTombstone), snapshot(B, copy, null),
                SyncFixtures.hex("limit/ident", 32), VAULT, A, SyncFixtures.NOW, SyncFixtures.bytes("limit/id", 32), null);
    }

    private static Snapshot snapshot(String device, Obj entry, Obj tombstone) {
        return new Snapshot(device, EPOCH, 0, null, 1, new TreeMap<>(entry == null ? Map.of() : Map.of(ID, entry)),
                new TreeMap<>(tombstone == null ? Map.of() : Map.of(ID, tombstone)), new TreeMap<>(), new TreeMap<>(),
                List.of(M1, R1), List.of(), Obj.EMPTY);
    }

    private static Set<String> notes(MergeResult r) {
        assertNull(r.refused(), "refused: " + r.refused());
        return r.entries().values().stream().map(e -> Json.str(e.get("notes"))).collect(Collectors.toSet());
    }

    private static SyncMeta valid(Obj object) {
        SyncMeta meta = SyncMeta.read(SyncMerge.ext(object).get("sync"));
        assertNotNull(meta, "a valid ext.sync: " + Json.text(object));
        return meta;
    }

    @Test
    void anEditByAFurtherDeviceStartsANewVectorAndLosesNothing() {
        Obj before = full("32 devices");
        Obj edited = edit(before, "edited by A", A);
        assertTrue(valid(edited).vv().isEmpty());
        assertEquals(EntryRefs.rev(edited), valid(edited).rev());
        // the entry as it was, and an edit of it by one of the 32: both stay beside A's edit
        assertEquals(Set.of("edited by A", "32 devices"), notes(merge(edited, null, before)));
        Obj other = edit(before, "by one of the 32", "f0000000");
        assertEquals(33L - 32 + 1, valid(other).vv().get("f0000000"));
        assertEquals(Set.of("edited by A", "by one of the 32"), notes(merge(edited, null, other)));
        // the next edits count again, and replace A's first one
        Obj again = edit(edited, "again by A", A);
        assertEquals(Map.of(A, 1L), valid(again).vv());
        assertEquals(Set.of("again by A"), notes(merge(again, null, edited)));
    }

    @Test
    void anEditAfterEditsOfAWriterWithoutSyncStaysValid() {
        Obj stale = Json.with(Json.with(full("32 devices"), "notes", new Str("without sync")), "rev", Num.of(43));
        assertTrue(valid(edit(stale, "edited by A", A)).vv().isEmpty());
    }

    @Test
    void aSecondVersionKeepsItsMark() {
        Obj before = full("32 devices");
        SyncMeta meta = valid(before);
        before = SyncMerge.withMeta(before, new SyncMeta(meta.vv(), meta.base(), meta.rev(), ID, "edit", null));
        assertEquals(new LocalMerge.CopyMark(ID, "edit"), LocalMerge.copyMark(SyncMerge.ext(edit(before, "x", A))));
    }

    /** The tombstone keeps the vector as it was: it deletes what the entry had replaced, and nothing it had not seen. */
    @Test
    void aPurgeByAFurtherDeviceDeletesNoVersionItHadNotSeen() {
        Obj before = full("32 devices");
        TreeMap<String, Long> vv = new TreeMap<>(valid(before).vv());
        vv.remove("f0000005");
        Obj older = new Ent("site", null).notes("older").rev(39).sync(vv, List.of(BASE), 39).obj();
        Obj tombstone = Json.object("deleted", new Str("2027-01-01T00:00:00Z"), "rev", Num.of(41), "ext",
                LocalMerge.tombstoneExt(before, 41, A));
        assertEquals(32, valid(tombstone).vv().size());
        assertEquals(Set.of(), notes(merge(null, tombstone, older)));
        Obj other = edit(before, "edited elsewhere", "f0000000");
        assertEquals(Set.of("edited elsewhere"), notes(merge(null, tombstone, other)));
    }

    /** The same for an entry that a version without sync purged, whose vector is from the sync index. */
    @Test
    void aPurgeWithoutSyncByAFurtherDeviceStaysValid() {
        Obj tombstone = Json.object("deleted", new Str("2027-01-01T00:00:00Z"), "rev", Num.of(41), "ext", Obj.EMPTY);
        Snapshot live = snapshot(A, null, tombstone);
        SyncState state = new SyncState(SyncFixtures.hex("limit/id", 32), List.of(EPOCH), null, new TreeMap<>(), null,
                new java.util.TreeSet<>(), new TreeMap<>(), new TreeMap<>(), null, new SyncState.Pub(A, EPOCH, 0, null, new TreeMap<>()));
        live = live.withRecords(live.entries(), live.tombstones(), Json.object("sync", state.toJson()));
        SyncMeta indexed = valid(full("32 devices"));
        Snapshot after = SyncMerge.materialise(new SyncModel.MergeInput(new byte[32], A, SyncFixtures.NOW, VAULT, live,
                new SyncModel.SyncIndex(0, 1, Map.of(ID, indexed)), List.of()));
        assertEquals(indexed.withRev(41), valid(after.tombstones().get(ID)));
    }

    /** Two tombstones whose vectors together pass the bound: refused, not written as one without a vector. */
    @Test
    void tombstonesThatDoNotFitTogetherRefuseTheMerge() {
        Obj one = Json.object("deleted", new Str("2027-01-01T00:00:00Z"), "rev", Num.of(41), "ext",
                LocalMerge.tombstoneExt(full("x"), 41, "f0000000"));
        Obj two = Json.object("deleted", new Str("2027-01-02T00:00:00Z"), "rev", Num.of(41), "ext",
                LocalMerge.tombstoneExt(new Ent("site", null).rev(40).obj(), 41, B));
        MergeResult r = LocalMerge.mergeCopy(snapshot(A, null, one), snapshot(B, null, two),
                SyncFixtures.hex("limit/ident", 32), VAULT, A, SyncFixtures.NOW, SyncFixtures.bytes("limit/id", 32), null);
        assertEquals("vector-full", r.refused());
    }
}
