package app.hatchlock.sync;

import app.hatchlock.sync.SyncFixtures.Ent;
import app.hatchlock.sync.SyncModel.MergeResult;
import app.hatchlock.sync.SyncModel.Slot;
import app.hatchlock.sync.SyncModel.Snapshot;
import app.hatchlock.vault.JsonValue.Arr;
import app.hatchlock.vault.JsonValue.Bool;
import app.hatchlock.vault.JsonValue.Num;
import app.hatchlock.vault.JsonValue.Obj;
import app.hatchlock.vault.JsonValue.Str;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.TreeMap;

import static app.hatchlock.sync.SyncFixtures.A;
import static app.hatchlock.sync.SyncFixtures.B;
import static app.hatchlock.sync.SyncFixtures.EPOCH;
import static app.hatchlock.sync.SyncFixtures.M1;
import static app.hatchlock.sync.SyncFixtures.R1;
import static app.hatchlock.sync.SyncFixtures.VAULT;
import static app.hatchlock.sync.SyncFixtures.q;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * The property test of concept folder-sync 13.2 for phase 1, with two inputs: two copies of one vault are edited
 * apart (edits by sync-aware writers and by writers without sync, new entries, trash, restore, purge, attachments,
 * a setting), then each merges the other ({@link LocalMerge#mergeCopy}). Over 10 000 seeded runs: both results
 * have the same content (entries, tombstones, secrets, attachments, settings; vectors aside, since a copy's
 * stale edits are counted to a device derived from the copy); no version that was the latest on either side is
 * lost (it is a result, a conflict copy, or an ancestor of the other side's version, or purged by a tombstone
 * that had seen it); and merging the same copy again changes nothing.
 */
class ManualMergePropertyTest {

    private static final int RUNS = 10_000;
    private static final byte[] NEW_SYNC_ID = SyncFixtures.bytes("property/sync-id", 32);

    /** A vault while it is edited: plain records, as the merge model holds them. */
    private static final class Vault {
        final String device;
        final TreeMap<String, Obj> entries = new TreeMap<>();
        final TreeMap<String, Obj> tombstones = new TreeMap<>();
        final TreeMap<String, byte[]> secrets = new TreeMap<>();
        final TreeMap<String, Obj> attachments = new TreeMap<>();
        Obj state = Obj.EMPTY;

        Vault(String device) {
            this.device = device;
        }

        Vault copy(String newDevice) {
            Vault v = new Vault(newDevice);
            v.entries.putAll(entries);
            v.tombstones.putAll(tombstones);
            v.secrets.putAll(secrets);
            v.attachments.putAll(attachments);
            v.state = state;
            return v;
        }

        Snapshot snapshot() {
            return new Snapshot(device, EPOCH, 0, null, 1, entries, tombstones, secrets, attachments,
                    List.of(M1, R1), List.of(), state);
        }

        static Vault of(String device, Snapshot s) {
            Vault v = new Vault(device);
            v.entries.putAll(s.entries());
            v.tombstones.putAll(s.tombstones());
            v.secrets.putAll(s.secrets());
            v.attachments.putAll(s.attachments());
            v.state = s.state();
            return v;
        }
    }

    private static final class Run {
        final Random random;
        int ids;
        int second;

        Run(long seed) {
            random = new Random(seed);
        }

        String uuid() {
            return SyncFixtures.uuid(random.nextLong() + "/" + ids++);
        }

        /** Times from a small range, so that equal {@code updated} values occur and ties are decided by rev and hash. */
        String time() {
            second += random.nextInt(3);
            return String.format("2026-12-15T10:%02d:%02dZ", second / 60 % 60, second % 60);
        }
    }

    @Test
    void twoCopiesEditedApartConvergeAndLoseNothing() {
        for (int seed = 0; seed < RUNS; seed++) {
            try {
                oneRun(seed);
            } catch (AssertionError | RuntimeException e) {
                fail("seed " + seed + ": " + e.getMessage(), e);
            }
        }
    }

    private static void oneRun(long seed) {
        Run run = new Run(seed);
        Vault start = new Vault(A);
        int initial = 1 + run.random.nextInt(5);
        for (int i = 0; i < initial; i++) {
            add(run, start);
        }
        Vault a = start.copy(A);
        Vault b = start.copy(B);
        for (Vault v : List.of(a, b)) {
            int ops = run.random.nextInt(7);
            for (int i = 0; i < ops; i++) {
                edit(run, v);
            }
        }
        Snapshot sa = a.snapshot();
        Snapshot sb = b.snapshot();
        String identA = SyncFixtures.hex("property/" + seed + "/a", 32);
        String identB = SyncFixtures.hex("property/" + seed + "/b", 32);
        MergeResult ra = LocalMerge.mergeCopy(sa, sb, identB, VAULT, A, SyncFixtures.NOW, NEW_SYNC_ID);
        MergeResult rb = LocalMerge.mergeCopy(sb, sa, identA, VAULT, B, SyncFixtures.NOW, NEW_SYNC_ID);
        assertNull(ra.refused(), "A refused " + ra.refused());
        assertNull(rb.refused(), "B refused " + rb.refused());
        assertTrue(ra.excluded().isEmpty() && rb.excluded().isEmpty(), "nothing excluded");
        assertEquals(content(ra), content(rb), "both results have the same content");
        assertNothingLost(a, b, ra);
        assertNothingLost(b, a, rb);
        // the same copy merged again into the result changes nothing
        Snapshot la = live(A, ra);
        MergeResult again = LocalMerge.mergeCopy(la, sb, identB, VAULT, A, SyncFixtures.NOW, NEW_SYNC_ID);
        assertNull(again.refused());
        assertEquals(text(la.entries()), text(again.entries()), "a second merge of the copy changes no entry");
        assertEquals(text(la.tombstones()), text(again.tombstones()));
        assertEquals(Json.text(la.state()), Json.text(again.state()), "nor the state");
        // and so does merging the copy's original after the other's result (an old file)
        MergeResult old = LocalMerge.mergeCopy(la, live(B, rb), identA + "", VAULT, A, SyncFixtures.NOW, NEW_SYNC_ID);
        assertNull(old.refused());
        assertEquals(content(ra), content(old), "the other side's result adds nothing");
    }

    // ------------------------------------------------------------------ edits

    private static void add(Run run, Vault v) {
        String id = run.uuid();
        String secret = run.uuid();
        v.secrets.put(secret, ("password " + run.random.nextInt(1000)).getBytes(UTF_8));
        String time = run.time();
        Obj entry = new Ent("site " + run.random.nextInt(100), secret).notes("n" + run.random.nextInt(10))
                .set("created", q(time)).updated(time).obj();
        v.entries.put(id, entry);
    }

    private static void edit(Run run, Vault v) {
        List<String> ids = new ArrayList<>(v.entries.keySet());
        int op = run.random.nextInt(9);
        if (ids.isEmpty() || op == 0) {
            add(run, v);
            return;
        }
        String id = ids.get(run.random.nextInt(ids.size()));
        Obj e = v.entries.get(id);
        boolean trashed = e.get("trashed") instanceof Str;
        switch (op) {
            case 1, 2 -> change(run, v, id, Json.with(e, "notes", new Str("n" + run.random.nextInt(10))), true);
            case 3 -> change(run, v, id, Json.with(e, "notes", new Str("old" + run.random.nextInt(10))), false);
            case 4 -> change(run, v, id, Json.with(e, "trashed", trashed ? app.hatchlock.vault.JsonValue.Null.NULL
                    : new Str(run.time())), true);
            case 5 -> {
                if (trashed) {
                    purge(run, v, id);
                } else {
                    change(run, v, id, Json.with(e, "trashed", new Str(run.time())), true);
                }
            }
            case 6 -> {
                String att = run.uuid();
                v.attachments.put(att, SyncFixtures.header("f" + run.random.nextInt(5) + ".txt", 10, att));
                List<app.hatchlock.vault.JsonValue> refs = new ArrayList<>(Json.items(e.get("attachments")));
                if (refs.size() < 3) {
                    refs.add(Json.object("id", new Str(att)));
                    change(run, v, id, Json.with(e, "attachments", new Arr(refs)), true);
                }
            }
            case 7 -> { // the password replaced: a new secret record
                String secret = run.uuid();
                String before = Json.str(e.get("secret"));
                v.secrets.put(secret, ("password " + run.random.nextInt(1000)).getBytes(UTF_8));
                v.secrets.remove(before);
                change(run, v, id, Json.with(e, "secret", new Str(secret)), true);
            }
            default -> v.state = Json.with(v.state, "cardNumberHint", Bool.of(run.random.nextBoolean()));
        }
        prune(v);
    }

    /** An edit: {@code rev} + 1, a new {@code updated}; a sync-aware writer also writes {@code ext.sync}. */
    private static void change(Run run, Vault v, String id, Obj next, boolean withSync) {
        Obj before = v.entries.get(id);
        long rev = EntryRefs.rev(before) + 1;
        next = Json.with(Json.with(next, "rev", Num.of(rev)), "updated", new Str(run.time()));
        if (withSync) {
            next = Json.with(next, "ext", LocalMerge.extAfterEdit(before, SyncMerge.ext(next), rev, v.device));
        }
        v.entries.put(id, next);
    }

    private static void purge(Run run, Vault v, String id) {
        Obj e = v.entries.remove(id);
        long rev = EntryRefs.rev(e) + 1;
        v.tombstones.put(id, Json.object("deleted", new Str(run.time()), "rev", Num.of(rev), "ext",
                LocalMerge.tombstoneExt(e, rev, v.device)));
    }

    /** Secrets and attachments no entry refers to are deleted, as every writer does. */
    private static void prune(Vault v) {
        java.util.Set<String> secrets = new java.util.HashSet<>();
        java.util.Set<String> attachments = new java.util.HashSet<>();
        for (Obj e : v.entries.values()) {
            secrets.addAll(EntryRefs.secrets(e));
            attachments.addAll(EntryRefs.attachments(e));
        }
        v.secrets.keySet().retainAll(secrets);
        v.attachments.keySet().retainAll(attachments);
    }

    // ------------------------------------------------------------------ checks

    private static Snapshot live(String device, MergeResult r) {
        TreeMap<String, byte[]> secrets = new TreeMap<>();
        r.secrets().forEach((k, v) -> secrets.put(k, v.value()));
        TreeMap<String, Obj> headers = new TreeMap<>();
        r.attachments().forEach((k, v) -> headers.put(k, v.header()));
        return new Snapshot(device, EPOCH, 0, null, 2, r.entries(), r.tombstones(), secrets, headers,
                List.<Slot>of(M1, R1), r.keyring(), r.state());
    }

    /** What the user sees of a result: every record without {@code ext.sync}, and the settings. */
    private static Map<String, String> content(MergeResult r) {
        Map<String, String> out = new TreeMap<>();
        r.entries().forEach((id, e) -> out.put("e/" + id, Json.text(SyncHashes.withoutSync(e))));
        r.tombstones().forEach((id, t) -> out.put("t/" + id, Json.text(SyncHashes.withoutSync(t))));
        r.secrets().forEach((id, s) -> out.put("s/" + id, s.entry() + "/" + new String(s.value(), UTF_8)));
        r.attachments().forEach((id, a) -> out.put("a/" + id, a.entry() + "/" + Json.text(a.header())));
        out.put("state/cardNumberHint", String.valueOf(r.state().get("cardNumberHint")));
        return out;
    }

    private static Map<String, String> text(Map<String, Obj> records) {
        Map<String, String> out = new TreeMap<>();
        records.forEach((k, v) -> out.put(k, Json.text(v)));
        return out;
    }

    /**
     * Every entry of {@code mine} is in the result (the same content, or a conflict copy of it: other ids for its
     * secrets and attachments, shared attachments left to the winner), or the other side's version of it
     * dominates it, or a tombstone does.
     */
    private static void assertNothingLost(Vault mine, Vault theirs, MergeResult r) {
        Map<String, String> results = new HashMap<>();
        r.entries().values().forEach(e -> results.put(logical(e, r), "x"));
        for (Map.Entry<String, Obj> e : mine.entries.entrySet()) {
            Obj version = e.getValue();
            if (results.containsKey(logical(version, mine))) {
                continue;
            }
            SyncMeta meta = SyncMerge.effective(version, mine.device);
            String hash = SyncHashes.contentHash(version);
            Obj other = theirs.entries.get(e.getKey());
            if (other != null && SyncMeta.dominates(SyncMerge.effective(other, "ffffffff"), SyncHashes.contentHash(other),
                    meta, hash)) {
                continue;
            }
            Obj tomb = r.tombstones().get(e.getKey());
            if (tomb != null) {
                SyncMeta t = SyncMerge.tombstoneMeta(tomb);
                if (t != null ? SyncMeta.dominates(t, SyncHashes.contentHash(tomb), meta, hash)
                        : SyncMerge.fallbackDominates(tomb, version)) {
                    continue;
                }
            }
            fail("version of " + e.getKey() + " lost: " + Json.text(version));
        }
    }

    /** An entry without ids that a conflict copy changes: secrets by value, no attachments, no {@code ext.sync}. */
    private static String logical(Obj entry, MergeResult r) {
        Map<String, byte[]> values = new HashMap<>();
        r.secrets().forEach((k, v) -> values.put(k, v.value()));
        return logical(entry, values);
    }

    private static String logical(Obj entry, Vault v) {
        return logical(entry, v.secrets);
    }

    private static String logical(Obj entry, Map<String, byte[]> secrets) {
        Obj e = EntryRefs.mapSecrets(SyncHashes.withoutSync(entry), id -> new String(secrets.get(id), UTF_8));
        return Json.text(Json.with(e, "attachments", Arr.EMPTY));
    }
}
