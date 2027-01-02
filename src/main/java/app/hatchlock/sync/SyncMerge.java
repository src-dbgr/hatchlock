package app.hatchlock.sync;

import app.hatchlock.sync.SyncModel.AttachmentOut;
import app.hatchlock.sync.SyncModel.Copy;
import app.hatchlock.sync.SyncModel.Exclusion;
import app.hatchlock.sync.SyncModel.KeyringKey;
import app.hatchlock.sync.SyncModel.MergeInput;
import app.hatchlock.sync.SyncModel.MergeResult;
import app.hatchlock.sync.SyncModel.PendingSlot;
import app.hatchlock.sync.SyncModel.SecretOut;
import app.hatchlock.sync.SyncModel.Slot;
import app.hatchlock.sync.SyncModel.SlotOutcome;
import app.hatchlock.sync.SyncModel.Snapshot;
import app.hatchlock.vault.JsonValue;
import app.hatchlock.vault.JsonValue.Arr;
import app.hatchlock.vault.JsonValue.Bool;
import app.hatchlock.vault.JsonValue.Member;
import app.hatchlock.vault.JsonValue.Num;
import app.hatchlock.vault.JsonValue.Obj;
import app.hatchlock.vault.JsonValue.Str;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;


/**
 * The reference merge of docs/sync-1.md: the live vault and the accepted snapshots of one epoch
 * merged into one result, n-way, deterministically, with conflict copies under derived ids. Pure:
 * no files, no SQLite, no clock (the caller passes {@code now}). The app uses it through {@link LocalMerge}.
 */
public final class SyncMerge {

    static final int MAX_REMOVED_SLOTS = 64;
    static final int MAX_PASSKEYS = 16;
    static final int MAX_DEVICE_SLOTS = 16;
    static final int MAX_DEVICES = 32;
    static final int MAX_SYNC_STATE = 12_000;
    static final int RECORD_LIMIT = 16_320;
    static final int MAX_KEYRING = 160;
    static final long ATTACHMENT_LIMIT = 33_554_432L;
    static final List<String> LWW_KEYS = List.of("cardNumberHint", "browserAccess");
    static final List<String> LOCAL_KEYS = List.of("migratedFrom", "migratedAt", "recoveryCode", "preUpdateBackups");
    static final List<String> UNION_KEYS = List.of("formatUpdates");
    static final List<String> KNOWN_STATE_KEYS = List.of("migratedFrom", "migratedAt", "recoveryCode",
            "preUpdateBackups", "rotation", "formatUpdates", "cardNumberHint", "browserAccess", "sync");

    private SyncMerge() {
    }

    // ================================================================== materialisation (section 6)

    /** The live vault after materialisation: the first step of every merge transaction. */
    public static Snapshot materialise(MergeInput in) {
        Snapshot live = in.live();
        String local = in.localDevice();
        SyncState sync = SyncState.of(live.state());
        Obj state = live.state();
        List<String> liveSlotIds = live.slots().stream().map(Slot::id).sorted().toList();

        List<String> chain = sync.chain();
        String since = sync.since();
        SyncState.Pub pub = sync.pub();
        TreeSet<String> removed = new TreeSet<>(sync.removedSlots());
        TreeMap<String, Obj> lww = new TreeMap<>(sync.lww());
        boolean rekeyed = chain.isEmpty() || !chain.getLast().equals(live.epoch());
        if (rekeyed) { // a re-key by a writer without sync (section 13.2)
            chain = SyncState.append(chain, live.epoch());
            pub = new SyncState.Pub(local, live.epoch(), 0, null, new TreeMap<>());
            removed = new TreeSet<>();
            lww.replaceAll((k, e) -> Json.with(e, "n", Num.of(0)));
        } else if (sync.slots() != null) { // slots removed by a writer without sync (section 10.1)
            for (String id : sync.slots()) {
                if (!liveSlotIds.contains(id)) {
                    removed.add(id);
                }
            }
        }
        countSettings(state, lww, sync.merge(), local, in.now());
        String forgot = sync.forgot();
        Obj rotation = Json.obj(state.get("rotation"));
        if (rotation != null) {
            since = Json.str(rotation.get("since"));
            if (rekeyed) {
                forgot = forgotAfterRekey(forgot, since);
            }
        } else if (since != null && (forgot == null || Json.compareInstants(forgot, since) < 0)) {
            forgot = since; // the forget step ran without sync (section 9.4)
        }
        SyncState newSync = sync.with(chain, since, sync.devices(), liveSlotIds, removed, lww, sync.merge(), forgot, pub);
        Obj newState = Json.with(state, "sync", newSync.toJson());

        TreeMap<String, Obj> entries = new TreeMap<>();
        live.entries().forEach((id, entry) -> {
            SyncMeta meta = effective(entry, local);
            entries.put(id, withMeta(entry, meta));
        });
        boolean indexApplies = in.index() != null && pub != null && in.index().seq() == pub.seq()
                && live.generation() >= in.index().generation() && !rekeyed;
        TreeMap<String, Obj> tombstones = new TreeMap<>();
        live.tombstones().forEach((id, t) -> {
            SyncMeta meta = tombstoneMeta(t);
            if (meta == null && indexApplies && in.index().entries().containsKey(id)) {
                SyncMeta indexed = in.index().entries().get(id);
                SyncMeta counted = indexed.plus(local, 1);
                meta = (counted.vv().size() <= SyncMeta.MAX_MEMBERS ? counted : indexed).withRev(EntryRefs.rev(t));
                t = withMeta(t, meta);
            }
            tombstones.put(id, t);
        });
        return live.withRecords(entries, tombstones, newState);
    }

    /**
     * {@code forgot} after a re-key at {@code since} (section 13.1): a time that is not before it, by a clock that ran
     * ahead or planted under the former key, would end the new rotation list in the next merge (9.4).
     */
    static String forgotAfterRekey(String forgot, String since) {
        return forgot != null && since != null && Json.compareInstants(forgot, since) >= 0 ? null : forgot;
    }

    /** Counts to {@code device} every setting that a writer changed without recording it in {@code lww} (section 9.3). */
    static void countSettings(Obj state, TreeMap<String, Obj> lww, Map<String, String> merge, String device, String now) {
        for (String key : lwwKeys(merge)) {
            Obj entry = lww.get(key);
            String v = SyncHashes.valueHash(state.get(key));
            if (entry != null && !v.equals(Json.str(entry.get("v")))) {
                lww.put(key, SyncState.lwwEntry(Math.min(Json.integer(entry.get("n")) + 1, Json.MAX_INTEGER), device, v,
                        now));
            }
        }
    }

    /** The keys merged as last writer wins: the two of format 7 and unknown keys declared {@code lww}. */
    static List<String> lwwKeys(Map<String, String> merge) {
        List<String> keys = new ArrayList<>(LWW_KEYS);
        merge.forEach((k, cls) -> {
            if ("lww".equals(cls) && !KNOWN_STATE_KEYS.contains(k)) {
                keys.add(k);
            }
        });
        return keys;
    }

    /**
     * The effective {@code ext.sync} of a version written by {@code publisher} (section 6.2): none,
     * invalid or a {@code rev} above the entry's gives a fresh one; a smaller {@code rev} counts the
     * missing edits to the publisher.
     */
    static SyncMeta effective(Obj entry, String publisher) {
        long rev = EntryRefs.rev(entry);
        SyncMeta meta = SyncMeta.read(ext(entry).get("sync"));
        if (meta == null || meta.rev() > rev) {
            return SyncMeta.fresh(SyncHashes.contentHash(entry), rev);
        }
        if (meta.rev() < rev) {
            return meta.plus(publisher, rev - meta.rev()).withRev(rev);
        }
        return meta;
    }

    /** The {@code ext.sync} of a tombstone if valid and written for its {@code rev}, else null (the fallback of 7.3). */
    static SyncMeta tombstoneMeta(Obj tombstone) {
        SyncMeta meta = SyncMeta.read(ext(tombstone).get("sync"));
        return meta != null && meta.rev() == EntryRefs.rev(tombstone) ? meta : null;
    }

    static Obj ext(Obj object) {
        Obj ext = Json.obj(object.get("ext"));
        return ext == null ? Obj.EMPTY : ext;
    }

    static Obj withMeta(Obj object, SyncMeta meta) {
        return Json.with(object, "ext", Json.with(ext(object), "sync", meta.toJson()));
    }

    // ================================================================== the merge

    private record Version(Obj json, SyncMeta meta, String hash, List<Integer> sources) {
    }

    private record Tomb(Obj json, SyncMeta meta) {
    }

    /** Merges the live vault with every accepted snapshot (section 5). */
    public static MergeResult merge(MergeInput in) {
        String local = in.localDevice();
        if (!SyncState.valid(in.live().state())) {
            return refused("damaged-state", List.of());
        }
        Snapshot live = materialise(in);
        SyncState liveSync = SyncState.of(live.state());
        List<String> notices = new ArrayList<>();
        List<Exclusion> excluded = new ArrayList<>();
        List<Snapshot> accepted = select(in, live, liveSync, excluded, notices);

        List<Snapshot> inputs = new ArrayList<>();
        inputs.add(live);
        inputs.addAll(accepted);
        try {
            if (liveSync.removedSlots().size() > MAX_REMOVED_SLOTS) {
                throw new Refusal("removed-slots-full");
            }
            Map<String, byte[]> secretValues = new HashMap<>();
            Map<String, Obj> headerValues = new HashMap<>();
            for (Snapshot s : inputs) {
                s.secrets().forEach(secretValues::putIfAbsent);
                s.attachments().forEach(headerValues::putIfAbsent);
            }
            // ---- entries and tombstones (sections 6 and 7)
            Set<String> ids = new TreeSet<>();
            Set<String> taken = new HashSet<>();
            for (Snapshot s : inputs) {
                ids.addAll(s.entries().keySet());
                ids.addAll(s.tombstones().keySet());
                taken.addAll(s.entries().keySet());
                taken.addAll(s.tombstones().keySet());
            }
            TreeMap<String, Obj> entries = new TreeMap<>();
            TreeMap<String, Obj> tombstones = new TreeMap<>();
            List<Copy> copies = new ArrayList<>();
            CopyMaker maker = new CopyMaker(in.kSync(), taken, secretValues, headerValues, entries, copies);
            for (String id : ids) {
                mergeId(id, inputs, entries, tombstones, maker);
            }
            // ---- state (section 9) and settings (section 9.5)
            Obj state = mergeState(in, live, liveSync, accepted, notices);
            applySettings(in, state, entries, secretValues);
            // ---- secrets and attachments follow their entries (section 7.5)
            TreeMap<String, SecretOut> secrets = new TreeMap<>();
            TreeMap<String, AttachmentOut> attachments = new TreeMap<>();
            long attachmentBytes = 0;
            for (Map.Entry<String, Obj> e : entries.entrySet()) {
                for (String sid : EntryRefs.secrets(e.getValue())) {
                    secrets.put(sid, new SecretOut(e.getKey(), Objects.requireNonNull(secretValues.get(sid),
                            "no secret record " + sid)));
                }
                for (String aid : EntryRefs.attachments(e.getValue())) {
                    Obj header = Objects.requireNonNull(headerValues.get(aid), "no attachment header " + aid);
                    attachments.put(aid, new AttachmentOut(e.getKey(), header));
                    attachmentBytes += Json.integer(header.get("size"));
                }
            }
            // ---- keyring (section 9.6)
            List<KeyringKey> keyring = mergeKeyring(in, inputs, entries);
            // ---- slots (section 10)
            SlotOutcome slots = mergeSlots(live, liveSync, accepted);
            // ---- limits (section 5.4)
            if (attachmentBytes > ATTACHMENT_LIMIT) {
                throw new Refusal("attachment-limit");
            }
            for (Obj entry : entries.values()) {
                if (entry.canonical().length > RECORD_LIMIT) {
                    throw new Refusal("record-limit");
                }
            }
            if (state.get("sync").canonical().length > MAX_SYNC_STATE || state.canonical().length > RECORD_LIMIT) {
                throw new Refusal("state-too-large");
            }
            copies.sort(Comparator.comparing(Copy::id));
            excluded.sort(EXCLUSION_ORDER);
            notices.sort(Comparator.naturalOrder());
            return new MergeResult(null, excluded, entries, tombstones, secrets, attachments, copies, keyring, state,
                    slots, notices);
        } catch (Refusal r) {
            return refused(r.getMessage(), excluded);
        }
    }

    static final Comparator<Exclusion> EXCLUSION_ORDER =
            Comparator.comparing(Exclusion::device).thenComparingLong(Exclusion::seq);

    private static MergeResult refused(String reason, List<Exclusion> excluded) {
        excluded = new ArrayList<>(excluded);
        excluded.sort(EXCLUSION_ORDER);
        return new MergeResult(reason, excluded, new TreeMap<>(), new TreeMap<>(), new TreeMap<>(), new TreeMap<>(),
                List.of(), List.of(), null, null, List.of());
    }

    /** A refusal of the merged result as a whole (section 5.4): nothing is written. */
    static final class Refusal extends RuntimeException {
        @java.io.Serial
        private static final long serialVersionUID = 1L;

        Refusal(String reason) {
            super(reason, null, false, false);
        }
    }

    // ------------------------------------------------------------------ which snapshots take part (5.2)

    private static List<Snapshot> select(MergeInput in, Snapshot live, SyncState liveSync, List<Exclusion> excluded,
                                         List<String> notices) {
        List<Snapshot> peers = new ArrayList<>(in.peers());
        peers.sort(Comparator.comparing(Snapshot::device).thenComparingLong(Snapshot::seq));
        List<Snapshot> candidates = new ArrayList<>();
        for (Snapshot peer : peers) {
            if (!SyncState.valid(peer.state())) {
                excluded.add(new Exclusion(peer.device(), peer.seq(), "damaged-state"));
                continue;
            }
            SyncState ps = SyncState.of(peer.state());
            String reason = null;
            if (!liveSync.vault().equals(ps.vault())) {
                reason = "other-vault";
            } else if (!peer.epoch().equals(live.epoch())) {
                reason = "other-epoch";
            } else if (peer.device().equals(in.localDevice())) {
                reason = "own-id";
            } else if (liveSync.devices().containsKey(peer.device())
                    && liveSync.devices().get(peer.device()).has("removed")) {
                reason = "removed-device";
            } else {
                SyncState.Seen seen = liveSync.pub().seen().get(peer.device());
                Sequences.PeerVerdict verdict = Sequences.classifyPeer(seen == null ? 0 : seen.seq(),
                        seen == null ? null : seen.ident(), peer.seq(), peer.ident());
                switch (verdict) {
                    case OLDER -> reason = "older";
                    case REUSED -> reason = "reused-seq";
                    case KNOWN -> reason = "already-merged";
                    case IMPLAUSIBLE -> notices.add("implausible-seq " + peer.device());
                    case MERGE -> {
                    }
                }
            }
            if (reason != null) {
                excluded.add(new Exclusion(peer.device(), peer.seq(), reason));
            } else {
                candidates.add(peer);
            }
        }
        // records with one id and other content (section 7.5): secrets, headers, slots
        Set<Snapshot> damaged = new HashSet<>();
        markInconsistentSecrets(live, candidates, damaged);
        markInconsistent(live, candidates, s -> textMap(s.attachments()), damaged);
        markInconsistent(live, candidates, SyncMerge::slotMap, damaged);
        List<Snapshot> consistent = new ArrayList<>();
        for (Snapshot peer : candidates) {
            if (damaged.contains(peer)) {
                excluded.add(new Exclusion(peer.device(), peer.seq(), "damaged"));
            } else {
                consistent.add(peer);
            }
        }
        // capacity, in the order of the peers (section 5.2)
        TreeSet<String> removedUnion = new TreeSet<>(liveSync.removedSlots());
        Map<String, Integer> slotKinds = new TreeMap<>();
        live.slots().forEach(s -> slotKinds.put(s.id(), s.kind()));
        Set<String> deviceIds = new TreeSet<>(liveSync.devices().keySet());
        List<Snapshot> accepted = new ArrayList<>();
        for (Snapshot peer : consistent) {
            SyncState ps = SyncState.of(peer.state());
            TreeSet<String> r = new TreeSet<>(removedUnion);
            r.addAll(ps.removedSlots());
            Map<String, Integer> k = new TreeMap<>(slotKinds);
            peer.slots().forEach(s -> k.put(s.id(), s.kind()));
            Set<String> d = new TreeSet<>(deviceIds);
            d.addAll(ps.devices().keySet());
            long passkeys = k.entrySet().stream().filter(e -> !r.contains(e.getKey()) && e.getValue() == 2).count();
            long deviceSlots = k.entrySet().stream().filter(e -> !r.contains(e.getKey()) && e.getValue() == 4).count();
            String reason = r.size() > MAX_REMOVED_SLOTS ? "removed-slots-full"
                    : passkeys > MAX_PASSKEYS ? "too-many-passkeys"
                    : deviceSlots > MAX_DEVICE_SLOTS ? "too-many-device-slots"
                    : d.size() > MAX_DEVICES ? "too-many-devices" : null;
            if (reason != null) {
                excluded.add(new Exclusion(peer.device(), peer.seq(), reason));
            } else {
                removedUnion = r;
                slotKinds.clear();
                slotKinds.putAll(k);
                deviceIds = d;
                accepted.add(peer);
            }
        }
        return accepted;
    }

    /**
     * {@link #markInconsistent} for secrets, comparing the plaintexts as bytes: no copy of a secret is made
     * (DESIGN 7: secrets stay in arrays the caller wipes, never in strings).
     */
    private static void markInconsistentSecrets(Snapshot live, List<Snapshot> peers, Set<Snapshot> damaged) {
        Map<String, List<byte[]>> values = new HashMap<>();
        for (Snapshot peer : peers) {
            peer.secrets().forEach((id, v) -> {
                if (!live.secrets().containsKey(id)) {
                    List<byte[]> seen = values.computeIfAbsent(id, x -> new ArrayList<>());
                    if (seen.stream().noneMatch(b -> java.security.MessageDigest.isEqual(b, v))) {
                        seen.add(v);
                    }
                }
            });
        }
        for (Snapshot peer : peers) {
            peer.secrets().forEach((id, v) -> {
                byte[] own = live.secrets().get(id);
                if (own != null ? !java.security.MessageDigest.isEqual(own, v) : values.get(id).size() > 1) {
                    damaged.add(peer);
                }
            });
        }
    }

    private static Map<String, String> textMap(Map<String, Obj> map) {
        Map<String, String> out = new TreeMap<>();
        map.forEach((k, v) -> out.put(k, Json.text(v)));
        return out;
    }

    private static Map<String, String> slotMap(Snapshot s) {
        Map<String, String> out = new TreeMap<>();
        s.slots().forEach(slot -> out.put(slot.id(), slot.kind() + "/" + slot.params() + "/" + slot.created()));
        return out;
    }

    /**
     * A peer is damaged if it holds an id of the live vault with other content, or an id that
     * other peers (but not the live vault) hold with other content.
     */
    private static void markInconsistent(Snapshot live, List<Snapshot> peers,
                                         java.util.function.Function<Snapshot, Map<String, String>> view,
                                         Set<Snapshot> damaged) {
        Map<String, String> liveView = view.apply(live);
        Map<String, Set<String>> values = new HashMap<>();
        for (Snapshot peer : peers) {
            view.apply(peer).forEach((id, v) -> {
                if (!liveView.containsKey(id)) {
                    values.computeIfAbsent(id, x -> new HashSet<>()).add(v);
                }
            });
        }
        for (Snapshot peer : peers) {
            view.apply(peer).forEach((id, v) -> {
                if (liveView.containsKey(id) ? !liveView.get(id).equals(v) : values.get(id).size() > 1) {
                    damaged.add(peer);
                }
            });
        }
    }

    // ------------------------------------------------------------------ one id (sections 6 and 7)

    private static void mergeId(String id, List<Snapshot> inputs, TreeMap<String, Obj> entries,
                                TreeMap<String, Obj> tombstones, CopyMaker maker) {
        List<Version> versions = new ArrayList<>();
        List<Obj> tombs = new ArrayList<>();
        for (int i = 0; i < inputs.size(); i++) {
            Snapshot s = inputs.get(i);
            Obj entry = s.entries().get(id);
            if (entry != null) {
                versions.add(new Version(entry, effective(entry, s.device()), SyncHashes.contentHash(entry), List.of(i)));
            }
            Obj t = s.tombstones().get(id);
            if (t != null) {
                tombs.add(t);
            }
        }
        Tomb tomb = null;
        List<Obj> fallbacks = new ArrayList<>();
        if (!tombs.isEmpty()) {
            tomb = joinTombstones(tombs);
            for (Obj t : tombs) {
                if (tombstoneMeta(t) == null) {
                    fallbacks.add(t);
                }
            }
            tombstones.put(id, tomb.json());
            Tomb tb = tomb;
            String tombHash = SyncHashes.contentHash(tomb.json());
            versions.removeIf(v -> (tb.meta() != null && SyncMeta.dominates(tb.meta(), tombHash, v.meta(), v.hash()))
                    || fallbacks.stream().anyMatch(f -> fallbackDominates(f, v.json())));
        }
        List<Version> maximal = maximal(combine(versions));
        if (maximal.isEmpty()) {
            return;
        }
        if (tomb != null) { // edited concurrently with the purge (7.3)
            for (Version v : maximal) {
                maker.make(id, v, "purge", null, null);
            }
            return;
        }
        Version winner = maximal.getFirst();
        for (Version v : maximal) {
            if (orderKey().compare(v, winner) > 0) {
                winner = v;
            }
        }
        TreeMap<String, Long> vv = new TreeMap<>();
        TreeSet<String> base = new TreeSet<>();
        String rekey = null;
        for (Version v : maximal) {
            vv = SyncMeta.join(vv, v.meta().vv());
            base = SyncMeta.joinBases(base, v.meta().base());
            rekey = later(rekey, v.meta().rekey());
        }
        requireRoom(vv);
        SyncMeta result = new SyncMeta(vv, base, EntryRefs.rev(winner.json()), winner.meta().of(), winner.meta().why(),
                rekey);
        entries.put(id, withMeta(winner.json(), result));
        Set<String> shared = new HashSet<>(EntryRefs.attachments(winner.json()));
        for (Version v : maximal) {
            if (v != winner) {
                maker.make(id, v, "edit", shared, null);
            }
        }
    }

    /** A vector the merge makes holds at most 32 devices (5.4): a larger one would be read as no vector. */
    private static void requireRoom(TreeMap<String, Long> vv) {
        if (vv.size() > SyncMeta.MAX_MEMBERS) {
            throw new Refusal("vector-full");
        }
    }

    /** Versions with one content hash combined into one: vectors and bases joined (6.4 step 1). */
    private static List<Version> combine(List<Version> versions) {
        Map<String, List<Version>> byHash = new TreeMap<>();
        for (Version v : versions) {
            byHash.computeIfAbsent(v.hash(), h -> new ArrayList<>()).add(v);
        }
        List<Version> out = new ArrayList<>();
        for (List<Version> group : byHash.values()) {
            Version rep = group.getFirst();
            for (Version v : group) {
                if (Json.compareBytes(v.json().canonical(), rep.json().canonical()) < 0) {
                    rep = v;
                }
            }
            TreeMap<String, Long> vv = new TreeMap<>();
            TreeSet<String> base = new TreeSet<>();
            String rekey = null;
            String of = null;
            String why = null;
            byte[] copyFrom = null;
            List<Integer> sources = new ArrayList<>();
            for (Version v : group) {
                vv = SyncMeta.join(vv, v.meta().vv());
                base = SyncMeta.joinBases(base, v.meta().base());
                rekey = later(rekey, v.meta().rekey());
                if (v.meta().of() != null && (copyFrom == null || Json.compareBytes(v.json().canonical(), copyFrom) < 0)) {
                    copyFrom = v.json().canonical();
                    of = v.meta().of();
                    why = v.meta().why();
                }
                sources.addAll(v.sources());
            }
            out.add(new Version(rep.json(), new SyncMeta(vv, base, rep.meta().rev(), of, why, rekey), rep.hash(),
                    sources));
        }
        return out;
    }

    private static List<Version> maximal(List<Version> versions) {
        List<Version> out = new ArrayList<>();
        for (Version v : versions) {
            boolean dominated = false;
            for (Version w : versions) {
                if (w != v && SyncMeta.dominates(w.meta(), w.hash(), v.meta(), v.hash())) {
                    dominated = true;
                    break;
                }
            }
            if (!dominated) {
                out.add(v);
            }
        }
        return out;
    }

    /** The order key of concurrent versions (6.3): {@code updated}, {@code rev}, content hash. */
    private static Comparator<Version> orderKey() {
        return (a, b) -> {
            int c = Json.compareInstants(Json.str(a.json().get("updated")), Json.str(b.json().get("updated")));
            if (c == 0) {
                c = Long.compare(EntryRefs.rev(a.json()), EntryRefs.rev(b.json()));
            }
            return c != 0 ? c : a.hash().compareTo(b.hash());
        };
    }

    static String later(String a, String b) {
        if (a == null) {
            return b;
        }
        if (b == null) {
            return a;
        }
        return Json.compareInstants(a, b) >= 0 ? a : b;
    }

    /** Tombstones of one id (7.1): the largest {@code (deleted, rev, SHA-512 without ext.sync)}, vectors joined. */
    private static Tomb joinTombstones(List<Obj> tombs) {
        Obj chosen = null;
        for (Obj t : tombs) {
            if (chosen == null || compareTombstones(t, chosen) > 0) {
                chosen = t;
            }
        }
        TreeMap<String, Long> vv = new TreeMap<>();
        TreeSet<String> base = new TreeSet<>();
        String rekey = null;
        boolean any = false;
        for (Obj t : tombs) {
            SyncMeta m = tombstoneMeta(t);
            if (m != null) {
                any = true;
                vv = SyncMeta.join(vv, m.vv());
                base = SyncMeta.joinBases(base, m.base());
                rekey = later(rekey, m.rekey());
            }
        }
        if (!any) {
            return new Tomb(chosen, null);
        }
        requireRoom(vv);
        SyncMeta own = tombstoneMeta(chosen);
        SyncMeta meta = new SyncMeta(vv, base, EntryRefs.rev(chosen), own == null ? null : own.of(),
                own == null ? null : own.why(), rekey);
        return new Tomb(withMeta(chosen, meta), meta);
    }

    private static int compareTombstones(Obj a, Obj b) {
        int c = Json.compareInstants(Json.str(a.get("deleted")), Json.str(b.get("deleted")));
        if (c == 0) {
            c = Long.compare(EntryRefs.rev(a), EntryRefs.rev(b));
        }
        if (c == 0) {
            c = Json.compareBytes(SyncHashes.sha512(SyncHashes.withoutSync(a).canonical()),
                    SyncHashes.sha512(SyncHashes.withoutSync(b).canonical()));
        }
        return c;
    }

    /** The fallback of 7.3: a tombstone without {@code ext.sync} dominates a version older by {@code rev} and time. */
    static boolean fallbackDominates(Obj tombstone, Obj entry) {
        return EntryRefs.rev(entry) < EntryRefs.rev(tombstone)
                && Json.compareInstants(Json.str(entry.get("updated")), Json.str(tombstone.get("deleted"))) <= 0;
    }

    // ------------------------------------------------------------------ conflict copies (section 6.5)

    /** Makes conflict copies; shared with the catch-up. */
    static final class CopyMaker {
        private final byte[] kSync;
        private final Set<String> taken;
        private final Map<String, byte[]> secretValues;
        private final Map<String, Obj> headerValues;
        private final Map<String, Obj> entries;
        private final List<Copy> copies;

        CopyMaker(byte[] kSync, Set<String> taken, Map<String, byte[]> secretValues, Map<String, Obj> headerValues,
                  Map<String, Obj> entries, List<Copy> copies) {
            this.kSync = kSync;
            this.taken = taken;
            this.secretValues = secretValues;
            this.headerValues = headerValues;
            this.entries = entries;
            this.copies = copies;
        }

        void make(String entryId, Version loser, String why, Set<String> winnerAttachments, String rekey) {
            make(entryId, loser.json(), why, winnerAttachments, rekey);
        }

        /**
         * A copy of {@code loser} under {@code derived("copy", entry id || H(loser))}, unless that id
         * is already an entry or a tombstone. Attachments the winner refers to stay with the winner,
         * unless the loser is read-only.
         *
         * @return false if the id was taken
         */
        boolean make(String entryId, Obj loser, String why, Set<String> winnerAttachments, String rekey) {
            String copyId = SyncHashes.derivedId(kSync, "copy", entryId, SyncHashes.contentHash(loser));
            if (taken.contains(copyId) || entries.containsKey(copyId)) {
                return false;
            }
            taken.add(copyId);
            Obj copy = EntryRefs.mapSecrets(loser, sid -> {
                String nid = SyncHashes.derivedId(kSync, "copy-secret", copyId, sid);
                secretValues.put(nid, secretValues.get(sid));
                return nid;
            });
            boolean readOnly = EntryRefs.readOnly(loser);
            List<JsonValue> refs = new ArrayList<>();
            for (String aid : EntryRefs.attachments(loser)) {
                if (!readOnly && winnerAttachments != null && winnerAttachments.contains(aid)) {
                    continue;
                }
                String nid = SyncHashes.derivedId(kSync, "copy-attachment", copyId, aid);
                headerValues.put(nid, headerValues.get(aid));
                refs.add(Json.object("id", new Str(nid)));
            }
            copy = Json.with(copy, "attachments", new Arr(refs));
            SyncMeta meta = new SyncMeta(new TreeMap<>(), new TreeSet<>(List.of(SyncHashes.contentHash(copy))),
                    EntryRefs.rev(loser), entryId, why, rekey);
            entries.put(copyId, withMeta(copy, meta));
            copies.add(new Copy(copyId, entryId, why));
            return true;
        }
    }

    // ------------------------------------------------------------------ settings (section 9.5)

    private static void applySettings(MergeInput in, Obj state, TreeMap<String, Obj> entries,
                                      Map<String, byte[]> secretValues) {
        boolean on = !(state.get("cardNumberHint") instanceof Bool(boolean b)) || b;
        // the time of the setting's change, so that every device that re-applies it writes the same content
        Obj setting = Json.obj(Json.obj(Json.obj(state.get("sync")).get("lww")).get("cardNumberHint"));
        String at = setting == null ? null : Json.str(setting.get("at"));
        for (Map.Entry<String, Obj> e : new ArrayList<>(entries.entrySet())) {
            Obj entry = e.getValue();
            if (EntryRefs.readOnly(entry) || EntryRefs.rev(entry) >= Json.MAX_INTEGER) {
                continue;
            }
            List<JsonValue> fields = new ArrayList<>();
            boolean changed = false;
            for (JsonValue item : Json.items(entry.get("fields"))) {
                Obj field = (Obj) item;
                String hint = Json.str(field.get("hint"));
                if (hint != null) {
                    String want = on && "card.number".equals(Json.str(field.get("role")))
                            ? cardHint(secretValues.get(Json.str(field.get("secret")))) : on ? hint : "";
                    if (!want.equals(hint)) {
                        field = Json.with(field, "hint", new Str(want));
                        changed = true;
                    }
                }
                fields.add(field);
            }
            if (changed) {
                long rev = EntryRefs.rev(entry) + 1;
                String updated = later(Json.str(entry.get("updated")), at);
                Obj next = Json.with(Json.with(Json.with(entry, "fields", new Arr(fields)), "rev", Num.of(rev)),
                        "updated", new Str(updated));
                SyncMeta meta = SyncMeta.read(ext(entry).get("sync")).plus(in.localDevice(), 1).withRev(rev);
                if (on && meta.vv().size() > SyncMeta.MAX_MEMBERS) {
                    continue; // a missing hint is no reason to refuse the merge
                }
                requireRoom(new TreeMap<>(meta.vv()));
                entries.put(e.getKey(), withMeta(next, meta));
            }
        }
    }

    /** The card number hint of format 7, 9.3.1: the last four ASCII digits, or {@code ""}. */
    static String cardHint(byte[] value) {
        if (value == null) {
            return "";
        }
        // the last four ASCII digits of the UTF-8 bytes (no byte of a multi-byte character is an ASCII digit),
        // without a string of the secret
        char[] last = new char[4];
        int found = 0;
        for (int i = value.length - 1; i >= 0 && found < 4; i--) {
            if (value[i] >= '0' && value[i] <= '9') {
                last[3 - found++] = (char) value[i];
            }
        }
        return found < 4 ? "" : new String(last);
    }

    // ------------------------------------------------------------------ keyring (section 9.6)

    private static List<KeyringKey> mergeKeyring(MergeInput in, List<Snapshot> inputs, Map<String, Obj> entries) {
        Map<String, KeyringKey> union = new TreeMap<>();
        for (Snapshot s : inputs) {
            for (KeyringKey key : s.keyring()) {
                KeyringKey had = union.putIfAbsent(key.parameters(), key);
                if (had != null && !had.key().equals(key.key())) {
                    throw new Refusal("keyring-conflict");
                }
            }
        }
        String own = in.vault().tokenSalt() + "/" + in.vault().m() + "/" + in.vault().t() + "/" + in.vault().p();
        Set<String> needed = new HashSet<>();
        for (Obj entry : entries.values()) {
            for (String token : EntryRefs.tokens(entry)) {
                String parameters = EntryRefs.tokenParameters(token);
                if (parameters != null && !parameters.equals(own)) {
                    needed.add(parameters);
                }
            }
        }
        List<KeyringKey> out = new ArrayList<>();
        // the order of the live vault's keyring, then new keys in the order of their parameters
        LinkedHashMap<String, KeyringKey> ordered = new LinkedHashMap<>();
        for (KeyringKey key : inputs.getFirst().keyring()) {
            ordered.put(key.parameters(), key);
        }
        union.forEach(ordered::putIfAbsent);
        ordered.forEach((p, key) -> {
            if (needed.contains(p)) {
                out.add(key);
            }
        });
        if (out.size() > MAX_KEYRING) {
            throw new Refusal("keyring-full");
        }
        return out;
    }

    // ------------------------------------------------------------------ slots (section 10)

    private static SlotOutcome mergeSlots(Snapshot live, SyncState liveSync, List<Snapshot> accepted) {
        TreeSet<String> removed = new TreeSet<>(liveSync.removedSlots());
        TreeMap<String, Slot> all = new TreeMap<>();
        TreeMap<String, TreeSet<String>> holders = new TreeMap<>();
        TreeMap<String, TreeSet<String>> removers = new TreeMap<>();
        List<Snapshot> inputs = new ArrayList<>();
        inputs.add(live);
        inputs.addAll(accepted);
        for (Snapshot s : inputs) {
            SyncState ss = s == live ? liveSync : SyncState.of(s.state());
            removed.addAll(ss.removedSlots());
            for (String id : ss.removedSlots()) {
                removers.computeIfAbsent(id, x -> new TreeSet<>()).add(s.device());
            }
            for (Slot slot : s.slots()) {
                all.putIfAbsent(slot.id(), slot);
                holders.computeIfAbsent(slot.id(), x -> new TreeSet<>()).add(s.device());
            }
        }
        TreeSet<String> liveIds = new TreeSet<>();
        live.slots().forEach(s -> liveIds.add(s.id()));
        TreeSet<String> candidate = new TreeSet<>(all.keySet());
        candidate.removeAll(removed);
        List<PendingSlot> pending = new ArrayList<>();
        for (String id : candidate) {
            if (!liveIds.contains(id)) {
                pending.add(new PendingSlot("add", id, all.get(id).kind(), List.copyOf(holders.get(id))));
            }
        }
        for (String id : liveIds) {
            if (!candidate.contains(id)) {
                pending.add(new PendingSlot("remove", id, all.get(id).kind(),
                        List.copyOf(removers.getOrDefault(id, new TreeSet<>()))));
            }
        }
        pending.sort(Comparator.comparing(PendingSlot::id));
        String decision = null;
        if (!pending.isEmpty()) {
            decision = decision(candidate.stream().map(id -> all.get(id).kind()).toList());
        }
        return new SlotOutcome(List.copyOf(liveIds), List.copyOf(removed), pending, decision);
    }

    private static String decision(List<Integer> kinds) {
        long masters = kinds.stream().filter(kind -> kind == 1).count();
        long recovery = kinds.stream().filter(kind -> kind == 3).count();
        long passkeys = kinds.stream().filter(kind -> kind == 2).count();
        return masters > 1 ? "two-masters" : recovery > 1 ? "two-recovery"
                : recovery != 1 || masters + passkeys == 0 ? "slot-set" : null;
    }

    /**
     * The slot outcome of everything that is held, whichever merge brought it.
     *
     * @param live    the kinds of the live vault's slots by id
     * @param removed the live vault's {@code removedSlots}
     * @param brought pending changes as single devices brought them; what is live or removed by now does not count
     */
    static SlotOutcome held(Map<String, Integer> live, Collection<String> removed, List<PendingSlot> brought) {
        TreeMap<String, PendingSlot> pending = new TreeMap<>();
        live.forEach((id, kind) -> {
            if (removed.contains(id)) {
                pending.put(id, new PendingSlot("remove", id, kind, List.of()));
            }
        });
        for (PendingSlot slot : brought) {
            if (slot.change().equals("remove") ? pending.containsKey(slot.id())
                    : !live.containsKey(slot.id()) && !removed.contains(slot.id())) {
                pending.merge(slot.id(), slot, (a, b) -> {
                    TreeSet<String> from = new TreeSet<>(a.from());
                    from.addAll(b.from());
                    return new PendingSlot(a.change(), a.id(), a.kind(), List.copyOf(from));
                });
            }
        }
        List<Integer> kinds = new ArrayList<>();
        live.forEach((id, kind) -> {
            if (!pending.containsKey(id)) { // else it is a pending removal
                kinds.add(kind);
            }
        });
        pending.values().stream().filter(slot -> slot.change().equals("add")).forEach(slot -> kinds.add(slot.kind()));
        return new SlotOutcome(live.keySet().stream().sorted().toList(), removed.stream().sorted().toList(),
                List.copyOf(pending.values()), pending.isEmpty() ? null : decision(kinds));
    }

    // ------------------------------------------------------------------ the state record (section 9)

    private static Obj mergeState(MergeInput in, Snapshot live, SyncState liveSync, List<Snapshot> accepted,
                                  List<String> notices) {
        List<Obj> states = new ArrayList<>();
        List<SyncState> syncs = new ArrayList<>();
        states.add(live.state());
        syncs.add(liveSync);
        for (Snapshot s : accepted) {
            states.add(s.state());
            syncs.add(SyncState.of(s.state()));
        }
        // ---- sync
        TreeMap<String, Obj> devices = new TreeMap<>();
        for (SyncState s : syncs) {
            s.devices().forEach((id, record) -> devices.merge(id, record, SyncMerge::joinDevice));
        }
        for (String id : devices.keySet()) {
            if (!liveSync.devices().containsKey(id) && !devices.get(id).has("removed")) {
                notices.add("new-device " + id);
            }
        }
        if (devices.containsKey(in.localDevice()) && devices.get(in.localDevice()).has("removed")) {
            notices.add("this-device-removed");
        }
        TreeSet<String> removedSlots = new TreeSet<>();
        TreeMap<String, String> merge = new TreeMap<>();
        Set<String> conflicting = new HashSet<>();
        String forgot = null;
        for (SyncState s : syncs) {
            removedSlots.addAll(s.removedSlots());
            s.merge().forEach((k, cls) -> {
                String had = merge.putIfAbsent(k, cls);
                if (had != null && !had.equals(cls)) {
                    conflicting.add(k);
                }
            });
            forgot = later(forgot, s.forgot());
        }
        conflicting.forEach(k -> merge.put(k, "local"));
        // last writer wins (9.3)
        TreeMap<String, Obj> lww = new TreeMap<>();
        Map<String, JsonValue> lwwValues = new HashMap<>();
        Set<String> lwwAbsent = new HashSet<>();
        for (String key : lwwKeys(merge)) {
            int best = -1;
            Lww bestKey = null;
            for (int i = 0; i < states.size(); i++) {
                Obj entry = syncs.get(i).lww().get(key);
                JsonValue value = states.get(i).get(key);
                Lww k = entry == null ? new Lww(0, "", SyncHashes.valueHash(value))
                        : new Lww(Json.integer(entry.get("n")), Json.str(entry.get("dev")), Json.str(entry.get("v")));
                if (bestKey == null || k.compareTo(bestKey) > 0) {
                    best = i;
                    bestKey = k;
                }
            }
            Obj entry = syncs.get(best).lww().get(key);
            if (entry != null) {
                lww.put(key, entry);
            }
            JsonValue value = states.get(best).get(key);
            if (value == null) {
                lwwAbsent.add(key);
            } else {
                lwwValues.put(key, value);
            }
        }
        liveSync.lww().forEach(lww::putIfAbsent); // entries of keys that are no longer lww keys stay
        TreeMap<String, SyncState.Seen> seen = new TreeMap<>(liveSync.pub().seen());
        for (Snapshot s : accepted) {
            SyncState.Seen had = seen.get(s.device());
            SyncState.Seen recorded = liveSync.pub().seen().get(s.device());
            boolean implausible = Sequences.classifyPeer(recorded == null ? 0 : recorded.seq(),
                    recorded == null ? null : recorded.ident(), s.seq(), s.ident()) == Sequences.PeerVerdict.IMPLAUSIBLE;
            if (!implausible && (had == null || had.seq() < s.seq())) {
                seen.put(s.device(), new SyncState.Seen(s.seq(), s.ident().substring(0, 16)));
            }
        }
        SyncState.Pub p = liveSync.pub();
        SyncState sync = liveSync.with(liveSync.chain(), liveSync.since(), devices, liveSync.slots(), removedSlots, lww,
                merge, forgot, new SyncState.Pub(p.dev(), p.epoch(), p.seq(), p.at(), seen));

        // ---- the other keys (9.4)
        LinkedHashMap<String, JsonValue> result = new LinkedHashMap<>();
        for (Member m : live.state().members()) {
            result.put(m.key(), m.value());
        }
        TreeMap<String, JsonValue> added = new TreeMap<>();
        Set<String> keys = new TreeSet<>();
        states.forEach(s -> keys.addAll(s.keys()));
        for (String key : keys) {
            JsonValue value;
            String cls = KNOWN_STATE_KEYS.contains(key) ? null : merge.getOrDefault(key, "local");
            if (key.equals("sync")) {
                value = sync.toJson();
            } else if (key.equals("rotation")) {
                value = mergeRotation(states, forgot);
            } else if (LWW_KEYS.contains(key) || "lww".equals(cls)) {
                value = lwwAbsent.contains(key) ? null : lwwValues.get(key);
            } else if (key.equals("formatUpdates")) {
                value = union(states, key, true);
            } else if ("union".equals(cls)) {
                value = allArrays(states, key) ? union(states, key, false) : local(states, key);
            } else {
                value = local(states, key); // LOCAL_KEYS, undeclared and declared local keys
            }
            if (value == null) {
                result.remove(key);
            } else if (result.containsKey(key)) {
                result.put(key, value);
            } else {
                added.put(key, value);
            }
        }
        // lww keys absent in every input but whose winner is absent stay absent; nothing else to add
        result.putAll(added);
        List<Member> members = new ArrayList<>();
        result.forEach((k, v) -> members.add(new Member(k, v)));
        return new Obj(members);
    }

    private record Lww(long n, String dev, String v) implements Comparable<Lww> {
        @Override
        public int compareTo(Lww o) {
            int c = Long.compare(n, o.n);
            if (c == 0) {
                c = Json.compareUtf8(dev, o.dev);
            }
            return c != 0 ? c : Json.compareUtf8(v, o.v);
        }
    }

    private static Obj joinDevice(Obj a, Obj b) {
        if (a.has("removed") || b.has("removed")) {
            String ra = Json.str(a.get("removed"));
            String rb = Json.str(b.get("removed"));
            String earliest = ra == null ? rb : rb == null ? ra : Json.compareInstants(ra, rb) <= 0 ? ra : rb;
            return Json.object("removed", new Str(earliest));
        }
        Obj newer = a;
        int c = Json.compareInstants(Json.str(b.get("labelAt")), Json.str(a.get("labelAt")));
        if (c > 0 || c == 0 && Json.compareUtf8(Json.str(b.get("label")), Json.str(a.get("label"))) > 0) {
            newer = b;
        }
        String addedA = Json.str(a.get("added"));
        String addedB = Json.str(b.get("added"));
        String added = Json.compareInstants(addedA, addedB) <= 0 ? addedA : addedB;
        return Json.object("label", newer.get("label"), "labelAt", newer.get("labelAt"), "added", new Str(added));
    }

    private static JsonValue mergeRotation(List<Obj> states, String forgot) {
        String since = null;
        for (Obj s : states) {
            Obj r = Json.obj(s.get("rotation"));
            if (r != null) {
                String rs = Json.str(r.get("since"));
                if (rs != null && (forgot == null || Json.compareInstants(forgot, rs) < 0)) { // none: not an open list
                    since = later(since, rs);
                }
            }
        }
        if (since == null) {
            return null;
        }
        TreeSet<String> ids = new TreeSet<>();
        for (Obj s : states) {
            Obj r = Json.obj(s.get("rotation"));
            if (r != null && since.equals(Json.str(r.get("since")))) {
                ids.addAll(SyncState.strings(r.get("entries")));
            }
        }
        return Json.object("since", new Str(since), "entries", SyncState.strArray(ids));
    }

    private static boolean allArrays(List<Obj> states, String key) {
        return states.stream().map(s -> s.get(key)).filter(Objects::nonNull).allMatch(v -> v instanceof Arr);
    }

    /**
     * The union of the items of an array-valued key, items compared by their canonical bytes;
     * {@code formatUpdates} ordered by {@code at}, then {@code from}, then bytes; others by bytes.
     */
    private static JsonValue union(List<Obj> states, String key, boolean formatUpdates) {
        TreeMap<String, JsonValue> items = new TreeMap<>(SyncMerge::compareCanonical);
        boolean any = false;
        for (Obj s : states) {
            if (s.get(key) != null) {
                any = true;
                for (JsonValue item : Json.items(s.get(key))) {
                    items.putIfAbsent(Json.text(item), item);
                }
            }
        }
        if (!any) {
            return null;
        }
        List<JsonValue> list = new ArrayList<>(items.values());
        if (formatUpdates) {
            list.sort((a, b) -> {
                int c = Json.compareInstants(Json.str(((Obj) a).get("at")), Json.str(((Obj) b).get("at")));
                if (c == 0) {
                    c = Long.compare(Json.integer(((Obj) a).get("from")), Json.integer(((Obj) b).get("from")));
                }
                return c != 0 ? c : Json.compareBytes(a.canonical(), b.canonical());
            });
        }
        return new Arr(list);
    }

    private static int compareCanonical(String a, String b) {
        return Json.compareUtf8(a, b);
    }

    /**
     * A local key: the live vault's value. An unknown key the live vault lacks is taken over (the
     * smallest by bytes); a local key of format 7 never is.
     */
    private static JsonValue local(List<Obj> states, String key) {
        JsonValue liveValue = states.getFirst().get(key);
        if (liveValue != null || LOCAL_KEYS.contains(key)) {
            return liveValue;
        }
        JsonValue best = null;
        for (Obj s : states) {
            JsonValue v = s.get(key);
            if (v != null && (best == null || Json.compareBytes(v.canonical(), best.canonical()) < 0)) {
                best = v;
            }
        }
        return best;
    }
}
