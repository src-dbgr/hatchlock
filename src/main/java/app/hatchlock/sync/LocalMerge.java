package app.hatchlock.sync;

import app.hatchlock.sync.SyncModel.MergeInput;
import app.hatchlock.sync.SyncModel.MergeResult;
import app.hatchlock.sync.SyncModel.Snapshot;
import app.hatchlock.sync.SyncModel.VaultParams;
import app.hatchlock.vault.JsonValue;
import app.hatchlock.vault.JsonValue.Obj;

import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.List;
import java.util.TreeMap;
import java.util.TreeSet;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * What the vault itself uses of the sync (concept folder-sync, phase 1): {@code ext.sync} written by
 * every edit and purge of a sync-aware writer (docs/sync-1.md, 3.2), and the manual merge of a
 * conflict copy of a live vault (concept 8.4): section 5 with two inputs, the live vault and the copy.
 * Pure: no files, no SQLite; the caller passes the clock and the randomness.
 */
public final class LocalMerge {

    private static final HexFormat HEX = HexFormat.of();

    private LocalMerge() {
    }

    /** A new device id: 4 random bytes as 8 lower-case hex digits (concept 3.3). */
    public static String newDeviceId(SecureRandom random) {
        byte[] id = new byte[4];
        random.nextBytes(id);
        return HEX.formatHex(id);
    }

    /** Whether {@code id} has the form of a device id. */
    public static boolean isDeviceId(String id) {
        return id != null && id.matches("[0-9a-f]{8}");
    }

    /**
     * The {@code ext} of an edited entry: that of {@code edited} with {@code sync} set to the stored version's
     * effective vector (an older writer's edits counted to this device) plus one edit of this device, and
     * {@code rev} the new revision (concept 4.1). In place if {@code sync} exists, else appended.
     *
     * @param stored the entry JSON as stored before the edit
     * @param edited the entry JSON after the edit, with its new {@code rev}; its {@code ext.sync} is not looked at
     * @param device this device's id
     */
    public static Obj extAfterEdit(Obj stored, Obj edited, String device) {
        return Json.with(SyncMerge.ext(edited), "sync", counted(SyncMerge.effective(stored, device), edited, device)
                .toJson());
    }

    /**
     * One more edit of {@code device}. If the vector has no room for it, {@code edited} starts a vector of its own
     * (docs/sync-1.md 3.2): it then dominates nothing and nothing dominates it, which costs a second version in a
     * later merge, never an edit.
     */
    private static SyncMeta counted(SyncMeta before, Obj edited, String device) {
        SyncMeta next = before.plus(device, 1).withRev(EntryRefs.rev(edited));
        return next.vv().size() <= SyncMeta.MAX_MEMBERS ? next
                : new SyncMeta(new TreeMap<>(), new TreeSet<>(List.of(contentHash(edited))), next.rev(), next.of(),
                        next.why(), next.rekey());
    }

    /**
     * The {@code ext} of the tombstone of a purged entry: the entry's effective vector plus one edit of
     * this device, {@code rev} the tombstone's (concept 5.5, "Purge after a merge"). If the vector has no room for it,
     * the entry's stored vector as it is (docs/sync-1.md 3.2): the tombstone then deletes every version the entry had
     * replaced, but leaves a second version of the entry itself if a merge brings it back.
     */
    public static Obj tombstoneExt(Obj stored, long tombstoneRev, String device) {
        SyncMeta meta = SyncMerge.effective(stored, device).plus(device, 1);
        if (meta.vv().size() > SyncMeta.MAX_MEMBERS) {
            meta = SyncMeta.read(SyncMerge.ext(stored).get("sync")); // valid: it is what the effective one is from
        }
        return Json.object("sync", meta.withRev(tombstoneRev).toJson());
    }

    /** The conflict-copy mark {@code ext.sync.copy} of an entry, or null if it is none (concept 5.4). */
    public static CopyMark copyMark(Obj ext) {
        SyncMeta meta = ext == null ? null : SyncMeta.read(ext.get("sync"));
        return meta == null || meta.of() == null ? null : new CopyMark(meta.of(), meta.why());
    }

    /** The entry JSON with every secret reference replaced by {@code f} (F7 §10.1). */
    public static Obj mapSecrets(Obj entry, java.util.function.UnaryOperator<String> f) {
        return EntryRefs.mapSecrets(entry, f);
    }

    /** The entry JSON without {@code ext.sync}. */
    public static Obj withoutSync(Obj entry) {
        return SyncHashes.withoutSync(entry);
    }

    /** The {@code ext} with the copy mark of its {@code sync} removed (the vector and bases stay). */
    public static Obj withoutCopyMark(Obj ext) {
        SyncMeta meta = SyncMeta.read(ext.get("sync"));
        if (meta == null || meta.of() == null) {
            return ext;
        }
        return Json.with(ext, "sync", new SyncMeta(meta.vv(), meta.base(), meta.rev(), null, null, meta.rekey()).toJson());
    }

    /** {@code ext.sync.copy}: the id of the entry a conflict copy was split from, and why. */
    public record CopyMark(String of, String why) {
    }

    /**
     * {@code ext} of an entry whose content the user replaces by that of its conflict copy (concept 9.2, <i>Keep this
     * version</i>): an edit of the entry, no more. The copy's vector and bases are <em>not</em> joined into it: they
     * count edits of another entry id, where the same (device, counter) stands for other content, and the entry would
     * then dominate edits nobody saw. Neither old version comes back all the same: the entry's vector has held the
     * losing version's since the merge that made the copy, and the copy itself is purged with a tombstone.
     */
    public static Obj extAfterKeep(Obj main, Obj copy, Obj kept, String device) {
        SyncMeta meta = counted(SyncMerge.effective(main, device), kept, device);
        String rekey = SyncMerge.later(meta.rekey(), SyncMerge.effective(copy, device).rekey());
        return Json.with(SyncMerge.ext(kept), "sync", meta.withRekey(rekey).toJson());
    }

    // ------------------------------------------------------------------ the manual merge (concept 8.4)

    /**
     * Merges a conflict copy into the live vault by section 5 with two inputs. The copy needs no sync
     * set-up: an input without a valid state key {@code sync} gets one for this merge (the live vault's
     * is written with the result, the copy's is not). The live vault's sync id is used for both, also
     * if the copy names another one: the user picked the file, and it opened with the live vault's key.
     * The publisher block of the live vault is kept as it was: a manual merge records no sequence
     * numbers. Slots are never changed (the slot outcome lists the differences, held).
     *
     * @param live      the live vault (device = this device, seq 0, ident null)
     * @param copy      the copy (device, seq and ident are set here)
     * @param copyIdent SHA-256 of the copy's manifest record, 64 hex digits
     * @param vault     the live vault's token salt and parameters
     * @param device    this device's id
     * @param now       the clock, an instant
     * @param newSyncId 32 random bytes: the sync id if the live vault has none yet
     */
    public static MergeResult mergeCopy(Snapshot live, Snapshot copy, String copyIdent, VaultParams vault,
                                        String device, String now, byte[] newSyncId) {
        Obj liveState = live.state();
        String syncId;
        if (SyncState.valid(liveState)) {
            syncId = SyncState.of(liveState).vault();
        } else if (liveState.has("sync")) {
            return refusedDamagedState();
        } else {
            syncId = HEX.formatHex(newSyncId);
            liveState = withSyncState(liveState, initialState(syncId, live, device));
        }
        String copyDevice = copyDevice(copyIdent, device);
        Obj copyState = copy.state();
        if (SyncState.valid(copyState)) {
            SyncState s = SyncState.of(copyState);
            copyState = withSyncState(copyState, new SyncState(syncId, s.chain(), s.since(), s.devices(), s.slots(),
                    s.removedSlots(), s.lww(), s.merge(), s.forgot(), new SyncState.Pub(copyDevice, copy.epoch(), 0, null,
                    new TreeMap<>())));
        } else {
            copyState = withSyncState(copyState, new SyncState(syncId, List.of(copy.epoch()), null, new TreeMap<>(),
                    copy.slots().stream().map(SyncModel.Slot::id).sorted().toList(), new TreeSet<>(), new TreeMap<>(),
                    new TreeMap<>(), null, new SyncState.Pub(copyDevice, copy.epoch(), 0, null, new TreeMap<>())).toJson());
        }
        Snapshot liveIn = new Snapshot(device, live.epoch(), 0, null, live.generation(), live.entries(),
                live.tombstones(), live.secrets(), live.attachments(), live.slots(), live.keyring(), liveState);
        Snapshot copyIn = new Snapshot(copyDevice, copy.epoch(), 1, copyIdent, 0, copy.entries(), copy.tombstones(),
                copy.secrets(), copy.attachments(), copy.slots(), copy.keyring(), copyState);
        MergeInput in = new MergeInput(HEX.parseHex(syncId), device, now, vault, liveIn, null, List.of(copyIn));
        MergeResult result = SyncMerge.merge(in);
        if (result.refused() != null) {
            return result;
        }
        // the publisher block stays the live vault's (after materialisation): no sequence number is recorded
        SyncState materialised = SyncState.of(SyncMerge.materialise(in).state());
        SyncState merged = SyncState.of(result.state());
        Obj state = withSyncState(result.state(), merged.with(merged.chain(), merged.since(), merged.devices(),
                merged.slots(), merged.removedSlots(), merged.lww(), merged.merge(), merged.forgot(), materialised.pub()));
        return new MergeResult(null, result.excluded(), result.entries(), result.tombstones(), result.secrets(),
                result.attachments(), result.copies(), result.keyring(), state, result.slots(), result.notices());
    }

    private static MergeResult refusedDamagedState() {
        return new MergeResult("damaged-state", List.of(), new TreeMap<>(), new TreeMap<>(), new TreeMap<>(),
                new TreeMap<>(), List.of(), List.of(), null, null, List.of());
    }

    /**
     * The state key {@code sync} of a vault that has none: the sync id, its epoch, no devices, its slots, nothing
     * removed, no setting recorded (a setting then merges by the tie of docs/sync-1.md 9.2, the same on every
     * device), the forget step not run, and a publisher block of this device with nothing published.
     */
    static SyncState initialState(String syncId, Snapshot live, String device) {
        String epoch = live.epoch();
        Obj rotation = Json.obj(live.state().get("rotation"));
        String since = rotation == null ? null : Json.str(rotation.get("since"));
        return new SyncState(syncId, List.of(epoch), since, new TreeMap<>(),
                live.slots().stream().map(SyncModel.Slot::id).sorted().toList(), new TreeSet<>(), new TreeMap<>(),
                new TreeMap<>(), null, new SyncState.Pub(device, epoch, 0, null, new TreeMap<>()));
    }

    private static Obj withSyncState(Obj state, SyncState sync) {
        return withSyncState(state, sync.toJson());
    }

    private static Obj withSyncState(Obj state, JsonValue sync) {
        return Json.with(state, "sync", sync);
    }

    /**
     * The state record with the publisher block of this device's next snapshot (docs/sync-1.md 8.1, concept 4.2). What
     * was seen of the others stays within an epoch and is forgotten in the next.
     *
     * @throws IllegalStateException if the vault cannot be published as it is: no valid {@code sync}, a re-key that no
     *                               merge has recorded yet, this device removed, or no room in the record
     */
    public static Obj published(Obj state, String epoch, String device, long sequence, String now) {
        if (!SyncState.valid(state)) {
            throw new IllegalStateException("The vault has no valid sync state");
        }
        SyncState s = SyncState.of(state);
        if (!s.chain().getLast().equals(epoch)) {
            throw new IllegalStateException("The epoch of the vault is not recorded yet");
        }
        if (s.devices().containsKey(device) && s.devices().get(device).has("removed")) {
            throw new IllegalStateException("This device was removed from sync");
        }
        TreeMap<String, SyncState.Seen> seen = s.pub().epoch().equals(epoch) ? s.pub().seen() : new TreeMap<>();
        Obj next = withSyncState(state, s.with(s.chain(), s.since(), s.devices(), s.slots(), s.removedSlots(), s.lww(),
                s.merge(), s.forgot(), new SyncState.Pub(device, epoch, sequence, now, seen)));
        if (next.get("sync").canonical().length > SyncMerge.MAX_SYNC_STATE
                || next.canonical().length > SyncMerge.RECORD_LIMIT) {
            throw new IllegalStateException("The state record has no room for the publisher block");
        }
        return next;
    }

    /**
     * The device a copy's stale versions are counted to: derived from the copy's identity, never this
     * device's (its versions would then be excluded as {@code own-id}).
     */
    static String copyDevice(String copyIdent, String device) {
        String id = HEX.formatHex(java.util.Arrays.copyOf(SyncHashes.sha256(
                ("seed-perm-pw-mgr/v1/sync/manual-copy\0" + copyIdent).getBytes(US_ASCII)), 4));
        if (id.equals(device)) {
            char last = id.charAt(7);
            id = id.substring(0, 7) + (last == '0' ? '1' : '0');
        }
        return id;
    }

    /** The epoch of a token salt (docs/sync-1.md, 2). */
    public static String epoch(byte[] tokenSalt) {
        return SyncHashes.epoch(tokenSalt);
    }

    /** The content hash of an entry or tombstone without {@code ext.sync} (docs/sync-1.md, 2). */
    public static String contentHash(Obj object) {
        return SyncHashes.contentHash(object);
    }

    /** A derived id (concept 4.3). */
    public static String derivedId(byte[] kSync, String purpose, String... inputs) {
        return SyncHashes.derivedId(kSync, purpose, inputs);
    }

    /** The sync id of a state record, 64 hex digits, or null if it has no valid {@code sync}. */
    public static String syncId(Obj state) {
        return SyncState.valid(state) ? SyncState.of(state).vault() : null;
    }
}
