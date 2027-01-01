package app.hatchlock.sync;

import app.hatchlock.sync.SyncModel.MergeInput;
import app.hatchlock.sync.SyncModel.MergeResult;
import app.hatchlock.sync.SyncModel.Snapshot;
import app.hatchlock.sync.SyncModel.VaultParams;
import app.hatchlock.sync.SyncSetupException.Problem;
import app.hatchlock.vault.JsonValue;
import app.hatchlock.vault.JsonValue.Obj;

import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static java.nio.charset.StandardCharsets.UTF_8;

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

    /**
     * When a catch-up added this entry from a former key epoch ({@code ext.sync.rekey}, docs/vault-format-7.md 16); null if none
     * did.
     */
    public static java.time.Instant carriedOverRekey(Obj ext) {
        SyncMeta meta = ext == null || !ext.has("sync") ? null : SyncMeta.read(ext.get("sync"));
        return meta == null || meta.rekey() == null ? null : java.time.Instant.parse(meta.rekey());
    }

    /** The ids of the attachments of an entry; empty for null. */
    public static List<String> attachments(Obj entry) {
        return entry == null ? List.of() : EntryRefs.attachments(entry);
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
     * @param index     what the sync index knows of entries purged without sync; or null
     */
    public static MergeResult mergeCopy(Snapshot live, Snapshot copy, String copyIdent, VaultParams vault,
                                        String device, String now, byte[] newSyncId,
                                        SyncModel.SyncIndex index) {
        Obj liveState = live.state();
        String syncId;
        if (SyncState.valid(liveState)) {
            syncId = SyncState.of(liveState).vault();
        } else if (liveState.has("sync")) {
            return refusedDamagedState();
        } else {
            syncId = HEX.formatHex(newSyncId);
            liveState = setUp(liveState, live.epoch(), slotIds(live), syncId, device);
        }
        String copyDevice = copyDevice(copyIdent, device);
        Obj copyState = copy.state();
        if (SyncState.valid(copyState)) {
            // the merge brings only the live vault's settings up to date: both sides must count alike
            SyncState s = SyncState.of(epochRecorded(copyState, copy.epoch(), slotIds(copy), copyDevice));
            TreeMap<String, Obj> lww = new TreeMap<>(s.lww());
            SyncMerge.countSettings(copyState, lww, SyncState.of(liveState).merge(), copyDevice, now);
            // devices that sync under another id are none of this vault's: a registry tells whose files a folder holds
            TreeMap<String, Obj> devices = s.vault().equals(syncId) ? s.devices() : new TreeMap<>();
            copyState = withSyncState(copyState, new SyncState(syncId, s.chain(), s.since(), devices, s.slots(),
                    s.removedSlots(), lww, s.merge(), s.forgot(), new SyncState.Pub(copyDevice, copy.epoch(), 0, null,
                    new TreeMap<>())));
        } else {
            copyState = withSyncState(copyState, new SyncState(syncId, List.of(copy.epoch()), null, new TreeMap<>(),
                    slotIds(copy), new TreeSet<>(), new TreeMap<>(),
                    new TreeMap<>(), null, new SyncState.Pub(copyDevice, copy.epoch(), 0, null, new TreeMap<>())).toJson());
        }
        Snapshot liveIn = new Snapshot(device, live.epoch(), 0, null, live.generation(), live.entries(),
                live.tombstones(), live.secrets(), live.attachments(), live.slots(), live.keyring(), liveState);
        Snapshot copyIn = new Snapshot(copyDevice, copy.epoch(), 1, copyIdent, 0, copy.entries(), copy.tombstones(),
                copy.secrets(), copy.attachments(), copy.slots(), copy.keyring(), copyState);
        MergeInput in = new MergeInput(HEX.parseHex(syncId), device, now, vault, liveIn, index, List.of(copyIn));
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
    private static SyncState initialState(Obj state, String epoch, List<String> slotIds, String syncId, String device) {
        Obj rotation = Json.obj(state.get("rotation"));
        String since = rotation == null ? null : Json.str(rotation.get("since"));
        return new SyncState(syncId, List.of(epoch), since, new TreeMap<>(),
                slotIds.stream().sorted().toList(), new TreeSet<>(), new TreeMap<>(),
                new TreeMap<>(), null, new SyncState.Pub(device, epoch, 0, null, new TreeMap<>()));
    }

    private static List<String> slotIds(Snapshot vault) {
        return vault.slots().stream().map(SyncModel.Slot::id).sorted().toList();
    }

    // ------------------------------------------------------------------ settings (docs/sync-1.md 9.2)

    /**
     * {@code after} with the record that this device changed a setting that is on or off, absent meaning on: a merge then
     * keeps it against a copy that did not change it. Left as it is if nothing changed or it cannot be recorded (no valid
     * {@code sync}, no device id, no room): changing a setting never fails for it.
     *
     * @param before  the state record as it is stored
     * @param after   the same with the setting's new value
     * @param epoch   the vault's epoch
     * @param slotIds the vault's slots
     */
    public static Obj settingChanged(Obj before, Obj after, String key, String epoch, List<String> slotIds, String device,
                                     String now) {
        if (device == null || isOn(before, key) == isOn(after, key) || !SyncState.valid(before)) {
            return after;
        }
        SyncState s = SyncState.of(epochRecorded(before, epoch, slotIds, device));
        TreeMap<String, Obj> lww = new TreeMap<>(s.lww());
        SyncMerge.countSettings(before, lww, s.merge(), device, now);
        long n = lww.containsKey(key) ? Json.integer(lww.get(key).get("n")) : 0;
        lww.put(key, SyncState.lwwEntry(Math.min(n + 1, Json.MAX_INTEGER), device, SyncHashes.valueHash(after.get(key)), now));
        Obj next = withSyncState(after, s.with(s.chain(), s.since(), s.devices(), s.slots(), s.removedSlots(), lww,
                s.merge(), s.forgot(), s.pub()));
        return fits(next) ? next : after;
    }

    private static boolean isOn(Obj state, String key) {
        return !(state.get(key) instanceof JsonValue.Bool(boolean on)) || on;
    }

    /**
     * The state record after a re-key that its epoch chain does not hold yet (docs/sync-1.md 13.2): a version
     * without sync made it. Every count of a setting starts again with it.
     */
    private static Obj epochRecorded(Obj state, String epoch, List<String> slotIds, String device) {
        SyncState s = SyncState.of(state);
        if (s.chain().getLast().equals(epoch)) {
            return state;
        }
        Obj rotation = Json.obj(state.get("rotation"));
        TreeMap<String, Obj> lww = new TreeMap<>(s.lww());
        lww.replaceAll((key, item) -> Json.with(item, "n", JsonValue.Num.of(0)));
        String since = rotation == null ? s.since() : Json.str(rotation.get("since"));
        return withSyncState(state, s.with(SyncState.append(s.chain(), epoch), since, s.devices(), slotIds,
                new TreeSet<>(), lww, s.merge(),
                rotation == null ? s.forgot() : SyncMerge.forgotAfterRekey(s.forgot(), since),
                new SyncState.Pub(device, epoch, 0, null, new TreeMap<>())));
    }

    /**
     * The state record after a re-key on this device (docs/sync-1.md 13.1), with the rotation list it opens. A re-key that
     * nobody recorded yet goes into the chain first. Null if the state has no valid {@code sync}, this device no id, or
     * the record no room: the re-key then writes the rotation list alone, as a version without sync does, and the next
     * merge that the record allows records the epoch (13.2).
     *
     * @param former  the epoch before the re-key
     * @param slotIds the slots before the re-key
     */
    public static Obj rekeyed(Obj state, String former, List<String> slotIds, String device, String epoch,
                              List<String> newSlots, String since) {
        if (device == null || !SyncState.valid(state)) {
            return null;
        }
        Obj next = SlotChanges.rekeyState(epochRecorded(state, former, slotIds, device), device, epoch, newSlots, since);
        return fits(next) ? next : null;
    }

    // ------------------------------------------------------------------ set-up and device registry (concept 4.2, 8.1)

    /**
     * The state record of a vault that is to sync: with the key {@code sync} if it has none. An existing one stays as it
     * is, also where it differs from the vault, which is how a merge notices a re-key or a removed slot
     * (docs/sync-1.md 10.1, 13.2).
     */
    public static Obj setUp(Obj state, String epoch, List<String> slotIds, String syncId, String device) {
        if (!state.has("sync")) {
            return withSyncState(state, initialState(state, epoch, slotIds, syncId, device));
        }
        requireValid(state);
        return state;
    }

    /**
     * The state record of a vault that another device published and that now becomes this device's: with a publisher block
     * of its own that has published and seen nothing. What the other device had seen says nothing about what this one
     * still has to take in: a slot change that waits for the user there is not in the vault.
     *
     * @param given  this device's id so far, whose block stays
     * @param device its id from now on
     * @return {@code state} itself if there is no sync state or the block is this device's
     */
    public static Obj seenNothing(Obj state, String given, String device) {
        if (!SyncState.valid(state)) {
            return state;
        }
        SyncState s = SyncState.of(state);
        if (s.pub().dev().equals(given)) {
            return state;
        }
        return withSyncState(state, s.with(s.chain(), s.since(), s.devices(), s.slots(), s.removedSlots(), s.lww(),
                s.merge(), s.forgot(), new SyncState.Pub(device, s.chain().getLast(), 0, null, new TreeMap<>())));
    }

    /** The devices that a state record marks as removed; none if it has no valid {@code sync}. */
    public static Set<String> removedDevices(Obj state) {
        Set<String> removed = new java.util.HashSet<>();
        if (SyncState.valid(state)) {
            SyncState s = SyncState.of(state);
            s.devices().keySet().stream().filter(id -> isRemoved(s, id)).forEach(removed::add);
        }
        return removed;
    }

    /** Whether a state record has a valid {@code sync}. */
    public static boolean hasSync(Obj state) {
        return SyncState.valid(state);
    }

    /** The epochs of a state record with a valid {@code sync}, the present one last. */
    public static List<String> epochs(Obj state) {
        return List.copyOf(SyncState.of(state).chain());
    }

    /** Since when the present epoch of a state record with a valid {@code sync} is; null if it does not say. */
    public static String epochSince(Obj state) {
        return SyncState.of(state).since();
    }

    /** The name that the registry has for a device; null if it has none. */
    public static String label(Obj state, String device) {
        Obj record = deviceRecord(state, device);
        return record == null || !record.has("label") ? null : Json.str(record.get("label"));
    }

    private static void requireValid(Obj state) {
        if (!SyncState.valid(state)) {
            throw new SyncSetupException(Problem.DAMAGED_STATE, "The vault's sync state is damaged");
        }
    }

    /** @throws SyncSetupException if the registry cannot hold this name of a device */
    public static void requireLabel(String label) {
        if (label == null || label.isBlank() || !UTF_8.newEncoder().canEncode(label)
                || new JsonValue.Str(label).canonical().length - 2 > SyncState.MAX_LABEL) {
            throw new SyncSetupException(Problem.LABEL, "The name of this computer must have 1 to " + SyncState.MAX_LABEL
                    + " bytes");
        }
    }

    /**
     * The state record with this device in the registry, and with {@code merged} marked as removed. The others ignore the
     * files of a removed device: an id may only be marked once the vault holds everything that was published under it.
     *
     * @param label the name of this device if it is not in the registry yet
     * @return {@code state} itself if nothing changes
     */
    public static Obj registered(Obj state, String device, String label, Set<String> merged, String now) {
        requireValid(state);
        SyncState s = SyncState.of(state);
        TreeMap<String, Obj> devices = new TreeMap<>(s.devices());
        for (String id : merged) {
            if (!isRemoved(s, id)) {
                devices.put(id, Json.object("removed", new JsonValue.Str(now)));
            }
        }
        if (isRemoved(s, device)) {
            throw new SyncSetupException(Problem.REMOVED, "This computer was removed from sync");
        }
        devices.putIfAbsent(device, Json.object("label", new JsonValue.Str(label), "labelAt", new JsonValue.Str(now),
                "added", new JsonValue.Str(now)));
        if (devices.equals(s.devices())) {
            return state;
        }
        if (devices.size() > SyncMerge.MAX_DEVICES) {
            throw new SyncSetupException(Problem.REGISTRY_FULL, "The vault already had " + SyncMerge.MAX_DEVICES
                    + " devices, the removed ones included");
        }
        Obj next = withSyncState(state, s.with(s.chain(), s.since(), devices, s.slots(), s.removedSlots(), s.lww(),
                s.merge(), s.forgot(), s.pub()));
        if (!fits(next)) {
            throw new SyncSetupException(Problem.NO_ROOM, "The vault's state record has no room for another device");
        }
        return next;
    }

    /**
     * The state record with this device marked as removed, for its last snapshot: {@link #published} with the same
     * {@code now}, by which {@link #isLeaving} knows the mark.
     *
     * @throws SyncSetupException if the registry has no room, which only happens to a device that is not in it
     */
    public static Obj left(Obj state, String device, String now) {
        requireValid(state);
        SyncState s = SyncState.of(state);
        if (isRemoved(s, device)) { // again, after a leave that did not end
            return state;
        }
        if (!s.devices().containsKey(device) && s.devices().size() >= SyncMerge.MAX_DEVICES) {
            throw new SyncSetupException(Problem.REGISTRY_FULL, "The vault already had " + SyncMerge.MAX_DEVICES
                    + " devices, the removed ones included");
        }
        Obj next = withDevice(state, device, removedAt(now));
        if (!fits(next)) {
            throw new SyncSetupException(Problem.NO_ROOM, "The vault's state record has no room for another device");
        }
        return next;
    }

    /** The state record with another device of the registry marked as removed. A mark is shorter than what it replaces. */
    public static Obj removed(Obj state, String device, String now) {
        requireValid(state);
        return isRemoved(state, device) ? state : withDevice(state, device, removedAt(now));
    }

    private static Obj removedAt(String now) {
        return Json.object("removed", new JsonValue.Str(now));
    }

    /** The registry's record of a device, to put it back with {@link #withDevice}; null if there is none. */
    public static Obj deviceRecord(Obj state, String device) {
        return SyncState.of(state).devices().get(device);
    }

    /** The state record with this record of a device, or without one. */
    public static Obj withDevice(Obj state, String device, Obj record) {
        SyncState s = SyncState.of(state);
        TreeMap<String, Obj> devices = new TreeMap<>(s.devices());
        if (record == null) {
            devices.remove(device);
        } else {
            devices.put(device, record);
        }
        return withSyncState(state, s.with(s.chain(), s.since(), devices, s.slots(), s.removedSlots(), s.lww(),
                s.merge(), s.forgot(), s.pub()));
    }

    /**
     * Whether this vault itself marked the device in its last snapshot, and no other device did before: mark and
     * publisher block then have the same instant.
     */
    public static boolean isLeaving(Obj state, String device) {
        if (!isRemoved(state, device)) {
            return false;
        }
        SyncState s = SyncState.of(state);
        return device.equals(s.pub().dev()) && s.pub().at() != null
                && s.pub().at().equals(Json.str(s.devices().get(device).get("removed")));
    }

    /**
     * A device of the registry that is not marked as removed.
     *
     * @param label its name for the user, as any device wrote it
     * @param added when it was registered, by its own clock
     */
    public record Device(String id, String label, java.time.Instant added) {
    }

    /** The devices that are not marked as removed, the earliest first. */
    public static List<Device> activeDevices(Obj state) {
        if (!SyncState.valid(state)) {
            return List.of();
        }
        return SyncState.of(state).devices().entrySet().stream().filter(d -> !d.getValue().has("removed"))
                .map(d -> new Device(d.getKey(), Json.str(d.getValue().get("label")),
                        java.time.Instant.parse(Json.str(d.getValue().get("added")))))
                .sorted(java.util.Comparator.comparing(Device::added).thenComparing(Device::id)).toList();
    }

    /** The ids in the registry that are marked as removed, with the instant of the mark. */
    public static java.util.SortedMap<String, java.time.Instant> removedSince(Obj state) {
        java.util.SortedMap<String, java.time.Instant> found = new TreeMap<>();
        if (SyncState.valid(state)) {
            SyncState.of(state).devices().forEach((id, record) -> {
                if (record.has("removed")) {
                    found.put(id, java.time.Instant.parse(Json.str(record.get("removed"))));
                }
            });
        }
        return found;
    }

    /** Whether two state records have the same registry of devices, or none. */
    public static boolean sameDevices(Obj a, Obj b) {
        return java.util.Objects.equals(devicesOf(a), devicesOf(b));
    }

    private static JsonValue devicesOf(Obj state) {
        Obj sync = Json.obj(state.get("sync"));
        return sync == null ? null : sync.get("devices");
    }

    /** Whether the registry names a device that is not marked as removed. */
    public static boolean hasActiveDevices(Obj state) {
        return SyncState.valid(state) && SyncState.of(state).devices().values().stream().anyMatch(d -> !d.has("removed"));
    }

    private static boolean fits(Obj state) {
        return state.get("sync").canonical().length <= SyncMerge.MAX_SYNC_STATE
                && state.canonical().length <= SyncMerge.RECORD_LIMIT;
    }

    private static boolean isRemoved(SyncState sync, String device) {
        Obj record = sync.devices().get(device);
        return record != null && record.has("removed");
    }

    /** Whether the registry of a state record marks the device as removed. */
    public static boolean isRemoved(Obj state, String device) {
        return SyncState.valid(state) && isRemoved(SyncState.of(state), device);
    }

    /**
     * The name for a device that got a new id: the one that the registry has for the latest of its earlier ids, since
     * the user may have changed it on any device.
     */
    public static String labelOf(Obj state, List<String> earlier, String otherwise) {
        SyncState s = SyncState.of(state);
        for (String id : earlier.reversed()) {
            Obj record = s.devices().get(id);
            if (record != null && record.has("label")) {
                return Json.str(record.get("label"));
            }
        }
        return otherwise;
    }

    // ------------------------------------------------------------------ the other devices' snapshots (concept 3.4, 3.6)

    /**
     * What to do with an authenticated file of another device, by the number in its header (concept 6.2). What was seen
     * counts within an epoch: nothing of it is left after a re-key, also one that the epoch chain does not hold yet.
     *
     * @param state the live vault's state record, with a valid {@code sync}
     * @param epoch the live vault's epoch, which is the file's
     */
    public static Sequences.PeerVerdict classifyPeer(Obj state, String epoch, String device, long seq, String ident) {
        SyncState s = SyncState.of(state);
        SyncState.Seen seen = s.chain().getLast().equals(epoch) ? s.pub().seen().get(device) : null;
        return Sequences.classifyPeer(seen == null ? 0 : seen.seq(), seen == null ? null : seen.ident(), seq, ident);
    }

    /**
     * What is wrong with the state record of a snapshot (concept 3.6 step 6), or null: it must be of this vault and
     * say of itself what the file's header says. Its publisher must be in its own registry, as {@link #published} makes
     * sure: a device that hides there would change entries here without being announced (concept 5.8).
     */
    public static String snapshotProblem(Obj state, String syncId, String epoch, String device, long seq) {
        if (!SyncState.valid(state)) {
            return "damaged-state";
        }
        SyncState s = SyncState.of(state);
        return !s.vault().equals(syncId) ? "other-vault"
                : !s.chain().getLast().equals(epoch) || !s.pub().epoch().equals(epoch) ? "epoch"
                : !s.pub().dev().equals(device) || s.pub().seq() != seq ? "publisher"
                : !s.devices().containsKey(device) ? "unregistered" : null;
    }

    /**
     * A merge of the live vault with the snapshots of other devices.
     *
     * @param news whether the result holds anything from them but what {@code sync.pub} records: what materialisation
     *             alone changes, and a peer's heartbeat, are no reason to publish (concept 3.4 step 4)
     */
    public record SnapshotMerge(MergeResult result, boolean news) {
    }

    /**
     * Merges snapshots that passed every check of concept 3.6 into the live vault (docs/sync-1.md, 5), all at once: a
     * version that is superseded in one of them then never becomes a conflict copy.
     *
     * @param live   the live vault, with a valid {@code sync}
     * @param peers  the snapshots with device, sequence number and ident of their headers; may be empty
     * @param device this device's id
     * @param index  as for {@link #mergeCopy}
     */
    public static SnapshotMerge mergeSnapshots(Snapshot live, List<Snapshot> peers, VaultParams vault, String device,
                                               String now, SyncModel.SyncIndex index) {
        MergeInput in = new MergeInput(HEX.parseHex(SyncState.of(live.state()).vault()), device, now, vault,
                new Snapshot(device, live.epoch(), 0, null, live.generation(), live.entries(), live.tombstones(),
                        live.secrets(), live.attachments(), live.slots(), live.keyring(), live.state()), index, peers);
        MergeResult result = SyncMerge.merge(in);
        if (result.refused() != null) {
            return new SnapshotMerge(result, false);
        }
        Snapshot alone = SyncMerge.materialise(in);
        return new SnapshotMerge(result, !result.entries().equals(alone.entries())
                || !result.tombstones().equals(alone.tombstones())
                || !withoutPublisher(result.state()).equals(withoutPublisher(alone.state())));
    }

    /** The slot outcome of everything that is held ({@link SyncMerge#held}). */
    public static SyncModel.SlotOutcome heldSlots(Map<String, Integer> live, Obj state,
                                                  List<SyncModel.PendingSlot> brought) {
        return SyncMerge.held(live, removedSlots(state), brought);
    }

    /** The ids that a state record with a valid {@code sync} records as removed. */
    public static Set<String> removedSlots(Obj state) {
        return Set.copyOf(SyncState.of(state).removedSlots());
    }

    /**
     * The same for a vault with these slots, also if a slot was removed without a record of it (docs/sync-1.md 10.1). A
     * re-key ends what was recorded (13.2).
     */
    public static Set<String> removedSlots(Obj state, String epoch, Collection<String> live) {
        SyncState s = SyncState.of(state);
        if (!s.chain().getLast().equals(epoch)) {
            return Set.of();
        }
        TreeSet<String> removed = new TreeSet<>(s.removedSlots());
        if (s.slots() != null) {
            s.slots().stream().filter(id -> !live.contains(id)).forEach(removed::add);
        }
        return removed;
    }

    /**
     * The state record of an up-to-date vault after the user confirmed the change of a slot ({@link SlotChanges#confirm}).
     *
     * @param live the vault's slots before it
     * @throws SlotChanges.Refused also if the state record has no room for it ({@code state-too-large})
     */
    public static Obj slotConfirmed(Obj state, List<SyncModel.Slot> live, boolean added, SyncModel.Slot slot) {
        SlotChanges.Confirmed next = SlotChanges.confirm(live, List.copyOf(SyncState.of(state).removedSlots()),
                added ? "add" : "remove", slot);
        return withSlots(state, next.slots(), next.removedSlots());
    }

    /** The state record of an up-to-date vault that does not want this slot of another device. */
    public static Obj slotRejected(Obj state, String id) {
        SyncState s = SyncState.of(state);
        return withSlots(state, s.slots(), SlotChanges.recordRemoval(List.copyOf(s.removedSlots()), id));
    }

    private static Obj withSlots(Obj state, List<String> slots, List<String> removed) {
        SyncState s = SyncState.of(state);
        Obj next = withSyncState(state, s.with(s.chain(), s.since(), s.devices(), slots, new TreeSet<>(removed), s.lww(),
                s.merge(), s.forgot(), s.pub()));
        if (!fits(next)) {
            throw new SlotChanges.Refused("state-too-large");
        }
        return next;
    }

    /** When the snapshot with this state record was made; null if it does not say. */
    public static String publishedAt(Obj state) {
        return SyncState.of(state).pub().at();
    }

    /** By device, the number of its latest snapshot that the vault recorded as merged in this epoch. */
    public static Map<String, Long> seenIn(Obj state, String epoch) {
        Map<String, Long> numbers = new TreeMap<>();
        if (SyncState.valid(state)) {
            SyncState.Pub pub = SyncState.of(state).pub();
            if (pub.epoch().equals(epoch)) {
                pub.seen().forEach((device, seen) -> numbers.put(device, seen.seq()));
            }
        }
        return numbers;
    }

    // ------------------------------------------------------------------ the sync index (concept 5.5)

    /**
     * The vector of an entry as the other devices see it in a snapshot of this one: with the edits of a version without
     * sync counted to it.
     *
     * @param entry the entry JSON, which only an entry without an up-to-date vector needs
     * @return an {@code ext.sync} for {@link #vector}
     */
    public static byte[] effectiveVector(Obj ext, long rev, java.util.function.Supplier<Obj> entry, String device) {
        return ext.get("sync") instanceof Obj stored && Json.integer(stored.get("rev")) == rev ? stored.canonical()
                : SyncMerge.effective(entry.get(), device).toJson().canonical();
    }

    /** The vector of an {@code ext.sync}; null if it is none. */
    public static SyncMeta vector(byte[] json) {
        return SyncMeta.read(Json.parse(new String(json, UTF_8)));
    }

    /** Whether a tombstone was written by a version without sync, so that only the index can give it a vector. */
    public static boolean lacksVector(Obj tombstone) {
        return SyncMerge.tombstoneMeta(tombstone) == null;
    }

    /** These vectors for a merge of the vault with this state record; null if there are none. */
    public static SyncModel.SyncIndex index(Obj state, long generation, Map<String, SyncMeta> vectors) {
        return vectors.isEmpty() || !SyncState.valid(state) ? null
                : new SyncModel.SyncIndex(SyncState.of(state).pub().seq(), generation, vectors);
    }

    /** The state record with an empty publisher block. */
    private static Obj withoutPublisher(Obj state) {
        return Json.with(state, "sync", Json.with(Json.obj(state.get("sync")), "pub", Obj.EMPTY));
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
     * @throws IllegalStateException if the vault cannot be published as it is: no valid {@code sync}, a re-key that
     *                               neither a merge nor a changed setting has recorded yet, this device not in the registry or removed, or no
     *                               room in the record
     */
    public static Obj published(Obj state, String epoch, String device, long sequence, String now) {
        return published(state, epoch, device, sequence, now, false);
    }

    /** @param last whether it is the last snapshot, in which the device is marked ({@link #left}) */
    public static Obj published(Obj state, String epoch, String device, long sequence, String now, boolean last) {
        if (!SyncState.valid(state)) {
            throw new IllegalStateException("The vault has no valid sync state");
        }
        SyncState s = SyncState.of(state);
        if (!s.chain().getLast().equals(epoch)) {
            throw new IllegalStateException("The epoch of the vault is not recorded yet");
        }
        if (!s.devices().containsKey(device)) {
            throw new IllegalStateException("This device is not in the registry");
        }
        if (isRemoved(s, device) != last) {
            throw new IllegalStateException("This device was removed from sync");
        }
        TreeMap<String, SyncState.Seen> seen = s.pub().epoch().equals(epoch) ? s.pub().seen() : new TreeMap<>();
        Obj next = withSyncState(state, s.with(s.chain(), s.since(), s.devices(), s.slots(), s.removedSlots(), s.lww(),
                s.merge(), s.forgot(), new SyncState.Pub(device, epoch, sequence, now, seen)));
        if (!fits(next)) {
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
