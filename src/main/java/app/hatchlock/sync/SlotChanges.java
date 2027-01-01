package app.hatchlock.sync;

import app.hatchlock.sync.SyncModel.Slot;
import app.hatchlock.vault.JsonValue.Arr;
import app.hatchlock.vault.JsonValue.Num;
import app.hatchlock.vault.JsonValue.Obj;
import app.hatchlock.vault.JsonValue.Str;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.TreeMap;
import java.util.TreeSet;

/** Local slot changes and re-keys of a writer with sync (docs/sync-1.md, sections 10 and 13.1). */
public final class SlotChanges {

    private SlotChanges() {
    }

    /** A local change refused (section 10.4): the message names the re-key. */
    public static final class Refused extends RuntimeException {
        @java.io.Serial
        private static final long serialVersionUID = 1L;

        public Refused(String reason) {
            super(reason, null, false, false);
        }
    }

    /** {@code removedSlots} with {@code id} recorded; refused with {@code removed-slots-full} if 64 are recorded. */
    public static List<String> recordRemoval(List<String> removedSlots, String id) {
        TreeSet<String> out = new TreeSet<>(removedSlots);
        out.add(id);
        if (out.size() > SyncMerge.MAX_REMOVED_SLOTS) {
            throw new Refused("removed-slots-full");
        }
        return List.copyOf(out);
    }

    /** The latest instant format 7 can write (8.2). */
    public static final Instant LAST = Instant.parse("9999-12-31T23:59:59.999999999Z");

    /**
     * The {@code created} of a new slot: {@code now}, but at least 1 ms after the latest {@code created}
     * it replaces, and never after 9999-12-31T23:59:59.999999999Z (then exactly that).
     */
    public static String newCreated(String now, List<String> replaced) {
        Instant created = Instant.parse(now);
        for (String r : replaced) {
            Instant floor = Instant.parse(r).plusMillis(1);
            if (floor.isAfter(created)) {
                created = floor;
            }
        }
        return (created.isAfter(LAST) ? LAST : created).toString();
    }

    /** The slots after the user confirmed a pending change (section 10.3), and the ids it removed. */
    public record Confirmed(List<String> slots, List<String> removedSlots) {
    }

    /**
     * Applies one confirmed change: an added master or recovery slot replaces the one of its kind;
     * every slot that leaves is recorded in {@code removedSlots}. Refused if the result breaks the
     * slot set rule of format 7, 4.6 ({@code slot-set}).
     */
    public static Confirmed confirm(List<Slot> live, List<String> removedSlots, String change, Slot slot) {
        List<Slot> next = new ArrayList<>();
        List<String> removed = new ArrayList<>(removedSlots);
        for (Slot s : live) {
            boolean replaced = change.equals("add") && (slot.kind() == 1 || slot.kind() == 3) && s.kind() == slot.kind();
            boolean dropped = change.equals("remove") && s.id().equals(slot.id());
            if (replaced || dropped) {
                removed = recordRemoval(removed, s.id());
            } else {
                next.add(s);
            }
        }
        if (change.equals("add")) {
            next.add(slot);
        }
        long masters = next.stream().filter(s -> s.kind() == 1).count();
        long recovery = next.stream().filter(s -> s.kind() == 3).count();
        long passkeys = next.stream().filter(s -> s.kind() == 2).count();
        if (masters > 1 || recovery != 1 || masters + passkeys == 0) {
            throw new Refused("slot-set");
        }
        return new Confirmed(next.stream().map(Slot::id).sorted().toList(), List.copyOf(new TreeSet<>(removed)));
    }

    /**
     * The state record after a re-key on this device (section 13.1): the chain extended, the
     * publisher block reset, {@code removedSlots} empty, {@code slots} the new slots, every
     * {@code lww.n} 0, {@code epoch.since} and {@code rotation.since} the re-key's time, and no {@code forgot} that would
     * end its rotation list.
     */
    public static Obj rekeyState(Obj state, String localDevice, String newEpoch, List<String> newSlots, String since) {
        SyncState sync = SyncState.of(state);
        TreeMap<String, Obj> lww = new TreeMap<>(sync.lww());
        lww.replaceAll((k, e) -> Json.with(e, "n", Num.of(0)));
        SyncState next = sync.with(SyncState.append(sync.chain(), newEpoch), since, sync.devices(), List.copyOf(newSlots),
                new TreeSet<>(), lww, sync.merge(), SyncMerge.forgotAfterRekey(sync.forgot(), since),
                new SyncState.Pub(localDevice, newEpoch, 0, null, new TreeMap<>()));
        Obj out = Json.with(state, "rotation", Json.object("since", new Str(since), "entries", Arr.EMPTY));
        return Json.with(out, "sync", next.toJson());
    }
}
