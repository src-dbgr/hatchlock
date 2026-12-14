package app.hatchlock.sync;

import app.hatchlock.vault.JsonValue.Obj;
import app.hatchlock.vault.JsonValue.Str;

import java.util.ArrayList;
import java.util.List;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * The largest values of docs/sync-1.md, section 15 (vector L1): the largest {@code ext.sync} and
 * the largest state key {@code sync}, built from their definitions so that the bounds are computed,
 * not estimated.
 */
public final class SyncLimits {

    /** The longest instant of format 7 (8.2): nine fraction digits. */
    static final String MAX_INSTANT = "9999-12-31T23:59:59.999999999Z";
    /** The largest entry without {@code ext.sync} (format 7, 9.9). */
    public static final int MAX_ENTRY_WITHOUT_SYNC = 14_837;

    private SyncLimits() {
    }

    static String hex(int value, int digits) {
        String s = Integer.toHexString(value);
        return "0".repeat(digits - s.length()) + s;
    }

    /** The largest {@code ext.sync}: 32 members, 8 bases, {@code rev}, {@code copy} and {@code rekey}. */
    public static Obj largestExtSync() {
        TreeMap<String, Long> vv = new TreeMap<>();
        for (int i = 0; i < SyncMeta.MAX_MEMBERS; i++) {
            vv.put(hex(i, 8), Json.MAX_INTEGER);
        }
        TreeSet<String> base = new TreeSet<>();
        for (int i = 0; i < SyncMeta.MAX_BASES; i++) {
            base.add(hex(i, 16));
        }
        return (Obj) new SyncMeta(vv, base, Json.MAX_INTEGER, "00000000-0000-4000-8000-000000000000", "purge",
                MAX_INSTANT).toJson();
    }

    /** What {@code ext.sync} adds to an entry: {@code ,"sync":} and the value. */
    public static int extSyncBytes(Obj extSync) {
        return 1 + "\"sync\":".length() + extSync.canonical().length;
    }

    /**
     * The largest {@code sync} state key: 32 devices with labels of 48 bytes, 34 slots, 64 removed
     * slot ids, 16 epochs, {@code seen} for 31 peers, both {@code lww} keys, {@code forgot}.
     */
    public static Obj largestSyncState() {
        String label = "\"".repeat(24); // 48 bytes in its canonical form (\" each)
        TreeMap<String, Obj> devices = new TreeMap<>();
        for (int i = 0; i < SyncMerge.MAX_DEVICES; i++) {
            devices.put(hex(i, 8), Json.object("label", new Str(label), "labelAt", new Str(MAX_INSTANT),
                    "added", new Str(MAX_INSTANT)));
        }
        List<String> chain = new ArrayList<>();
        for (int i = 0; i < SyncState.MAX_EPOCHS; i++) {
            chain.add(hex(i, 16));
        }
        List<String> slots = new ArrayList<>();
        for (int i = 0; i < 1 + 1 + SyncMerge.MAX_PASSKEYS + SyncMerge.MAX_DEVICE_SLOTS; i++) {
            slots.add(hex(i, 32));
        }
        TreeSet<String> removed = new TreeSet<>();
        for (int i = 0; i < SyncMerge.MAX_REMOVED_SLOTS; i++) {
            removed.add(hex(0x1000 + i, 32));
        }
        TreeMap<String, Obj> lww = new TreeMap<>();
        for (String key : SyncMerge.LWW_KEYS) {
            lww.put(key, SyncState.lwwEntry(Json.MAX_INTEGER, hex(0, 8), hex(0, 16), MAX_INSTANT));
        }
        TreeMap<String, SyncState.Seen> seen = new TreeMap<>();
        for (int i = 1; i < SyncMerge.MAX_DEVICES; i++) {
            seen.put(hex(i, 8), new SyncState.Seen(Json.MAX_INTEGER, hex(0, 16)));
        }
        SyncState state = new SyncState("0".repeat(64), chain, MAX_INSTANT, devices, slots, removed, lww,
                new TreeMap<>(), MAX_INSTANT, new SyncState.Pub(hex(0, 8), hex(0, 16), Json.MAX_INTEGER, MAX_INSTANT,
                seen));
        return state.toJson();
    }
}
