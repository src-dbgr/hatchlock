package app.hatchlock.sync;

import app.hatchlock.vault.JsonValue.Obj;

import java.util.HashSet;
import java.util.HexFormat;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * What this device remembers, outside the vault, of the counters it gave out under its device id (concept
 * folder-sync 3.3): for every entry and tombstone the highest one. A version vector is only right if a pair
 * (device, counter) of one entry stands for one content for ever. The vault alone cannot tell: a sync service may
 * replace it by another computer's file, whose counters of this device are lower while everything else of it is
 * newer. So the id may be used on a vault only while the vault holds <em>exactly</em> these counters:
 * <ul>
 *   <li>a lower one, or an entry that is gone: a file without this device's last edits came back, and the next edit
 *       would give the counter out a second time;</li>
 *   <li>a higher one: something else gives counters out under this id (this record is an old one that was
 *       restored, or the computer was cloned).</li>
 * </ul>
 * In both cases the device takes a new id. The counters are those stored in the vectors, never those a merge would
 * add for the edits of a writer without sync: two such edits on two computers make the same number, not the same
 * content. A tombstone without a vector agrees with every counter: an id with a tombstone never becomes an entry of
 * that vault again, so nothing more is counted for it.
 * <p>
 * The text form names no entry: an entry id is kept as a hash. Pure and immutable; the vault reads and writes the file.
 */
public final class DeviceCounters {

    /** An entry or tombstone of a vault, as far as its counters go. */
    public record Held(String id, Obj ext, long rev, boolean tombstone) {
    }

    private static final Pattern TEXT = Pattern.compile(
            "\\{\"device\":\"([0-9a-f]{8})\",\"counters\":\\{([^{}]*)},\"check\":\"([0-9a-f]{64})\"}\n");
    private static final Pattern MEMBER = Pattern.compile("\"([0-9a-f]{32})\":([1-9][0-9]{0,15})(?:,(?=\")|$)");

    private final String device;
    private final TreeMap<String, Long> counters;

    private DeviceCounters(String device, TreeMap<String, Long> counters) {
        this.device = device;
        this.counters = counters;
    }

    /** A new device id, which has counted nothing yet. */
    public static DeviceCounters none(String device) {
        if (!LocalMerge.isDeviceId(device)) {
            throw new IllegalArgumentException("Not a device id");
        }
        return new DeviceCounters(device, new TreeMap<>());
    }

    public String device() {
        return device;
    }

    /** Whether the vault with these entries and tombstones holds exactly these counters under this device's id. */
    public boolean agreeWith(Iterable<Held> vault) {
        Set<String> found = new HashSet<>();
        for (Held held : vault) {
            String key = key(held.id());
            SyncMeta meta = meta(held);
            long counted = counters.getOrDefault(key, 0L);
            if (!(held.tombstone() && meta == null) && counter(meta) != counted) {
                return false;
            }
            found.add(key);
        }
        return found.containsAll(counters.keySet());
    }

    /** Whether a file holds a counter under this device's id that this device did not give out. */
    public boolean usedElsewhere(Iterable<Held> file) {
        for (Held held : file) {
            if (counter(meta(held)) > counters.getOrDefault(key(held.id()), 0L)) {
                return true;
            }
        }
        return false;
    }

    /** With the counters of these new versions; this object itself if they add none. */
    public DeviceCounters with(Iterable<Held> written) {
        TreeMap<String, Long> next = null;
        for (Held held : written) {
            long counter = counter(meta(held));
            String key = key(held.id());
            if (counter > (next == null ? counters : next).getOrDefault(key, 0L)) {
                next = next == null ? new TreeMap<>(counters) : next;
                next.put(key, counter);
            }
        }
        return next == null ? this : new DeviceCounters(device, next);
    }

    private long counter(SyncMeta meta) {
        return meta == null ? 0 : meta.vv().getOrDefault(device, 0L);
    }

    /** The stored vector; null where the next edit starts a new one (docs/sync-1.md 6.2, 7.1). */
    private static SyncMeta meta(Held held) {
        SyncMeta meta = SyncMeta.read(held.ext().get("sync"));
        return meta == null || (held.tombstone() ? meta.rev() != held.rev() : meta.rev() > held.rev()) ? null : meta;
    }

    private static String key(String id) {
        return HexFormat.of().formatHex(SyncHashes.sha256(("seed-perm-pw-mgr/v1/sync/device-counter\0" + id)
                .getBytes(US_ASCII)), 0, 16);
    }

    /** The text of the local file, with a checksum: a file damaged in any place is not read. */
    public String toText() {
        StringBuilder members = new StringBuilder();
        for (Map.Entry<String, Long> e : counters.entrySet()) {
            members.append(members.isEmpty() ? "" : ",").append('"').append(e.getKey()).append("\":").append(e.getValue());
        }
        return "{\"device\":\"" + device + "\",\"counters\":{" + members + "},\"check\":\"" + check(device, members)
                + "\"}\n";
    }

    /** The counters of a text {@link #toText} wrote; null for anything else. */
    public static DeviceCounters parse(String text) {
        Matcher whole = TEXT.matcher(text);
        if (!whole.matches() || !check(whole.group(1), whole.group(2)).equals(whole.group(3))) {
            return null;
        }
        TreeMap<String, Long> counters = new TreeMap<>();
        Matcher member = MEMBER.matcher(whole.group(2));
        int end = 0;
        while (end < whole.group(2).length()) {
            if (!member.find(end) || member.start() != end) {
                return null;
            }
            counters.put(member.group(1), Long.parseLong(member.group(2)));
            end = member.end();
        }
        return new DeviceCounters(whole.group(1), counters);
    }

    private static String check(String device, CharSequence members) {
        return HexFormat.of().formatHex(SyncHashes.sha256((device + "\0" + members).getBytes(UTF_8)));
    }
}
