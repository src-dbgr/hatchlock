package app.hatchlock.sync;

import app.hatchlock.vault.JsonValue;
import app.hatchlock.vault.JsonValue.Arr;
import app.hatchlock.vault.JsonValue.Member;
import app.hatchlock.vault.JsonValue.Num;
import app.hatchlock.vault.JsonValue.Obj;
import app.hatchlock.vault.JsonValue.Str;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.SortedMap;
import java.util.SortedSet;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Pattern;

/**
 * The value of {@code ext.sync} on an entry or tombstone (docs/sync-1.md, section 3): version
 * vector, bases, the {@code rev} it was written for, and on conflict copies {@code copy} and
 * {@code rekey}.
 *
 * @param vv   device id → count, members 1 to 2^53 − 1, at most 32
 * @param base 1 to 8 content hashes (16 hex digits)
 * @param rev  the entry's {@code rev} when the vector was written
 * @param of   {@code copy.of}, or null
 * @param why  {@code copy.why}, or null
 * @param rekey {@code rekey} (an instant), or null
 */
public record SyncMeta(SortedMap<String, Long> vv, SortedSet<String> base, long rev, String of, String why,
                       String rekey) {

    static final int MAX_MEMBERS = 32;
    static final int MAX_BASES = 8;
    private static final Pattern DEVICE = Pattern.compile("[0-9a-f]{8}");
    private static final Pattern HASH = Pattern.compile("[0-9a-f]{16}");
    private static final Pattern UUID = Pattern.compile(
            "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");

    public SyncMeta {
        vv = new TreeMap<>(vv);
        base = new TreeSet<>(base);
    }

    static SyncMeta fresh(String hash, long rev) {
        return new SyncMeta(new TreeMap<>(), new TreeSet<>(List.of(hash)), rev, null, null, null);
    }

    /**
     * Reads {@code ext.sync} by the form of section 3.1. Returns null if the value breaks it: the
     * version is then treated as one without {@code ext.sync}.
     */
    static SyncMeta read(JsonValue value) {
        if (!(value instanceof Obj obj)) {
            return null;
        }
        for (String key : obj.keys()) {
            if (!List.of("vv", "base", "rev", "copy", "rekey").contains(key)) {
                return null;
            }
        }
        if (!(obj.get("vv") instanceof Obj vvObj) || vvObj.members().size() > MAX_MEMBERS) {
            return null;
        }
        TreeMap<String, Long> vv = new TreeMap<>();
        for (Member member : vvObj.members()) {
            long n = Json.integer(member.value());
            if (!DEVICE.matcher(member.key()).matches() || n < 1) {
                return null;
            }
            vv.put(member.key(), n);
        }
        if (!(obj.get("base") instanceof Arr(List<JsonValue> items)) || items.isEmpty() || items.size() > MAX_BASES) {
            return null;
        }
        TreeSet<String> base = new TreeSet<>();
        for (JsonValue item : items) {
            String hash = Json.str(item);
            if (hash == null || !HASH.matcher(hash).matches() || !base.add(hash)) {
                return null;
            }
        }
        long rev = Json.integer(obj.get("rev"));
        if (rev < 1) {
            return null;
        }
        String of = null;
        String why = null;
        if (obj.has("copy")) {
            if (!(obj.get("copy") instanceof Obj copy) || !copy.keys().equals(List.of("of", "why"))) {
                return null;
            }
            of = Json.str(copy.get("of"));
            why = Json.str(copy.get("why"));
            if (of == null || !UUID.matcher(of).matches() || !List.of("edit", "purge", "rekey").contains(why)) {
                return null;
            }
        }
        String rekey = null;
        if (obj.has("rekey")) {
            rekey = Json.str(obj.get("rekey"));
            if (!Json.isInstant(rekey)) {
                return null;
            }
        }
        return new SyncMeta(vv, base, rev, of, why, rekey);
    }

    /** The canonical form of section 3.2: {@code vv}, {@code base}, {@code rev}, {@code copy}, {@code rekey}. */
    JsonValue toJson() {
        List<Member> vvMembers = new ArrayList<>();
        for (Map.Entry<String, Long> e : vv.entrySet()) {
            vvMembers.add(new Member(e.getKey(), Num.of(e.getValue())));
        }
        List<JsonValue> bases = new ArrayList<>();
        for (String hash : base) {
            bases.add(new Str(hash));
        }
        List<Member> members = new ArrayList<>(List.of(
                new Member("vv", new Obj(vvMembers)),
                new Member("base", new Arr(bases)),
                new Member("rev", Num.of(rev))));
        if (of != null) {
            members.add(new Member("copy", Json.object("of", new Str(of), "why", new Str(why))));
        }
        if (rekey != null) {
            members.add(new Member("rekey", new Str(rekey)));
        }
        return new Obj(members);
    }

    SyncMeta withVv(SortedMap<String, Long> newVv) {
        return new SyncMeta(newVv, base, rev, of, why, rekey);
    }

    SyncMeta withRev(long newRev) {
        return new SyncMeta(vv, base, newRev, of, why, rekey);
    }

    SyncMeta withRekey(String instant) {
        return new SyncMeta(vv, base, rev, of, why, instant);
    }

    /** {@code count} more edits by {@code device}; a component saturates at 2^53 − 1. */
    SyncMeta plus(String device, long count) {
        TreeMap<String, Long> next = new TreeMap<>(vv);
        next.merge(device, count, (a, b) -> Math.min(Json.MAX_INTEGER, a + b));
        return withVv(next);
    }

    /** Member-wise maximum. */
    static TreeMap<String, Long> join(Map<String, Long> a, Map<String, Long> b) {
        TreeMap<String, Long> out = new TreeMap<>(a);
        b.forEach((k, v) -> out.merge(k, v, Math::max));
        return out;
    }

    /** The union of bases, keeping the 8 smallest (section 3.1). */
    static TreeSet<String> joinBases(SortedSet<String> a, SortedSet<String> b) {
        TreeSet<String> all = new TreeSet<>(a);
        all.addAll(b);
        while (all.size() > MAX_BASES) {
            all.pollLast();
        }
        return all;
    }

    /**
     * Dominance (section 6.3): {@code a ≥ b} if every base of b is one of a, every component of a is
     * at least b's, and the vectors differ or the content hashes are equal.
     */
    static boolean dominates(SyncMeta a, String hashA, SyncMeta b, String hashB) {
        if (!a.base.containsAll(b.base)) {
            return false;
        }
        for (Map.Entry<String, Long> e : b.vv.entrySet()) {
            if (a.vv.getOrDefault(e.getKey(), 0L) < e.getValue()) {
                return false;
            }
        }
        return !a.vv.equals(b.vv) || hashA.equals(hashB);
    }
}
