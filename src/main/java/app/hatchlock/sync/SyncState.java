package app.hatchlock.sync;

import app.hatchlock.vault.JsonValue;
import app.hatchlock.vault.JsonValue.Arr;
import app.hatchlock.vault.JsonValue.Member;
import app.hatchlock.vault.JsonValue.Null;
import app.hatchlock.vault.JsonValue.Num;
import app.hatchlock.vault.JsonValue.Obj;
import app.hatchlock.vault.JsonValue.Str;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * The state key {@code sync} (docs/sync-1.md, section 8), parsed into its members and written in
 * its canonical form.
 *
 * @param vault        the sync id, 64 hex digits
 * @param chain        the epoch chain, oldest first
 * @param since        {@code epoch.since}, or null
 * @param devices      id → device record ({@code label}, {@code labelAt}, {@code added}, or {@code removed})
 * @param slots        {@code slots}, or null if absent
 * @param removedSlots {@code removedSlots}
 * @param lww          key → {@code {n, dev, v, at}}
 * @param merge        key → declared class
 * @param forgot       {@code forgot}, or null
 * @param pub          the publisher block
 */
record SyncState(String vault, List<String> chain, String since, TreeMap<String, Obj> devices, List<String> slots,
                 TreeSet<String> removedSlots, TreeMap<String, Obj> lww, TreeMap<String, String> merge,
                 String forgot, Pub pub) {

    static final int MAX_EPOCHS = 16;

    /** The publisher block: device, epoch, last sequence number, when (or null), and per peer {@code seq} and {@code ident}. */
    record Pub(String dev, String epoch, long seq, String at, TreeMap<String, Seen> seen) {
    }

    record Seen(long seq, String ident) {
    }

    static SyncState of(Obj state) {
        Obj sync = Json.obj(state.get("sync"));
        if (sync == null) {
            throw new IllegalArgumentException("The state record has no sync key");
        }
        Obj epoch = Json.obj(sync.get("epoch"));
        List<String> chain = strings(epoch == null ? null : epoch.get("chain"));
        String since = epoch == null ? null : Json.str(epoch.get("since"));
        TreeMap<String, Obj> devices = new TreeMap<>();
        Obj devicesObj = Json.obj(sync.get("devices"));
        if (devicesObj != null) {
            for (Member m : devicesObj.members()) {
                devices.put(m.key(), (Obj) m.value());
            }
        }
        List<String> slots = sync.has("slots") ? strings(sync.get("slots")) : null;
        TreeSet<String> removed = new TreeSet<>(strings(sync.get("removedSlots")));
        TreeMap<String, Obj> lww = new TreeMap<>();
        Obj lwwObj = Json.obj(sync.get("lww"));
        if (lwwObj != null) {
            for (Member m : lwwObj.members()) {
                lww.put(m.key(), (Obj) m.value());
            }
        }
        TreeMap<String, String> merge = new TreeMap<>();
        Obj mergeObj = Json.obj(sync.get("merge"));
        if (mergeObj != null) {
            for (Member m : mergeObj.members()) {
                merge.put(m.key(), Json.str(m.value()));
            }
        }
        String forgot = Json.str(sync.get("forgot"));
        Obj pubObj = Json.obj(sync.get("pub"));
        TreeMap<String, Seen> seen = new TreeMap<>();
        Pub pub = null;
        if (pubObj != null) {
            Obj seenObj = Json.obj(pubObj.get("seen"));
            if (seenObj != null) {
                for (Member m : seenObj.members()) {
                    Obj s = (Obj) m.value();
                    seen.put(m.key(), new Seen(Json.integer(s.get("seq")), Json.str(s.get("ident"))));
                }
            }
            pub = new Pub(Json.str(pubObj.get("dev")), Json.str(pubObj.get("epoch")), Json.integer(pubObj.get("seq")),
                    Json.str(pubObj.get("at")), seen);
        }
        return new SyncState(Json.str(sync.get("vault")), chain, since, devices, slots, removed, lww, merge, forgot, pub);
    }

    static List<String> strings(JsonValue value) {
        List<String> out = new ArrayList<>();
        for (JsonValue item : Json.items(value)) {
            out.add(Json.str(item));
        }
        return out;
    }

    static Arr strArray(Iterable<String> values) {
        List<JsonValue> items = new ArrayList<>();
        for (String v : values) {
            items.add(new Str(v));
        }
        return new Arr(items);
    }

    /** The canonical form of 8.2. */
    Obj toJson() {
        List<Member> m = new ArrayList<>();
        m.add(new Member("vault", new Str(vault)));
        Obj epoch = Json.object("chain", strArray(chain));
        if (since != null) {
            epoch = Json.with(epoch, "since", new Str(since));
        }
        m.add(new Member("epoch", epoch));
        m.add(new Member("devices", new Obj(members(devices))));
        if (slots != null) {
            m.add(new Member("slots", strArray(new TreeSet<>(slots))));
        }
        m.add(new Member("removedSlots", strArray(removedSlots)));
        m.add(new Member("lww", new Obj(members(lww))));
        List<Member> mergeMembers = new ArrayList<>();
        merge.forEach((k, v) -> mergeMembers.add(new Member(k, new Str(v))));
        m.add(new Member("merge", new Obj(mergeMembers)));
        m.add(new Member("forgot", forgot == null ? Null.NULL : new Str(forgot)));
        if (pub != null) {
            List<Member> p = new ArrayList<>(List.of(new Member("dev", new Str(pub.dev())),
                    new Member("epoch", new Str(pub.epoch())), new Member("seq", Num.of(pub.seq()))));
            if (pub.at() != null) {
                p.add(new Member("at", new Str(pub.at())));
            }
            List<Member> seenMembers = new ArrayList<>();
            pub.seen().forEach((k, s) -> seenMembers.add(new Member(k,
                    Json.object("seq", Num.of(s.seq()), "ident", new Str(s.ident())))));
            p.add(new Member("seen", new Obj(seenMembers)));
            m.add(new Member("pub", new Obj(p)));
        }
        return new Obj(m);
    }

    private static List<Member> members(Map<String, Obj> map) {
        List<Member> out = new ArrayList<>();
        map.forEach((k, v) -> out.add(new Member(k, v)));
        return out;
    }

    static Obj lwwEntry(long n, String dev, String v, String at) {
        Obj entry = Json.object("n", Num.of(n), "dev", new Str(dev), "v", new Str(v));
        return at == null ? entry : Json.with(entry, "at", new Str(at));
    }

    /** The chain with {@code epoch} appended, the oldest dropped beyond 16 (section 13.1). */
    static List<String> append(List<String> chain, String epoch) {
        List<String> out = new ArrayList<>(chain);
        out.add(epoch);
        while (out.size() > MAX_EPOCHS) {
            out.removeFirst();
        }
        return out;
    }

    SyncState with(List<String> newChain, String newSince, TreeMap<String, Obj> newDevices, List<String> newSlots,
                   TreeSet<String> newRemoved, TreeMap<String, Obj> newLww, TreeMap<String, String> newMerge,
                   String newForgot, Pub newPub) {
        return new SyncState(vault, newChain, newSince, newDevices, newSlots, newRemoved, newLww, newMerge, newForgot,
                newPub);
    }
}
