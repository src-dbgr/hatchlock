package app.hatchlock.sync;

import app.hatchlock.sync.SyncModel.AttachmentOut;
import app.hatchlock.sync.SyncModel.Copy;
import app.hatchlock.sync.SyncModel.KeyringKey;
import app.hatchlock.sync.SyncModel.SecretOut;
import app.hatchlock.sync.SyncModel.Slot;
import app.hatchlock.sync.SyncModel.Snapshot;
import app.hatchlock.sync.SyncModel.VaultParams;
import app.hatchlock.vault.JsonValue.Member;
import app.hatchlock.vault.JsonValue.Obj;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * The catch-up of docs/sync-1.md, section 13.4: a device of a former epoch takes over the new
 * epoch's snapshot as the authority and carries its own entries only as review material.
 */
public final class CatchUp {

    private CatchUp() {
    }

    /**
     * @param entries          the result's entries: the new epoch's, carried ones and {@code rekey} copies
     * @param carried          ids of former entries carried under their own id
     * @param listedTombstones ids of former tombstones of entries the new epoch holds: listed, not applied
     * @param notAdded         ids of former entries whose copy the new epoch holds already, or had and deleted
     * @param discardedSlots   ids of former slots the new epoch does not have: listed as not taken over
     * @param formerKeyNeeded  whether a carried token needs the former {@code DK} in the keyring
     */
    public record Result(TreeMap<String, Obj> entries, TreeMap<String, Obj> tombstones,
                         TreeMap<String, SecretOut> secrets, TreeMap<String, AttachmentOut> attachments,
                         List<Copy> copies, List<String> carried, List<String> listedTombstones,
                         List<String> notAdded, List<String> discardedSlots, List<KeyringKey> keyring, boolean formerKeyNeeded,
                         List<String> slots, List<String> removedSlots, Obj state) {
    }

    /**
     * What a catch-up would do with this device's entries, by their ids.
     *
     * @param carried          added under their own id
     * @param copied           added as a copy, beside an entry of the new epoch or although that deleted it
     * @param listedTombstones as {@link Result#listedTombstones}
     */
    public record Outlook(List<String> carried, List<String> copied, List<String> listedTombstones) {
    }

    /**
     * {@link #catchUp} without doing it. The snapshots may lack the secrets and attachments: then an id that stands for two things, which
     * no honest writer brings about, makes one more copy than this says. A copy that the new epoch has or had already is counted.
     *
     * @throws IllegalArgumentException if one of the states is damaged
     */
    public static Outlook outlook(String localDevice, Snapshot former, Snapshot authority) {
        requireValid(former, authority);
        List<String> carried = new ArrayList<>();
        List<String> copied = new ArrayList<>();
        former.entries().forEach((id, mine) -> {
            switch (fate(id, mine, localDevice, former, authority)) {
                case CARRIED -> carried.add(id);
                case COPY -> copied.add(id);
                case NOTHING -> {
                }
            }
        });
        return new Outlook(List.copyOf(carried), List.copyOf(copied), listedTombstones(former, authority));
    }

    /** What becomes of an entry of the former epoch. */
    private enum Fate {
        /** The new epoch has it, or a later version of it. */
        NOTHING,
        /** It is added beside what the new epoch has under its id. */
        COPY,
        /** The new epoch knows nothing of it: added under its id. */
        CARRIED
    }

    private static Fate fate(String id, Obj mine, String localDevice, Snapshot former, Snapshot authority) {
        Fate fate = fateByVersion(id, mine, localDevice, authority);
        return fate == Fate.NOTHING && standsForAnother(mine, former, authority)
                || fate == Fate.CARRIED && sharesAnId(mine, authority) ? Fate.COPY : fate; // with ids of its own
    }

    private static Fate fateByVersion(String id, Obj mine, String localDevice, Snapshot authority) {
        Obj theirs = authority.entries().get(id);
        Obj tomb = authority.tombstones().get(id);
        if (theirs == null && tomb == null) {
            return Fate.CARRIED;
        }
        SyncMeta myMeta = SyncMerge.effective(mine, localDevice);
        String myHash = SyncHashes.contentHash(mine);
        boolean known;
        if (theirs != null) {
            String theirHash = SyncHashes.contentHash(theirs);
            known = theirHash.equals(myHash) || SyncMeta.dominates(SyncMerge.effective(theirs, authority.device()),
                    theirHash, myMeta, myHash);
        } else {
            SyncMeta tm = SyncMerge.tombstoneMeta(tomb);
            known = tm != null ? SyncMeta.dominates(tm, SyncHashes.contentHash(tomb), myMeta, myHash)
                    : SyncMerge.fallbackDominates(tomb, mine);
        }
        return known ? Fate.NOTHING : Fate.COPY;
    }

    /**
     * Whether the new epoch has another secret or attachment under an id that this entry names. Its content hash covers only the
     * ids, so the two versions look the same. Whoever had the former key could bring that about.
     */
    private static boolean standsForAnother(Obj entry, Snapshot former, Snapshot authority) {
        return EntryRefs.secrets(entry).stream().anyMatch(id -> authority.secrets().containsKey(id)
                        && !java.security.MessageDigest.isEqual(authority.secrets().get(id), former.secrets().get(id)))
                || EntryRefs.attachments(entry).stream().anyMatch(id -> authority.attachments().containsKey(id)
                        && !isSame(authority.attachments().get(id), former.attachments().get(id)));
    }

    private static boolean sharesAnId(Obj entry, Snapshot authority) {
        return EntryRefs.secrets(entry).stream().anyMatch(authority.secrets()::containsKey)
                || EntryRefs.attachments(entry).stream().anyMatch(authority.attachments()::containsKey);
    }

    private static boolean isSame(Obj a, Obj b) {
        return a != null && b != null && java.util.Arrays.equals(a.canonical(), b.canonical());
    }

    /**
     * Whoever had the former key could set one, which would keep the entry off the rotation list. One that {@code crit} names
     * stays, since the entry would not be valid without it; it does not count (docs/vault-format-7.md 12.2).
     */
    private static Obj withoutCheckMark(Obj entry) {
        Obj ext = SyncMerge.ext(entry);
        return !ext.has("rotationDone") || Json.items(entry.get("crit")).contains(new app.hatchlock.vault.JsonValue.Str("rotationDone")) ? entry : Json.with(entry, "ext",
                new Obj(ext.members().stream().filter(m -> !m.key().equals("rotationDone")).toList()));
    }

    private static List<String> listedTombstones(Snapshot former, Snapshot authority) {
        return former.tombstones().keySet().stream().filter(authority.entries()::containsKey).toList();
    }

    private static void requireValid(Snapshot former, Snapshot authority) {
        if (!SyncState.valid(former.state()) || !SyncState.valid(authority.state())) {
            throw new IllegalArgumentException("damaged-state");
        }
    }

    /**
     * @param kRekey      {@link SyncHashes#rekeyCopyKey} of the new epoch
     * @param former      this device's live vault (former epoch)
     * @param formerVault the former {@code vault} row (token salt and parameters)
     * @param authority   the new epoch's snapshot that the user confirmed
     * @param now         the catch-up time, written as {@code ext.sync.rekey}
     */
    public static Result catchUp(byte[] kRekey, String localDevice, String now, Snapshot former, VaultParams formerVault,
                                 Snapshot authority) {
        requireValid(former, authority);
        // what a copy is made from, with the values of this device also where the new epoch has others under the same ids
        Map<String, byte[]> secretValues = new HashMap<>(former.secrets());
        Map<String, Obj> headerValues = new HashMap<>(former.attachments());
        TreeMap<String, Obj> entries = new TreeMap<>(authority.entries());
        Set<String> taken = new HashSet<>(authority.entries().keySet());
        taken.addAll(authority.tombstones().keySet());
        List<Copy> copies = new ArrayList<>();
        List<String> carried = new ArrayList<>();
        List<String> notAdded = new ArrayList<>();
        SyncMerge.CopyMaker maker = new SyncMerge.CopyMaker(kRekey, taken, secretValues, headerValues, entries, copies);
        for (Map.Entry<String, Obj> e : former.entries().entrySet()) {
            String id = e.getKey();
            Fate fate = fate(id, e.getValue(), localDevice, former, authority);
            Obj mine = withoutCheckMark(e.getValue());
            switch (fate) {
                case NOTHING -> {
                }
                case COPY -> {
                    Obj theirs = authority.entries().get(id);
                    Set<String> shared = new HashSet<>(theirs == null ? List.of() : EntryRefs.attachments(theirs));
                    shared.removeIf(aid -> !isSame(former.attachments().get(aid), authority.attachments().get(aid)));
                    if (!maker.make(id, mine, "rekey", shared, now)) {
                        notAdded.add(id);
                    }
                }
                case CARRIED -> {
                    // a former vector is self-asserted: the carried entry starts a lineage of its own
                    entries.put(id, SyncMerge.withMeta(mine,
                            SyncMeta.fresh(SyncHashes.contentHash(mine), EntryRefs.rev(mine)).withRekey(now)));
                    carried.add(id);
                }
            }
        }
        List<String> listed = listedTombstones(former, authority);
        TreeMap<String, SecretOut> secrets = new TreeMap<>();
        TreeMap<String, AttachmentOut> attachments = new TreeMap<>();
        for (Map.Entry<String, Obj> e : entries.entrySet()) {
            boolean theirs = authority.entries().containsKey(e.getKey());
            for (String sid : EntryRefs.secrets(e.getValue())) {
                secrets.put(sid, new SecretOut(e.getKey(), (theirs ? authority.secrets() : secretValues).get(sid)));
            }
            for (String aid : EntryRefs.attachments(e.getValue())) {
                attachments.put(aid, new AttachmentOut(e.getKey(), (theirs ? authority.attachments() : headerValues).get(aid)));
            }
        }
        // keyring: the new epoch's, plus former keys that carried tokens need
        String formerOwn = formerVault.tokenSalt() + "/" + formerVault.m() + "/" + formerVault.t() + "/" + formerVault.p();
        LinkedHashMap<String, KeyringKey> keys = new LinkedHashMap<>();
        authority.keyring().forEach(k -> keys.put(k.parameters(), k));
        Set<String> needed = new HashSet<>();
        Set<String> carriedIds = new TreeSet<>(carried);
        copies.forEach(c -> carriedIds.add(c.id()));
        for (String id : carriedIds) {
            for (String token : EntryRefs.tokens(entries.get(id))) {
                String p = EntryRefs.tokenParameters(token);
                if (p != null) {
                    needed.add(p);
                }
            }
        }
        boolean formerKeyNeeded = needed.contains(formerOwn) && !keys.containsKey(formerOwn);
        for (KeyringKey k : former.keyring()) {
            if (needed.contains(k.parameters()) && !keys.containsKey(k.parameters())) {
                keys.put(k.parameters(), k);
            }
        }
        // slots and state from the new epoch; local keys and a reset publisher block for this device
        Set<String> newSlots = new TreeSet<>();
        authority.slots().forEach(s -> newSlots.add(s.id()));
        List<String> discarded = former.slots().stream().map(Slot::id).filter(id -> !newSlots.contains(id)).sorted()
                .toList();
        SyncState theirSync = SyncState.of(authority.state());
        SyncState sync = theirSync.with(theirSync.chain(), theirSync.since(), theirSync.devices(),
                List.copyOf(newSlots), theirSync.removedSlots(), theirSync.lww(), theirSync.merge(), theirSync.forgot(),
                new SyncState.Pub(localDevice, authority.epoch(), 0, null, new TreeMap<>()));
        LinkedHashMap<String, app.hatchlock.vault.JsonValue> state = new LinkedHashMap<>();
        for (Member m : authority.state().members()) {
            if (!SyncMerge.LOCAL_KEYS.contains(m.key())) {
                state.put(m.key(), m.key().equals("sync") ? sync.toJson() : m.value());
            }
        }
        for (Member m : former.state().members()) {
            if (SyncMerge.LOCAL_KEYS.contains(m.key())) {
                state.put(m.key(), m.value());
            }
        }
        List<Member> members = new ArrayList<>();
        state.forEach((k, v) -> members.add(new Member(k, v)));
        copies.sort(Comparator.comparing(Copy::id));
        return new Result(entries, new TreeMap<>(authority.tombstones()), secrets, attachments, copies, carried, listed,
                notAdded, discarded, List.copyOf(keys.values()), formerKeyNeeded, List.copyOf(newSlots),
                List.copyOf(theirSync.removedSlots()), new Obj(members));
    }
}
