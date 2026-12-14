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
     * @param discardedSlots   ids of former slots the new epoch does not have: listed as not taken over
     * @param formerKeyNeeded  whether a carried token needs the former {@code DK} in the keyring
     */
    public record Result(TreeMap<String, Obj> entries, TreeMap<String, Obj> tombstones,
                         TreeMap<String, SecretOut> secrets, TreeMap<String, AttachmentOut> attachments,
                         List<Copy> copies, List<String> carried, List<String> listedTombstones,
                         List<String> discardedSlots, List<KeyringKey> keyring, boolean formerKeyNeeded,
                         List<String> slots, List<String> removedSlots, Obj state) {
    }

    /**
     * @param former      this device's live vault (former epoch)
     * @param formerVault the former {@code vault} row (token salt and parameters)
     * @param authority   the new epoch's snapshot that the user confirmed
     * @param now         the catch-up time, written as {@code ext.sync.rekey}
     */
    public static Result catchUp(byte[] kSync, String localDevice, String now, Snapshot former, VaultParams formerVault,
                                 Snapshot authority) {
        if (!SyncState.valid(former.state()) || !SyncState.valid(authority.state())) {
            throw new IllegalArgumentException("damaged-state");
        }
        Map<String, byte[]> secretValues = new HashMap<>(authority.secrets());
        former.secrets().forEach(secretValues::putIfAbsent);
        Map<String, Obj> headerValues = new HashMap<>(authority.attachments());
        former.attachments().forEach(headerValues::putIfAbsent);
        TreeMap<String, Obj> entries = new TreeMap<>(authority.entries());
        Set<String> taken = new HashSet<>(authority.entries().keySet());
        taken.addAll(authority.tombstones().keySet());
        List<Copy> copies = new ArrayList<>();
        List<String> carried = new ArrayList<>();
        SyncMerge.CopyMaker maker = new SyncMerge.CopyMaker(kSync, taken, secretValues, headerValues, entries, copies);
        for (Map.Entry<String, Obj> e : former.entries().entrySet()) {
            String id = e.getKey();
            Obj mine = e.getValue();
            SyncMeta myMeta = SyncMerge.effective(mine, localDevice);
            String myHash = SyncHashes.contentHash(mine);
            Obj theirs = authority.entries().get(id);
            Obj tomb = authority.tombstones().get(id);
            if (theirs != null) {
                SyncMeta their = SyncMerge.effective(theirs, authority.device());
                String theirHash = SyncHashes.contentHash(theirs);
                if (!theirHash.equals(myHash) && !SyncMeta.dominates(their, theirHash, myMeta, myHash)) {
                    maker.make(id, mine, "rekey", new HashSet<>(EntryRefs.attachments(theirs)), now);
                }
            } else if (tomb != null) {
                SyncMeta tm = SyncMerge.tombstoneMeta(tomb);
                boolean dominated = tm != null ? SyncMeta.dominates(tm, SyncHashes.contentHash(tomb), myMeta, myHash)
                        : SyncMerge.fallbackDominates(tomb, mine);
                if (!dominated) {
                    maker.make(id, mine, "rekey", null, now);
                }
            } else {
                // a former vector is self-asserted: the carried entry starts a lineage of its own
                entries.put(id, SyncMerge.withMeta(mine, SyncMeta.fresh(myHash, EntryRefs.rev(mine)).withRekey(now)));
                carried.add(id);
            }
        }
        List<String> listed = new ArrayList<>();
        for (String id : former.tombstones().keySet()) {
            if (authority.entries().containsKey(id)) {
                listed.add(id);
            }
        }
        TreeMap<String, SecretOut> secrets = new TreeMap<>();
        TreeMap<String, AttachmentOut> attachments = new TreeMap<>();
        for (Map.Entry<String, Obj> e : entries.entrySet()) {
            for (String sid : EntryRefs.secrets(e.getValue())) {
                secrets.put(sid, new SecretOut(e.getKey(), secretValues.get(sid)));
            }
            for (String aid : EntryRefs.attachments(e.getValue())) {
                attachments.put(aid, new AttachmentOut(e.getKey(), headerValues.get(aid)));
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
                discarded, List.copyOf(keys.values()), formerKeyNeeded, List.copyOf(newSlots),
                List.copyOf(theirSync.removedSlots()), new Obj(members));
    }
}
