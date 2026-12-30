package app.hatchlock.sync;

import app.hatchlock.vault.JsonValue.Obj;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * What the open vault says of folder sync, to compare with what this computer remembers ({@link LocalRecord}).
 *
 * @param syncId     the sync id, 64 hex digits; null if the vault has none
 * @param epoch      the current epoch, 16 hex digits
 * @param chain      the vault's epochs, the current one included
 * @param publisher  the device that the publisher block names; null if there is none
 * @param sequence   that device's last sequence number in the current epoch, 0 if none
 * @param generation the generation of the manifest
 * @param devices    the ids in the device registry, removed ones included
 */
public record LiveState(String syncId, String epoch, List<String> chain, String publisher, long sequence, long generation,
                        Set<String> devices) {

    public static LiveState of(Obj state, String epoch, long generation) {
        if (!SyncState.valid(state)) {
            return new LiveState(null, epoch, List.of(epoch), null, 0, generation, Set.of());
        }
        SyncState sync = SyncState.of(state);
        List<String> chain = new ArrayList<>(sync.chain());
        if (!chain.contains(epoch)) { // a version without sync re-keyed the vault
            chain.add(epoch);
        }
        return new LiveState(sync.vault(), epoch, List.copyOf(chain), sync.pub().dev(),
                sync.pub().epoch().equals(epoch) ? sync.pub().seq() : 0, generation, Set.copyOf(sync.devices().keySet()));
    }

    /** The last number that the vault holds for this device. */
    long sequenceOf(String device) {
        return device.equals(publisher) ? sequence : 0;
    }
}
