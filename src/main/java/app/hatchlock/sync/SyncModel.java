package app.hatchlock.sync;

import app.hatchlock.vault.JsonValue.Obj;

import java.util.List;
import java.util.Map;
import java.util.SortedMap;
import java.util.TreeMap;

/**
 * The plaintext model the reference merge works on (docs/sync-1.md, section 4): a vault as its
 * records after they were opened and verified. Nothing here reads files or SQLite.
 */
public final class SyncModel {

    private SyncModel() {
    }

    /**
     * One slot: id (32 hex), kind (4.1 of format 7), {@code params} (hex of the encoding of 4.2) and
     * the {@code created} of its meta (an instant or null). Shown to the user, never deciding.
     */
    public record Slot(String id, int kind, String params, String created) {
    }

    /** One keyring key (format 7, section 15), byte strings in hex. */
    public record KeyringKey(String salt, long m, int t, int p, String key) {

        String parameters() {
            return salt + "/" + m + "/" + t + "/" + p;
        }
    }

    /** The token salt and parameters of the {@code vault} row. */
    public record VaultParams(String tokenSalt, long m, int t, int p) {
    }

    /**
     * A vault as an input of the merge.
     *
     * @param device      the publisher (for the live vault: this device)
     * @param epoch       first 8 bytes of SHA-256 of the vault's token salt, 16 hex digits
     * @param seq         the snapshot's sequence number (the authenticated header's); 0 for the live vault
     * @param ident       the snapshot's {@code ident}, 64 hex digits; null for the live vault
     * @param generation  the manifest generation (the live vault only; for the sync index)
     * @param entries     id → entry JSON
     * @param tombstones  id → tombstone JSON
     * @param secrets     id → plaintext
     * @param attachments id → header JSON
     * @param slots       the slots
     * @param keyring     the keyring
     * @param state       the state record
     */
    public record Snapshot(String device, String epoch, long seq, String ident, long generation,
                           SortedMap<String, Obj> entries, SortedMap<String, Obj> tombstones,
                           SortedMap<String, byte[]> secrets, SortedMap<String, Obj> attachments,
                           List<Slot> slots, List<KeyringKey> keyring, Obj state) {

        public Snapshot {
            entries = new TreeMap<>(entries);
            tombstones = new TreeMap<>(tombstones);
            secrets = new TreeMap<>(secrets);
            attachments = new TreeMap<>(attachments);
            slots = List.copyOf(slots);
            keyring = List.copyOf(keyring);
        }

        Snapshot withRecords(SortedMap<String, Obj> newEntries, SortedMap<String, Obj> newTombstones, Obj newState) {
            return new Snapshot(device, epoch, seq, ident, generation, newEntries, newTombstones, secrets, attachments,
                    slots, keyring, newState);
        }
    }

    /**
     * The sync index (section 7.4): per entry id the vector and bases as of the last merge or
     * publish, with the {@code sync.pub.seq} and manifest generation of that moment.
     */
    public record SyncIndex(long seq, long generation, Map<String, SyncMeta> entries) {
    }

    /** All inputs of one merge. */
    public record MergeInput(byte[] kSync, String localDevice, String now, VaultParams vault, Snapshot live,
                             SyncIndex index, List<Snapshot> peers) {

        public MergeInput {
            peers = List.copyOf(peers);
        }
    }

    /** A snapshot left out of the merge, with the reason of section 5.2. */
    public record Exclusion(String device, long seq, String reason) {
    }

    /** A conflict copy made by the merge. */
    public record Copy(String id, String of, String why) {
    }

    /** A pending slot change (section 10.2). */
    public record PendingSlot(String change, String id, int kind, List<String> from) {
    }

    /** The slot outcome: the live slots (unchanged), the merged {@code removedSlots}, pending changes, a decision. */
    public record SlotOutcome(List<String> live, List<String> removedSlots, List<PendingSlot> pending,
                              String decision) {
    }

    /** A secret of the result: its referring entry and plaintext. */
    public record SecretOut(String entry, byte[] value) {
    }

    /** An attachment of the result: its referring entry and header. */
    public record AttachmentOut(String entry, Obj header) {
    }

    /** The result of a merge or a refusal ({@code refused} not null, everything else empty). */
    public record MergeResult(String refused, List<Exclusion> excluded, SortedMap<String, Obj> entries,
                              SortedMap<String, Obj> tombstones, SortedMap<String, SecretOut> secrets,
                              SortedMap<String, AttachmentOut> attachments, List<Copy> copies,
                              List<KeyringKey> keyring, Obj state, SlotOutcome slots, List<String> notices) {
    }
}
