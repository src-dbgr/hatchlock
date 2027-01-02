package app.hatchlock.sync;

import app.hatchlock.sync.DeviceCounters.Held;
import app.hatchlock.sync.Sequences.Publish;

import java.util.HexFormat;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * The local sync configuration of one vault, {@code sync/<sha256>.json} (concept folder-sync 3.1, 3.3): this device's
 * id with the counters given out under it and, once the vault syncs through a folder, how. Decides whether the id may
 * still be used, and counts the published snapshots. Pure and immutable; the vault reads and writes the files.
 *
 * @param counters the device id and its counters
 * @param folder   null if this device does not sync the vault through a folder
 */
public record LocalRecord(DeviceCounters counters, FolderSetup folder) {

    private static final Pattern TEXT = Pattern.compile("\\{\"device\":\"([0-9a-f]{8})\",\"counters\":\\{([^{}]*)}"
            + "(?:,\"folder\":(\\{.*}))?,\"check\":\"([0-9a-f]{64})\"}\n", Pattern.DOTALL);

    public String device() {
        return counters.device();
    }

    // ------------------------------------------------------------------ text

    /** The text of the local file, with a checksum: a file damaged in any place is not read. */
    public String toText() {
        String members = counters.members();
        String setup = folder == null ? null : Json.text(folder.toJson());
        return "{\"device\":\"" + device() + "\",\"counters\":{" + members + "}"
                + (setup == null ? "" : ",\"folder\":" + setup)
                + ",\"check\":\"" + check(device(), members, setup) + "\"}\n";
    }

    /** The record of a text {@link #toText} wrote; null for anything else. */
    public static LocalRecord parse(String text) {
        Matcher m = TEXT.matcher(text);
        if (!m.matches() || !check(m.group(1), m.group(2), m.group(3)).equals(m.group(4))) {
            return null;
        }
        DeviceCounters counters = DeviceCounters.of(m.group(1), m.group(2));
        try {
            return counters == null ? null
                    : new LocalRecord(counters, m.group(3) == null ? null : FolderSetup.of(Json.parse(m.group(3))));
        } catch (RuntimeException e) { // a member is missing or of another type
            return null;
        }
    }

    private static String check(String device, String members, String setup) {
        return HexFormat.of().formatHex(SyncHashes.sha256(
                (device + "\0" + members + (setup == null ? "" : "\0" + setup)).getBytes(UTF_8)));
    }

    // ------------------------------------------------------------------ the device id

    /** Whether the setup, if there is one, belongs to this vault and not to another one that had its place. */
    private boolean belongsTo(LiveState live) {
        return folder == null || live.syncId() != null && folder.vault().equals(FolderSetup.mark(live.syncId()));
    }

    /**
     * Whether this device may go on under its id: the vault holds exactly the counters given out under it and, with
     * folder sync, is the vault that was set up and has not gone back behind what this device wrote and published.
     *
     * @param high the high-water file; null if it is missing or damaged. Counts only with folder sync
     */
    public boolean agreesWith(HighWater high, Iterable<Held> vault, LiveState live) {
        return counters.agreeWith(vault) && belongsTo(live) && (folder == null
                || high != null && high.allows(device(), live) && !isBehind(high)
                && (!device().equals(live.publisher()) || folder.lastSequence(live.epoch()) <= live.sequence()));
    }

    /**
     * Whether this record is an old one that came back. The vault alone may agree with it: another computer's file,
     * with a larger generation, that lacks the same edits.
     */
    private boolean isBehind(HighWater high) {
        return counters.total() < high.given() || folder.lastSequence(high.epoch()) < high.sequence();
    }

    /** With a new id that has counted and published nothing; without the setup if that is another vault's. */
    public LocalRecord renewed(String device, LiveState live) {
        return new LocalRecord(DeviceCounters.none(device),
                folder == null || !belongsTo(live) ? null : folder.renewed(device(), live));
    }

    public LocalRecord with(DeviceCounters next) {
        return next == counters ? this : new LocalRecord(next, folder);
    }

    // ------------------------------------------------------------------ folder sync

    /** The master slot that another device set and that the unlock may try; null for none. */
    public WaitingMaster waiting() {
        return folder == null ? null : folder.waiting();
    }

    /** With this master slot waiting, or none; only with folder sync. */
    public LocalRecord waitingFor(WaitingMaster master) {
        return new LocalRecord(counters, folder.waitingFor(master));
    }

    /** With exactly these devices known to the user; only with folder sync. */
    public LocalRecord knowing(List<String> devices) {
        return new LocalRecord(counters, folder.knowing(devices));
    }

    /** With these as the latest merged snapshots of the other devices; only with folder sync. */
    public LocalRecord hearing(java.util.SortedMap<String, FolderSetup.Heard> devices) {
        return new LocalRecord(counters, folder.hearing(devices));
    }

    /** Without this file of an unknown epoch, its content ignored if that is known (SHA-256); only with folder sync. */
    public LocalRecord ignoring(Stranger file, String sha256) {
        return new LocalRecord(counters, folder.ignoring(file, sha256));
    }

    /** With a file of an unknown epoch that pauses the sync; only with folder sync. */
    public LocalRecord pausedBy(Stranger file, java.util.Set<String> computers, List<String> chain) {
        return new LocalRecord(counters, folder.pausedBy(file, computers, chain));
    }

    /** With these epochs given up by the user, whose files pause nothing from now on; only with folder sync. */
    public LocalRecord givingUp(List<String> epochs) {
        return new LocalRecord(counters, folder.givingUp(epochs));
    }

    /** With this as what is known of the former master slots, sealed, in hex, for one key each; only with folder sync. */
    public LocalRecord remembering(List<String> sealed) {
        return new LocalRecord(counters, folder.remembering(sealed));
    }

    /** Whether this device syncs this vault through a folder; not if the setup was made for another sync id. */
    public boolean syncs(LiveState live) {
        return folder != null && belongsTo(live);
    }

    /**
     * Whether everything published under this device's id is certainly in the vault: it still holds the publisher block of
     * the last snapshot, or there was none. The counters alone do not say so, since a new entry has none.
     */
    public boolean holdsLastPublish(LiveState live) {
        return syncs(live) && (folder.publishes().isEmpty() || folder.epoch().equals(live.epoch())
                && live.sequenceOf(device()) == folder.lastSequence(live.epoch()));
    }

    /**
     * With folder sync turned on for a vault that has a sync id, always under a new device id: the old one may have
     * published before, which a record without a setup does not know.
     */
    public LocalRecord syncingThrough(String device, String syncFolder, String exchange, String label, LiveState live) {
        FolderSetup setup = new FolderSetup(FolderSetup.mark(live.syncId()), syncFolder, exchange, label, live.epoch(),
                folder == null || !belongsTo(live) ? List.of() : folder.publishes(),
                folder == null || !belongsTo(live) ? List.of() : folder.retire(),
                folder == null || !belongsTo(live) ? null : folder.waiting(),
                folder == null || !belongsTo(live) ? List.of() : folder.known(),
                folder == null || !belongsTo(live) ? java.util.Collections.emptySortedMap() : folder.heard(),
                folder == null || !belongsTo(live) ? List.of() : folder.ignored(), List.of(),
                folder == null || !belongsTo(live) ? List.of() : folder.givenUp(),
                folder == null || !belongsTo(live) ? List.of() : folder.former());
        return new LocalRecord(DeviceCounters.none(device), setup.renewed(device(), live));
    }

    /** What an authenticated file under this device's id is, by its own publishes in the current epoch (docs/sync-1.md 11.2). */
    public Sequences.OwnVerdict classifyOwn(LiveState live, long sequence, String ident) {
        return Sequences.classifyOwn(folder.lastSequence(live.epoch()),
                folder.epoch().equals(live.epoch()) ? folder.publishes() : List.of(), sequence, ident);
    }

    /** The number of the next snapshot: above every one that the vault, this record or the high-water file knows. */
    public long nextSequence(HighWater high, LiveState live) {
        long last = Math.max(live.sequenceOf(device()), folder.lastSequence(live.epoch()));
        if (high != null && high.epoch().equals(live.epoch())) {
            last = Math.max(last, high.sequence());
        }
        if (last >= Json.MAX_INTEGER) {
            throw new IllegalStateException("No sequence number is left in this epoch");
        }
        return last + 1;
    }

    /**
     * With the snapshot that is about to appear in the folder, under the number that the vault now holds.
     *
     * @param ident SHA-256 of its manifest record, 64 hex digits
     */
    public LocalRecord published(LiveState live, String ident) {
        long sequence = live.sequenceOf(device());
        if (sequence <= folder.lastSequence(live.epoch())) {
            throw new IllegalStateException("The vault holds no new sequence number of this device");
        }
        return new LocalRecord(counters, folder.published(live.epoch(), new Publish(sequence, ident)));
    }
}
