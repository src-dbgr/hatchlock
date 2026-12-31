package app.hatchlock.vault;

import app.hatchlock.sync.ExchangeFolder;
import app.hatchlock.sync.SyncModel;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.stream.Stream;

/**
 * What became of the snapshots of the other devices (concept folder-sync 3.4 step 3, 3.6 steps 4 to 7).
 * If a call failed after it had merged some files, what those did is part of the next outcome.
 *
 * @param files         one item per file, in the order they were given
 * @param changed       whether the vault was written
 * @param news          whether it now holds anything that the others may lack because of this merge: only then is it a
 *                      reason to publish (3.4 step 4), so that two devices do not answer each other for ever. This merge
 *                      alone: the caller also publishes after a local write, after an edit by a version without sync
 *                      (which only shows as {@code changed}), and if it stopped between a merge and its publish
 * @param added         entries the vault did not have, conflict copies not counted
 * @param updated       entries whose content another device's version replaced
 * @param removed       entries removed because another device had purged them
 * @param copies        the conflict copies made (5.4)
 * @param settings      settings that another device's value replaced
 * @param slots         unlock methods that were added or removed elsewhere, also those that earlier merges brought;
 *                      never taken over without the user (5.8)
 * @param newDevices    ids that joined the registry
 * @param removedHere   whether another device removed this computer from sync
 * @param newId         whether this computer took a new device id, because another device holds edits counted under its
 *                      old one that this vault does not have (3.3). It is to be registered. The {@code OWN…} verdicts
 *                      are then about the old id and must not be acted on: its files are read again, as a peer's
 */
record SnapshotsOutcome(List<File> files, boolean changed, boolean news, int added, int updated, int removed,
                        List<UUID> copies, List<String> settings, SyncModel.SlotOutcome slots, List<String> newDevices,
                        boolean removedHere, boolean newId) {

    SnapshotsOutcome {
        files = List.copyOf(files);
        copies = List.copyOf(copies);
        settings = List.copyOf(settings);
        newDevices = List.copyOf(newDevices);
    }

    /** This outcome and then {@code next}, a merge after it. */
    SnapshotsOutcome and(SnapshotsOutcome next) {
        return new SnapshotsOutcome(next.files, changed || next.changed, news || next.news, added + next.added,
                updated + next.updated, removed + next.removed, joined(copies, next.copies), joined(settings, next.settings),
                next.slots, joined(newDevices, next.newDevices),
                next.removedHere, newId || next.newId);
    }

    /** Whether entries or settings that the user sees are other ones now; news about devices and their edits are not. */
    boolean isVisible() {
        return added + updated + removed > 0 || !copies.isEmpty() || !settings.isEmpty();
    }

    private static <T> List<T> joined(List<T> a, List<T> b) {
        return Stream.concat(a.stream(), b.stream()).distinct().toList();
    }

    SnapshotsOutcome with(File[] all, boolean isRemovedHere) {
        return new SnapshotsOutcome(List.of(all), changed, news, added, updated, removed, copies, settings, slots, newDevices,
                isRemovedHere, newId);
    }

    /** One file. {@code reason}: what is wrong with it, for the log; null if the verdict says it all. */
    record File(ExchangeFolder.Pulled file, Verdict verdict, String reason) {
    }

    /**
     * {@code CONTRADICTS}, {@code NO_ROOM} and {@code NO_MEMORY} depend on the vault and on the other files of the call:
     * such a file is to be read again later, unless a larger number of its device was merged by then. The other verdicts stay as long as the file, this device's id and the key
     * epoch do.
     */
    enum Verdict {
        /** Everything in it is in the vault now. */
        MERGED,
        /** Merged, but its number is implausibly large and was not recorded (6.2). */
        MERGED_IMPLAUSIBLE,
        /** The snapshot that was merged last from its device, or the same snapshot under another name. */
        KNOWN,
        /** Older than the one merged last from its device: ignored. */
        OLDER,
        /** The number of another snapshot of its device, which was merged: ignored. */
        REUSED_NUMBER,
        /** Of a device that was removed from sync: ignored. */
        REMOVED_DEVICE,
        /** This device's last snapshot, or a sync tool's copy of it. */
        OWN,
        /** An older snapshot of this device: it is to be published again. */
        OWN_OLDER,
        /** Under this device's id, but not made by it: publishing stops until the user decides (3.3). */
        OWN_SPLIT,
        /** Under this device's id with an implausibly large number: reported, nothing else. */
        OWN_IMPLAUSIBLE,
        /** The vault was re-keyed since the file was read. */
        OTHER_EPOCH,
        /** Made by a newer version with a format that this one does not read. */
        NEWER_FORMAT,
        /** The tag is right, but the content is not what its header says or not a valid vault. */
        DAMAGED,
        /** Valid in itself, but it holds something under an id that means something else in the vault or in another file. */
        CONTRADICTS,
        /** With it the vault would break a limit of the format: devices, unlock methods, attachments, keys. */
        NO_ROOM,
        /** The app has too little free memory for it until it is started again. */
        NO_MEMORY
    }
}
