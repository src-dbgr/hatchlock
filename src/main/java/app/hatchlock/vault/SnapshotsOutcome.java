package app.hatchlock.vault;

import app.hatchlock.sync.ExchangeFolder;
import app.hatchlock.sync.SyncModel;

import java.util.List;
import java.util.UUID;

/**
 * What became of the snapshots of the other devices (concept folder-sync 3.4 step 3, 3.6 steps 4 to 7).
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
 * @param slots         unlock methods that were added or removed elsewhere; never taken over without the user (5.8)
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

    /** One file. {@code reason}: for {@code DAMAGED} and {@code NO_ROOM} what is wrong, for the log; else null. */
    record File(ExchangeFolder.Pulled file, Verdict verdict, String reason) {
    }

    enum Verdict {
        /** Everything in it is in the vault now. */
        MERGED,
        /** Merged, but its number is implausibly large and was not recorded (6.2). */
        MERGED_IMPLAUSIBLE,
        /** The snapshot that was merged last from its device, or the same snapshot under another name. */
        KNOWN,
        /** Older than the one merged last from its device: ignored. */
        OLDER,
        /**
         * The number of another snapshot of its device: ignored. Not for good if that one was chosen in the same call and
         * then left out itself ({@code DAMAGED}, {@code NO_ROOM}): this file is then to be read again.
         */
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
        /** With it the vault would have more devices or unlock methods than it can hold. */
        NO_ROOM
    }
}
