package app.hatchlock.vault;

import java.time.Instant;
import java.util.List;

/**
 * How this computer syncs the open vault, for the user (concept folder-sync 9.1). How far it is: {@link SyncOverview}.
 *
 * @param folder        the sync folder; null if this computer does not sync the vault, then without devices
 * @param exchange      the name of the vault's folder in it
 * @param label         this computer's name
 * @param devices       the computers that sync the vault, the earliest first, without those that were removed
 * @param vaultCopiedBy what seems to copy the folder of the vault itself to other computers, by its name in
 *                      {@code SyncFolderCheck.CopiedBy}: a reason to warn. Null if nothing was found
 * @param otherKey      whether the folder holds files under other names that seem to be made with another key. Anyone who can
 *                      write the folder can make such a file
 * @param pausing       the files that pause the sync ({@code OTHER_KEY}), as the last sync found them
 * @param brought       what was taken in from other computers since the unlock, the latest first
 */
public record SyncDetails(String folder, String exchange, String label, List<Device> devices, String vaultCopiedBy,
                          boolean otherKey, List<Pausing> pausing, List<Brought> brought) {

    /**
     * A file with a key that this vault never had; it may be gone by now. Anyone who can write the folder can make one.
     *
     * @param id     what {@link SwitchableVault#ignoreSyncFile} takes: for this file as it was found
     * @param file   its name in the folder
     * @param device the computer whose name the file has; null if it has another name
     */
    public record Pausing(String id, String file, String device) {
    }

    /**
     * @param label as the device or another one wrote it
     * @param added when it was set up, by its own clock
     * @param self  whether it is this computer
     * @param heard when it made the latest state that this vault holds of it, by its own clock but never later than it was
     *              merged here. Null if that is not on record, and for this computer
     * @param file  how its file in the folder was when a sync last looked, in this unlock; null if none did, and for this computer
     */
    public record Device(String id, String label, Instant added, boolean self, Instant heard, DeviceFile file) {
    }

    /** What is in the folder under the name of another device. Anyone who can write the folder can put something there. */
    public enum DeviceFile {
        /** Its latest state, and the vault holds it. */
        TAKEN_IN,
        /** It is not downloaded, is being written, or was not looked at yet. */
        WAITING,
        /** Nothing was found. */
        MISSING,
        /** An older state than the one that the vault holds. */
        OLDER,
        /** Damaged, no file of this app, or it cannot be read. */
        UNREADABLE,
        /** A state of another computer. */
        NOT_ITS_OWN,
        /** It seems to be made with another key. */
        OTHER_KEY,
        /** It seems to be made with a key that this vault had before a re-key: that computer has not taken it over yet. */
        FORMER_KEY,
        /** Made by a newer version with a format that this one does not read. */
        NEWER_VERSION,
        /** Taken in, but its number cannot be right. */
        IMPLAUSIBLE,
        /** The vault cannot take it in: it contradicts it, there is no room, or too little memory. */
        REFUSED
    }

    /**
     * What one merge brought from other computers.
     *
     * @param from the computers whose files were merged. Their files hold what others had changed as well, and not each of them
     *             needs to have brought something. Empty if it is not known
     */
    public record Brought(Instant at, List<Source> from, int added, int updated, int removed, int copies, List<String> settings) {
    }

    /** @param label null if nobody knows its name any more */
    public record Source(String id, String label) {
    }

    /**
     * A device that the user of this computer has not seen yet. All of it is what the device or another one wrote.
     *
     * @param label   null if it was removed: then nobody knows its name any more
     * @param added   null as well
     * @param removed when it was marked as removed; null if it was not. Its edits up to then were merged all the same
     */
    public record NewDevice(String id, String label, Instant added, Instant removed) {
    }

    static final SyncDetails OFF = new SyncDetails(null, null, null, List.of(), null, false, List.of(), List.of());

    /** With what the last sync found in the folder and what was brought, whose computers get the names of {@link #devices}. */
    SyncDetails with(SyncCycle.Look look, List<Brought> merges) {
        java.util.Map<String, String> labels = new java.util.HashMap<>();
        devices.forEach(d -> labels.put(d.id(), d.label()));
        return new SyncDetails(folder, exchange, label, devices.stream().map(d -> d.self() ? d
                        : new Device(d.id(), d.label(), d.added(), false, d.heard(), look.files().get(d.id()))).toList(),
                vaultCopiedBy, look.otherKey(), look.pausing(), merges.stream().map(b -> new Brought(b.at(),
                        b.from().stream().map(s -> new Source(s.id(), labels.get(s.id()))).toList(), b.added(), b.updated(),
                        b.removed(), b.copies(), b.settings())).toList());
    }

    SyncDetails copiedBy(SyncFolderCheck.CopiedBy service) {
        return new SyncDetails(folder, exchange, label, devices, service == null ? null : service.name(),
                otherKey, pausing, brought);
    }
}
