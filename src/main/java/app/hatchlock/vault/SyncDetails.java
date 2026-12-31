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
 */
public record SyncDetails(String folder, String exchange, String label, List<Device> devices, String vaultCopiedBy) {

    /**
     * @param label as the device or another one wrote it
     * @param added when it was set up, by its own clock
     * @param self  whether it is this computer
     */
    public record Device(String id, String label, Instant added, boolean self) {
    }

    static final SyncDetails OFF = new SyncDetails(null, null, null, List.of(), null);

    SyncDetails copiedBy(SyncFolderCheck.CopiedBy service) {
        return new SyncDetails(folder, exchange, label, devices, service == null ? null : service.name());
    }
}
