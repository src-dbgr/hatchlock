package app.hatchlock.vault;

import app.hatchlock.sync.ExchangeFolder;
import app.hatchlock.sync.SyncSetupException;
import app.hatchlock.sync.SyncSetupException.Problem;

import java.io.IOException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;

/**
 * What must hold for the folder a vault is to sync through (concept folder-sync 3.1): neither the live vault nor this
 * computer's local sync files may lie where a sync service copies them, and the exchange folder is a real folder.
 */
final class SyncFolderCheck {

    private SyncFolderCheck() {
    }

    /** The real path of the chosen sync folder, in which neither the vault nor {@code local} lies. */
    static Path requireSyncFolder(Path chosen, Path vault, Path local) {
        try {
            Path folder = chosen.toRealPath();
            if (!Files.isDirectory(folder)) {
                throw new SyncSetupException(Problem.FOLDER, folder + " is not a folder");
            }
            requireOutside(folder, vault);
            requireOutside(folder, local);
            requireOutside(local, folder); // what lies there is deleted by the sync itself
            return folder;
        } catch (IOException | SecurityException e) {
            throw new SyncSetupException(Problem.FOLDER, "Cannot use the folder " + chosen + ": " + e.getMessage(), e);
        }
    }

    /**
     * Refuses a file or folder that is {@code folder} or lies in it, by where its name is and by where a link leads. The
     * folders above it are compared one by one with what the system calls the same file: one folder can have two real paths (a bind
     * mount, a firmlink of macOS).
     */
    static void requireOutside(Path folder, Path file) throws IOException {
        Path name = file.toAbsolutePath();
        Path above = name.getParent(); // null for a drive or a share, which is no link
        for (Path start : new Path[] {name.toRealPath(), above == null ? null : above.toRealPath()}) {
            for (Path p = start; p != null; p = p.getParent()) {
                if (Files.isSameFile(p, folder)) {
                    throw new SyncSetupException(Problem.VAULT_IN_FOLDER, "The vault or its local sync files and "
                            + folder + " must not lie in one another: choose another folder, or move the vault");
                }
            }
        }
    }

    /**
     * Makes the exchange folder in {@code folder}, or takes the one that is there.
     *
     * @param mayHoldSnapshots whether snapshots in it can be those of this vault's own devices
     */
    static void requireExchange(Path folder, String name, Path vault, Path local, boolean mayHoldSnapshots) {
        Path exchange = folder.resolve(name);
        try {
            try {
                create(exchange);
            } catch (FileAlreadyExistsException e) {
                // the open below tells whether it is a folder
            }
            try (ExchangeFolder open = ExchangeFolder.open(exchange)) { // follows no link
                requireOutside(exchange, vault); // it may be a mount point
                requireOutside(exchange, local);
                if (!mayHoldSnapshots && open.mayHoldSnapshots()) {
                    throw new SyncSetupException(Problem.EXCHANGE_TAKEN, exchange + " already holds a synced vault");
                }
            }
        } catch (IOException | SecurityException e) {
            throw new SyncSetupException(Problem.EXCHANGE, "Cannot use the folder " + exchange + ": " + e.getMessage(), e);
        }
    }

    private static void create(Path folder) throws IOException {
        try {
            Files.createDirectory(folder,
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        } catch (UnsupportedOperationException e) {
            Files.createDirectory(folder);
        }
    }
}
