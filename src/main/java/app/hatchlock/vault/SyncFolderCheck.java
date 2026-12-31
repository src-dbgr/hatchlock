package app.hatchlock.vault;

import app.hatchlock.sync.ExchangeFolder;
import app.hatchlock.sync.SyncSetupException;
import app.hatchlock.sync.SyncSetupException.Problem;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Locale;
import java.util.Set;

import static java.nio.charset.StandardCharsets.ISO_8859_1;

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

    /** What seems to copy a folder to other computers, or to hold it for several. */
    enum CopiedBy {
        ICLOUD,
        DROPBOX,
        ONEDRIVE,
        SYNCTHING,
        /** Another service that macOS shows under {@code ~/Library/CloudStorage}. */
        CLOUD_STORAGE,
        /** A network share. */
        NETWORK
    }

    /** The file systems of a network, as the system names them. On Windows a mapped drive cannot be told from a disk. */
    private static final Set<String> NETWORK_TYPES = Set.of("nfs", "nfs4", "cifs", "smb", "smb2", "smb3", "smbfs", "afpfs",
            "webdav", "davfs", "fuse.davfs2", "fuse.sshfs", "fuse.rclone", "fuse.gvfsd-fuse", "afs", "ceph", "fuse.glusterfs",
            "autofs"); // mounted on demand, so listed before the share itself
    /** Far above what the {@code desktop.ini} of a service has. */
    private static final int MAX_DESKTOP_INI = 64 * 1024;

    /**
     * Whether the folder of a live vault looks synced already, by the traces that the services leave in it or in a folder
     * above it. Two computers would then write one file, or a service would replace it while it is open: a reason to warn
     * the user, not to refuse, since each trace can be a leftover. What cannot be read is no trace.
     *
     * @return null if nothing was found
     */
    static CopiedBy copiedBy(Path vault) {
        Path folder;
        try {
            folder = vault.toAbsolutePath().toRealPath().getParent();
        } catch (IOException | SecurityException e) {
            return null;
        }
        for (Path p = folder; p != null; p = p.getParent()) {
            CopiedBy found = traceIn(p);
            if (found != null) {
                return found;
            }
        }
        return folder != null && isOnNetwork(folder) ? CopiedBy.NETWORK : null;
    }

    private static CopiedBy traceIn(Path folder) {
        if (folder.endsWith(Path.of("Library", "Mobile Documents"))) {
            return CopiedBy.ICLOUD;
        }
        Path above = folder.getParent();
        if (above != null && (folder.endsWith("Documents") || folder.endsWith("Desktop"))
                && isSame(folder, above.resolve("Library/Mobile Documents/com~apple~CloudDocs").resolve(folder.getFileName()))) {
            return CopiedBy.ICLOUD; // "Desktop & Documents Folders": they stay in the home folder, and iCloud links to them
        }
        if (above != null && above.endsWith(Path.of("Library", "CloudStorage"))) {
            String name = folder.getFileName().toString(); // the service and the account
            return name.startsWith("OneDrive") ? CopiedBy.ONEDRIVE : name.startsWith("Dropbox") ? CopiedBy.DROPBOX
                    : CopiedBy.CLOUD_STORAGE;
        }
        if (Files.exists(folder.resolve(".stfolder"))) {
            return CopiedBy.SYNCTHING;
        }
        // a folder ".dropbox" in the home folder holds the settings of the app, and marks nothing
        if (Files.isRegularFile(folder.resolve(".dropbox")) || Files.isDirectory(folder.resolve(".dropbox.cache"))) {
            return CopiedBy.DROPBOX;
        }
        return isOneDrive(folder.resolve("desktop.ini")) ? CopiedBy.ONEDRIVE : null;
    }

    private static boolean isSame(Path folder, Path other) {
        try {
            return Files.isSameFile(folder, other);
        } catch (IOException | SecurityException e) { // mostly: there is no other
            return false;
        }
    }

    /** OneDrive gives its folder its own icon; Windows has such a file, for other icons, in many folders. */
    private static boolean isOneDrive(Path desktopIni) {
        if (!Files.isRegularFile(desktopIni)) {
            return false;
        }
        try (InputStream in = Files.newInputStream(desktopIni)) {
            // UTF-16 or a code page: without the zero bytes both read the same here
            return new String(in.readNBytes(MAX_DESKTOP_INI), ISO_8859_1).replace("\0", "").toLowerCase(Locale.ROOT)
                    .contains("onedrive");
        } catch (IOException | SecurityException e) {
            return false;
        }
    }

    private static boolean isOnNetwork(Path folder) {
        if (folder.getRoot() != null && folder.getRoot().toString().startsWith("\\\\")) { // a Windows share by its name
            return true;
        }
        try {
            return isNetworkType(Files.getFileStore(folder).type());
        } catch (IOException | SecurityException e) {
            return false;
        }
    }

    static boolean isNetworkType(String type) {
        return NETWORK_TYPES.contains(type.toLowerCase(Locale.ROOT));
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
