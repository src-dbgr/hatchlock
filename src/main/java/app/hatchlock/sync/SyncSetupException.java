package app.hatchlock.sync;

/** Folder sync cannot be set up, or this device not registered, for a reason that the user can act on. Nothing was saved. */
public final class SyncSetupException extends RuntimeException {

    @java.io.Serial
    private static final long serialVersionUID = 1L;

    public enum Problem {
        /** The name for this computer is empty or too long. */
        LABEL,
        /** The sync folder is missing, no folder, or cannot be read. */
        FOLDER,
        /** The folder does not answer: a share that is gone, for example. An empty exchange folder may appear in it later. */
        NO_ANSWER,
        /** Several folders are still being looked at: try again, or start the app again if that lasts. */
        BUSY,
        /** The vault or this computer's local sync files lie in the folder that is to be synced. */
        VAULT_IN_FOLDER,
        /** The exchange folder cannot be made or used: a link or a file has its name. */
        EXCHANGE,
        /** The exchange folder holds snapshots, of another vault or of this one from another computer: join instead. */
        EXCHANGE_TAKEN,
        /** The registry holds as many devices, removed ones included, as it can. */
        REGISTRY_FULL,
        /** The vault's state record has no room for the registry. */
        NO_ROOM,
        /** The vault's sync state is damaged. */
        DAMAGED_STATE,
        /** This computer was removed from sync on another device. */
        REMOVED,
        /** The user began to stop the sync on this computer, and that is not finished. */
        LEAVING,
        /** The folder to join holds no snapshot. */
        NO_SNAPSHOT,
        /** The snapshots in the folder to join are not downloaded yet, or are just being written. */
        NOT_DOWNLOADED,
        /** The passphrase opens a snapshot, but its content is damaged or was changed. */
        DAMAGED_SNAPSHOT,
        /**
         * No file was tried: they ask for more memory than vaults of this app need, or there are too many. The user has to name
         * the file.
         */
        NAME_A_FILE,
        /**
         * The passphrase opened none of the files that were tried, and others were not: there are more than are tried at
         * once, or they are not downloaded yet. So the passphrase is wrong, or the user has to wait or to name the file.
         */
        NOT_ALL_TRIED
    }

    private final Problem problem;

    public SyncSetupException(Problem problem, String message) {
        this(problem, message, null);
    }

    public SyncSetupException(Problem problem, String message, Throwable cause) {
        super(message, cause);
        this.problem = problem;
    }

    public Problem problem() {
        return problem;
    }
}
