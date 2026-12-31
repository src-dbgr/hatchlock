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
        LEAVING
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
