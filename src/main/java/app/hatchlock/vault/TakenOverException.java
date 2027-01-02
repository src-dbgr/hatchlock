package app.hatchlock.vault;

/**
 * The vault was taken over from another computer's re-key ({@link SyncCatchUp#take}), but this computer could not go on with it: it is locked, and
 * opens with the new master passphrase. Never "nothing changed".
 */
public final class TakenOverException extends VaultStorageException {

    @java.io.Serial
    private static final long serialVersionUID = 1L;

    public TakenOverException(String message, Throwable cause) {
        super(message, cause);
    }
}
