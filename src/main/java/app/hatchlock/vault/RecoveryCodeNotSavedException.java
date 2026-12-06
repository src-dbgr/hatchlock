package app.hatchlock.vault;

/**
 * Committing a new recovery code failed (a full disk, a medium that became read-only): the code
 * that was shown was never stored and is discarded, so it opens nothing (contract reason
 * {@code RECOVERY_CODE_NOT_SAVED}). After the mandatory step (concept 5.4) the vault is then open
 * read-only for this session; after a regeneration the previous code stays valid.
 */
public final class RecoveryCodeNotSavedException extends VaultStorageException {

    public RecoveryCodeNotSavedException(String message, Throwable cause) {
        super(message, cause);
    }
}
