package app.hatchlock.vault;

/**
 * A vault file cannot be renamed or moved to the trash because a transaction on it was
 * interrupted (a hot {@code -journal} file lies next to it). SQLite rolls it back the next time
 * the vault is opened; moving the database without its journal would lose that rollback.
 * Contract reason {@code UNFINISHED_TRANSACTION}.
 */
public final class UnfinishedTransactionException extends VaultStorageException {

    public UnfinishedTransactionException(String name) {
        super("The vault \"" + name + "\" has an unfinished transaction (it was interrupted, e.g. by a crash). "
                + "Open and unlock it once so that it is completed, then try again.");
    }
}
