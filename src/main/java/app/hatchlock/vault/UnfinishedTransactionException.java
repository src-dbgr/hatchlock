package app.hatchlock.vault;

/**
 * A vault file cannot be renamed or moved to the trash because a transaction on it was
 * interrupted (a hot {@code -journal} file lies next to it). SQLite rolls it back the next time
 * the vault is opened; moving the database without its journal would lose that rollback.
 * Contract reason {@code UNFINISHED_TRANSACTION}.
 */
public final class UnfinishedTransactionException extends VaultStorageException implements app.hatchlock.message.Coded {

    private final String name;


    public UnfinishedTransactionException(String name) {
        super("The vault \"" + name + "\" has an unfinished transaction (it was interrupted, e.g. by a crash). "
                + "Open and unlock it once so that it is completed, then try again.");
        this.name = name;
    }

    @Override
    public app.hatchlock.message.Code code() {
        return app.hatchlock.message.Code.UNFINISHED_TRANSACTION;
    }

    @Override
    public java.util.Map<String, Object> data() {
        return java.util.Map.of("name", name);
    }
}
