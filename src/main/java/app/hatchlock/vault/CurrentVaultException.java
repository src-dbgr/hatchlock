package app.hatchlock.vault;

/**
 * The operation is not allowed for the vault that is currently open, e.g. deleting it
 * (contract reason {@code CURRENT_VAULT}).
 */
public final class CurrentVaultException extends IllegalStateException {

    public CurrentVaultException(String name) {
        super("The open vault " + name + " cannot be deleted; switch to another vault first");
    }
}
