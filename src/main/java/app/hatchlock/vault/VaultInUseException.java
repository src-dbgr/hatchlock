package app.hatchlock.vault;

/**
 * The vault is open in another instance of the program, web app or command line
 * (contract reason {@code VAULT_IN_USE}). See {@link VaultLock}.
 */
public final class VaultInUseException extends IllegalStateException {

    public VaultInUseException() {
        super("The vault is already open in another instance (web app or command line). Quit it first.");
    }
}
