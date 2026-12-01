package app.hatchlock.vault;

/**
 * A vault with this name exists already, or is the current, not yet created vault
 * (contract reason {@code VAULT_EXISTS}).
 */
public final class VaultExistsException extends IllegalStateException {

    public VaultExistsException(String name) {
        super("A vault named " + name + " exists already");
    }
}
