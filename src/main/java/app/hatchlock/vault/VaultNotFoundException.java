package app.hatchlock.vault;

import java.util.NoSuchElementException;

/**
 * There is no vault with this name in the vault directory (contract reason {@code NO_SUCH_VAULT}).
 */
public final class VaultNotFoundException extends NoSuchElementException {

    public VaultNotFoundException(String name) {
        super("There is no vault named " + name);
    }
}
