package app.hatchlock.vault;

/**
 * The database content fails verification although the master passphrase is right:
 * a record was modified, swapped between entries, truncated or is otherwise malformed.
 * The vault refuses to work with such data instead of silently skipping it.
 */
public class VaultCorruptedException extends VaultStorageException {

    public VaultCorruptedException(String message) {
        super(message);
    }

    public VaultCorruptedException(String message, Throwable cause) {
        super(message, cause);
    }
}
