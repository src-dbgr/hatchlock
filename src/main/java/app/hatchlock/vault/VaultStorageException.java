package app.hatchlock.vault;

/**
 * The vault database could not be read or written (I/O or SQL error, unsupported schema).
 */
public class VaultStorageException extends RuntimeException {

    public VaultStorageException(String message) {
        super(message);
    }

    public VaultStorageException(String message, Throwable cause) {
        super(message, cause);
    }
}
