package app.hatchlock.vault;

/**
 * Key file protection cannot be removed because the vault has no key file
 * (contract reason {@code NO_KEY_FILE}).
 */
public final class NoKeyFileException extends IllegalStateException {

    public NoKeyFileException() {
        super("The vault has no key file");
    }
}
