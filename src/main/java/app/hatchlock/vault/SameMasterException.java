package app.hatchlock.vault;

/**
 * The new master passphrase is the same as the current one (contract reason {@code SAME_MASTER}).
 * Refused before any Argon2id run, so nothing changes.
 */
public final class SameMasterException extends IllegalArgumentException {

    public SameMasterException() {
        super("The new master passphrase is the same as the current one.");
    }

    /** With its own message (a re-key, which always needs a new master passphrase). */
    public SameMasterException(String message) {
        super(message);
    }
}
