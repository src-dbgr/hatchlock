package app.hatchlock.vault;

/**
 * The vault has no recovery code that could start the recover flow (contract reason
 * {@code NO_RECOVERY_CODE}). Every vault gets one when it is created; a file without one was not
 * written by this version.
 */
public final class NoRecoveryCodeException extends IllegalStateException {

    public NoRecoveryCodeException() {
        super("This vault has no recovery code, so it cannot be recovered with one. Open it with the master"
                + " passphrase and create a recovery code under Security.");
    }
}
