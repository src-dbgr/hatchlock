package app.hatchlock.vault;

/**
 * The vault has no recovery code that could start the recover flow (contract reason
 * {@code NO_RECOVERY_CODE}): a vault of an older format, or one whose mandatory recovery code was
 * not created yet.
 */
public final class NoRecoveryCodeException extends IllegalStateException {

    public NoRecoveryCodeException() {
        super("This vault has no recovery code yet, so it cannot be recovered with one. Open it with the master"
                + " passphrase; Hatchlock then asks you to create the recovery code.");
    }
}
