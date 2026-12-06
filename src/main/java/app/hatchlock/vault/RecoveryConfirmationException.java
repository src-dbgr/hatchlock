package app.hatchlock.vault;

/**
 * The two groups typed to confirm a new recovery code do not match it (contract reason
 * {@code RECOVERY_CODE_CONFIRMATION}). Nothing was written; the code shown stays pending, so
 * the user can look again and retype.
 */
public final class RecoveryConfirmationException extends IllegalArgumentException {

    public RecoveryConfirmationException(int first, int second) {
        super("The groups you typed do not match groups " + first + " and " + second + " of the recovery code."
                + " Check what you wrote down.");
    }
}
