package app.hatchlock.vault;

/**
 * There is no recovery code waiting to be confirmed (contract reason {@code RECOVERY_CODE_EXPIRED}):
 * none was offered, or the vault was locked since (the idle lock, another vault was opened),
 * which discards it. Ask for a new one; nothing was written.
 */
public final class RecoveryCodeExpiredException extends IllegalStateException {

    public RecoveryCodeExpiredException() {
        super("The recovery code shown is no longer valid (the vault was locked meanwhile). Nothing was saved."
                + " Destroy the sheet you just wrote; it does not open the vault. Start again to get a new code.");
    }
}
