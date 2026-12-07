package app.hatchlock.vault;

/**
 * The operation needs a re-entry with the master (contract reason {@code RE_ENTRY_REQUIRED}): a new
 * recovery code that replaces the current one, or the mandatory recovery code more than
 * {@code SqliteVault.MANDATORY_WITHOUT_REENTRY} after the unlock, or a guarded operation on an entry with the
 * re-prompt flag while no re-entry opened it ({@link VaultService#repromptOpenUntil}). Nothing was done.
 */
public final class ReEntryRequiredException extends IllegalArgumentException {

    public ReEntryRequiredException(String message) {
        super(message);
    }
}
