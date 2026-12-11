package app.hatchlock.vault;

import app.hatchlock.message.Code;
import app.hatchlock.message.InvalidInputException;

import java.util.Map;

/**
 * The operation needs a re-entry with the master (contract reason {@code RE_ENTRY_REQUIRED}): a new
 * recovery code that replaces the current one, or a guarded operation on an entry with the
 * re-prompt flag while no re-entry opened it ({@link VaultService#repromptOpenUntil}). Nothing was done.
 */
public final class ReEntryRequiredException extends InvalidInputException {

    /**
     * @param data {@code purpose}: {@code recoveryCode}, {@code reprompt} or {@code browser}; for an entry its
     *             {@code title}
     */
    public ReEntryRequiredException(String message, Map<String, Object> data) {
        super(Code.RE_ENTRY_REQUIRED, message, data);
    }
}
