package app.hatchlock.vault;

import app.hatchlock.message.Code;
import app.hatchlock.message.RefusedException;

import java.util.Map;

/**
 * A change of an entry that this version shows but does not change (docs/vault-format-7.md,
 * section 12, rule 3): an entry of a kind this version does not know, one with properties a newer
 * Hatchlock marked as critical ({@code crit}), or, until the app knows them, an entry of another kind
 * than a login. Nothing was written; the rest of the vault stays writable.
 */
public final class EntryReadOnlyException extends RefusedException {

    public EntryReadOnlyException(Code code, String message, Map<String, Object> data) {
        super(code, message, data);
    }
}
