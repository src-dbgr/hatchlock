package app.hatchlock.vault;

/**
 * A change of an entry that this version shows but does not change (docs/vault-format-7.md,
 * section 12, rule 3): an entry of a kind this version does not know, one with properties a newer
 * Hatchlock marked as critical ({@code crit}), or, until the app knows them, an entry of another kind
 * than a login. Nothing was written; the rest of the vault stays writable.
 */
public final class EntryReadOnlyException extends IllegalStateException {

    public EntryReadOnlyException(String message) {
        super(message);
    }
}
