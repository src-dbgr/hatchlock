package app.hatchlock.vault;

/**
 * A writing operation on a vault that is open read-only ({@link ReadOnly}; contract reason
 * {@code VAULT_READ_ONLY}). Nothing was written.
 */
public final class VaultReadOnlyException extends IllegalStateException {

    private final transient ReadOnly readOnly;

    public VaultReadOnlyException(ReadOnly readOnly) {
        super(readOnly.message());
        this.readOnly = readOnly;
    }

    public ReadOnly readOnly() {
        return readOnly;
    }
}
