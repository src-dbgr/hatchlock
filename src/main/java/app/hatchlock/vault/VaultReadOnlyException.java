package app.hatchlock.vault;

/**
 * A writing operation on a vault that is open read-only ({@link ReadOnly}; contract reason
 * {@code VAULT_READ_ONLY}). Nothing was written.
 */
public final class VaultReadOnlyException extends IllegalStateException implements app.hatchlock.message.Coded {

    private final transient ReadOnly readOnly;

    public VaultReadOnlyException(ReadOnly readOnly) {
        super(readOnly.message());
        this.readOnly = readOnly;
    }

    public ReadOnly readOnly() {
        return readOnly;
    }

    @Override
    public app.hatchlock.message.Code code() {
        return app.hatchlock.message.Code.VAULT_READ_ONLY;
    }

    /** Why: {@code readOnly} (the {@link ReadOnly.Reason}) and the values of its message. */
    @Override
    public java.util.Map<String, Object> data() {
        java.util.Map<String, Object> data = new java.util.LinkedHashMap<>(readOnly.data());
        data.put("readOnly", readOnly.reason().name());
        return data;
    }
}
