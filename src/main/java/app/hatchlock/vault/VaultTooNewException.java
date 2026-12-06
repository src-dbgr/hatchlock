package app.hatchlock.vault;

/**
 * The vault file has a format (schema version) newer than this build can read: it was created
 * or updated by a newer Hatchlock. Nothing was written to the file. A vault in this state is
 * {@link VaultService.State#TOO_NEW}; this exception is thrown by operations that need to read
 * or write the vault anyway. It is a {@link VaultStorageException}, so every caller that refuses
 * storage failures refuses this one as well.
 */
public final class VaultTooNewException extends VaultStorageException {

    private final int format;

    public VaultTooNewException(int format) {
        super(VaultFormat.tooNewMessage(format));
        this.format = format;
    }

    /** The format (schema version) of the file. */
    public int format() {
        return format;
    }
}
