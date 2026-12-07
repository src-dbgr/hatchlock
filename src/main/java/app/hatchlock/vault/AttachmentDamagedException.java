package app.hatchlock.vault;

/**
 * The content of one attachment failed its checks on download (docs/vault-format-7.md, 14.4): a chunk
 * is missing, too long, does not open with its associated data, has the wrong length, or the content
 * does not match the header's {@code digest}. Nothing of it was handed out; the rest of the vault stays
 * usable.
 */
public final class AttachmentDamagedException extends RuntimeException {

    public AttachmentDamagedException(String name, Throwable cause) {
        super("This attachment is damaged: \"" + name + "\" cannot be read, and nothing of it was handed out."
                + " The rest of the vault is not affected.", cause);
    }
}
