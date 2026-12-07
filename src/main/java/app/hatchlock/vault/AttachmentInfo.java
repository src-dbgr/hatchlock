package app.hatchlock.vault;

import java.time.Instant;
import java.util.UUID;

/**
 * What clients see of an attachment (docs/vault-format-7.md, 14.2): the data of its header, never
 * its content and never its digest. The content is read with {@link VaultService#attachment}.
 *
 * @param name    the stored name; {@link #suggestedFileName()} is the one to offer when saving
 * @param size    the number of bytes of the file
 * @param created when the attachment was added
 */
public record AttachmentInfo(UUID id, String name, long size, Instant created) {

    static AttachmentInfo of(String id, AttachmentHeader header) {
        return new AttachmentInfo(UUID.fromString(id), header.name(), header.size(), header.created());
    }

    /**
     * The name to offer for saving (14.2): every control character and every character of category Cf
     * replaced by {@code _}, so that a name from a writer with an older Unicode version cannot carry a
     * bidirectional override into a file name.
     */
    public String suggestedFileName() {
        return AttachmentHeader.saveName(name);
    }
}
