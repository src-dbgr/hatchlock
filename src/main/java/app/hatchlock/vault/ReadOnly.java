package app.hatchlock.vault;

import java.util.Objects;

/**
 * Why a vault is open read-only: it can be read, its passwords shown and copied and exported,
 * but nothing is written to its file (concept 15.3). Every writing operation throws
 * {@link VaultReadOnlyException} with the same message; clients disable writing actions up front.
 *
 * @param reason  the machine-readable reason
 * @param message what the user is told, with the exact cause
 */
public record ReadOnly(Reason reason, String message) {

    public enum Reason {
        /** A file under {@code backups/} or {@code .trash/}: copies are never changed. */
        BACKUP_COPY,
        /** The file or its folder cannot be written (a read-only medium or folder). */
        NOT_WRITABLE,
        /** A slot of a kind, or with parameters, that only a newer version understands (concept 15.7, rule 2). */
        NEWER_SLOT
    }

    public ReadOnly {
        Objects.requireNonNull(reason, "reason");
        Objects.requireNonNull(message, "message");
    }
}
