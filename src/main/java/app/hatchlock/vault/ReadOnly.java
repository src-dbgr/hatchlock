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
        /** An older format that only an interactive unlock updates (a script, cron, hatch without a terminal). */
        NOT_INTERACTIVE,
        /** A file under {@code backups/} or {@code .trash/}: copies are never updated or changed. */
        BACKUP_COPY,
        /** The file or its folder cannot be written (a read-only medium or folder). */
        NOT_WRITABLE,
        /** The update of an older format failed (full disk, failed backup or verification); retried next time. */
        UPDATE_FAILED,
        /** A slot of a kind, or with parameters, that only a newer version understands (concept 15.7, rule 2). */
        NEWER_SLOT,
        /**
         * The mandatory recovery code could not be saved (concept 5.4): the code shown was discarded,
         * and the vault stays read-only until it is locked; the next unlock asks for the code again.
         */
        RECOVERY_CODE_NOT_SAVED
    }

    public ReadOnly {
        Objects.requireNonNull(reason, "reason");
        Objects.requireNonNull(message, "message");
    }

    /** Whether the vault still has an older format that a later (interactive) unlock may update. */
    public boolean mayUpdate() {
        return reason == Reason.NOT_INTERACTIVE || reason == Reason.UPDATE_FAILED;
    }
}
