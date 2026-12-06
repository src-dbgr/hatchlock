package app.hatchlock.vault;

import java.util.Objects;

/**
 * How the user confirmed that they have the recovery code just offered ({@link RecoveryCodeOffer}):
 * by typing two of its groups, or (only for {@code hatch init --print-recovery-code} without a
 * terminal) not at all, because the code was printed for a script. The caller keeps ownership
 * of the typed characters and wipes them.
 */
public sealed interface RecoveryConfirmation {

    /** The groups the offer named ({@link RecoveryCodeOffer#firstGroup()}, {@link RecoveryCodeOffer#secondGroup()}), as typed. */
    record Groups(char[] first, char[] second) implements RecoveryConfirmation {
        public Groups {
            Objects.requireNonNull(first, "first");
            Objects.requireNonNull(second, "second");
        }
    }

    /**
     * Not confirmed: the code was printed to standard output of a run without a terminal, on the
     * explicit request of the user. Accepted only when a new vault is created.
     */
    record Printed() implements RecoveryConfirmation {
    }
}
