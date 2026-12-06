package app.hatchlock.vault;

import java.util.OptionalInt;

/**
 * A typed recovery code cannot be a recovery code: wrong length, a character outside the code's
 * alphabet, or a checksum that does not match (contract reason {@code RECOVERY_CODE_TYPO}). Found
 * before any key derivation; nothing was tried against the vault.
 */
public final class InvalidRecoveryCodeException extends IllegalArgumentException {

    public enum Problem {
        /** Not 55 characters (11 groups of 5). */
        LENGTH,
        /** A character that is not in a recovery code (U, punctuation, ...). */
        CHARACTER,
        /** The checksum does not match: a typo. */
        CHECKSUM
    }

    private final Problem problem;
    private final transient OptionalInt group;

    InvalidRecoveryCodeException(Problem problem, OptionalInt group, String message) {
        super(message);
        this.problem = problem;
        this.group = group;
    }

    public Problem problem() {
        return problem;
    }

    /** The group (1 to 11) that most likely holds the typo; empty if it cannot be told. */
    public OptionalInt group() {
        return group;
    }
}
