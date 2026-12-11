package app.hatchlock.vault;

import java.util.OptionalInt;

/**
 * A typed recovery code cannot be a recovery code: wrong length, a character outside the code's
 * alphabet, or a checksum that does not match (contract reason {@code RECOVERY_CODE_TYPO}). Found
 * before any key derivation; nothing was tried against the vault.
 */
public final class InvalidRecoveryCodeException extends IllegalArgumentException implements app.hatchlock.message.Coded {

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
    private final transient java.util.Map<String, Object> extra;

    InvalidRecoveryCodeException(Problem problem, OptionalInt group, String message) {
        this(problem, group, message, java.util.Map.of());
    }

    /** @param extra further values of the message: {@code length} (LENGTH), {@code letterU} (CHARACTER) */
    InvalidRecoveryCodeException(Problem problem, OptionalInt group, String message, java.util.Map<String, Object> extra) {
        super(message);
        this.problem = problem;
        this.group = group;
        this.extra = java.util.Map.copyOf(extra);
    }

    @Override
    public app.hatchlock.message.Code code() {
        return app.hatchlock.message.Code.RECOVERY_CODE_TYPO;
    }

    /** {@code problem}, {@code group} if the typo can be located (1 to 11), and the {@code extra} values. */
    @Override
    public java.util.Map<String, Object> data() {
        java.util.Map<String, Object> data = new java.util.LinkedHashMap<>(extra);
        data.put("problem", problem.name());
        group.ifPresent(g -> data.put("group", g));
        return data;
    }

    public Problem problem() {
        return problem;
    }

    /** The group (1 to 11) that most likely holds the typo; empty if it cannot be told. */
    public OptionalInt group() {
        return group;
    }
}
