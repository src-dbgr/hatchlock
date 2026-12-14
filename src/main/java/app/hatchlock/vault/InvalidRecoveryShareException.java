package app.hatchlock.vault;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.OptionalInt;

/**
 * A typed recovery share cannot be a share (docs/vault-format-7.md, 4.4.2, reading rules): wrong
 * length, a character outside the alphabet, a checksum that does not match, or a header that
 * Hatchlock never writes. Found before anything is combined and before any key derivation.
 * <p>
 * The message and {@link #data()} hold only the problem, the group and lengths: never a character
 * of the share itself.
 */
public final class InvalidRecoveryShareException extends IllegalArgumentException {

    public enum Problem {
        /** Not 65 characters (13 groups of 5); also a recovery code typed where a share belongs. */
        LENGTH,
        /** A character that is not in a share (U, punctuation, a no-break space, ...). */
        CHARACTER,
        /** The checksum does not match: a typo. */
        CHECKSUM,
        /** The checksum matches, but the threshold is not 2 to 16. */
        THRESHOLD,
        /** The checksum matches, but the index is not 1 to 16 (index 0 would be the secret). */
        INDEX
    }

    private final Problem problem;
    private final transient OptionalInt group;
    private final transient Map<String, Object> extra;

    InvalidRecoveryShareException(Problem problem, OptionalInt group, String message, Map<String, Object> extra) {
        super(message);
        this.problem = problem;
        this.group = group;
        this.extra = Map.copyOf(extra);
    }

    /**
     * {@code problem}, {@code group} if known (1 to 13), and further values: {@code length}
     * (characters read) and {@code recoveryCode} (it looks like a recovery code) for LENGTH,
     * {@code letterU} for CHARACTER.
     */
    public Map<String, Object> data() {
        Map<String, Object> data = new LinkedHashMap<>(extra);
        data.put("problem", problem.name());
        group.ifPresent(g -> data.put("group", g));
        return data;
    }

    public Problem problem() {
        return problem;
    }

    /** The group (1 to 13) that holds the problem; empty if it cannot be told. */
    public OptionalInt group() {
        return group;
    }
}
