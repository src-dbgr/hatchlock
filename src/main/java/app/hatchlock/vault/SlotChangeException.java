package app.hatchlock.vault;

/** A change of an unlock method on another device cannot be taken over, or rejected, as asked. Nothing was changed. */
final class SlotChangeException extends RuntimeException {

    @java.io.Serial
    private static final long serialVersionUID = 1L;

    enum Problem {
        /** It does not wait any more: taken over, removed or replaced meanwhile. */
        GONE,
        /** {@link HeldSlotChange#possible} is false, or {@link HeldSlotChange#conflict} for keeping one's own. */
        NOT_POSSIBLE,
        /** The vault has no room to record one more removed unlock method; a re-key empties the list. */
        REMOVED_FULL
    }

    private final Problem problem;

    SlotChangeException(Problem problem, String message, Throwable cause) {
        super(message, cause);
        this.problem = problem;
    }

    SlotChangeException(Problem problem, String message) {
        this(problem, message, null);
    }

    Problem problem() {
        return problem;
    }
}
