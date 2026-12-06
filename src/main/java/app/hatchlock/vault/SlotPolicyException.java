package app.hatchlock.vault;

/**
 * A change would leave the vault with a slot set that the invariant does not allow
 * ({@link SlotPolicy}; contract reason {@code SLOT_POLICY}). Nothing was written.
 */
public final class SlotPolicyException extends IllegalStateException {

    public SlotPolicyException(String message) {
        super(message);
    }
}
