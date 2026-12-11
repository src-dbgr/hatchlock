package app.hatchlock.vault;

import app.hatchlock.message.Code;
import app.hatchlock.message.RefusedException;

import java.util.Map;

/**
 * A change would leave the vault with a slot set that the invariant does not allow
 * ({@link SlotPolicy}; contract reason {@code SLOT_POLICY}). Nothing was written.
 */
public final class SlotPolicyException extends RefusedException {

    /** @param problem for the web app: {@code unknownSlot}, {@code tooMany}, {@code noRecovery} or {@code noMaster} */
    public SlotPolicyException(String problem, String message) {
        super(Code.SLOT_POLICY, message, Map.of("problem", problem));
    }
}
