package app.hatchlock.vault;

import java.util.List;

/**
 * The groups typed to confirm a new recovery code do not match it (contract reason
 * {@code RECOVERY_CODE_CONFIRMATION}); the message names the group (or both) that differ, by number
 * only. Nothing was written; the code shown stays pending, so the user can look again and retype.
 */
public final class RecoveryConfirmationException extends IllegalArgumentException {

    private final transient List<Integer> wrong;

    /** @param wrong the numbers (1 to 11) of the groups that do not match, ascending, at least one */
    public RecoveryConfirmationException(List<Integer> wrong) {
        super((wrong.size() == 1 ? "Group " + wrong.getFirst() + " does not match"
                : "Groups " + wrong.get(0) + " and " + wrong.get(1) + " do not match")
                + " the recovery code. Check what you wrote down.");
        this.wrong = List.copyOf(wrong);
    }

    /** The numbers of the groups that do not match. */
    public List<Integer> wrongGroups() {
        return wrong;
    }
}
