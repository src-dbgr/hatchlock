package app.hatchlock.vault;

import java.util.Arrays;

/**
 * A new recovery code to show, not stored yet (concept 3.3): the vault keeps it until it is
 * committed with the two groups the user typed ({@link RecoveryConfirmation}), replaced by the
 * next offer, or discarded when the vault is locked. Until the commit, the previous code (if any)
 * stays valid.
 *
 * @param text        the canonical text ({@code spmr1:XXXXX-…}); the caller shows it and wipes it ({@link #close})
 * @param firstGroup  the first group (1 to 11) the user types to confirm
 * @param secondGroup the second group, greater than the first
 * @param sequence    the number of this code (1 for the first code of a vault); printed on the sheet
 */
public record RecoveryCodeOffer(char[] text, int firstGroup, int secondGroup, long sequence) implements AutoCloseable {

    /** Wipes the text. */
    @Override
    public void close() {
        Arrays.fill(text, '\0');
    }
}
