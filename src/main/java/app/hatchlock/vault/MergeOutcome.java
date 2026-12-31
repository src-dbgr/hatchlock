package app.hatchlock.vault;

import java.util.List;
import java.util.UUID;

/**
 * What the merge of a conflict copy into the vault did (concept folder-sync 8.4).
 *
 * @param changed     whether anything was written (false: the copy held nothing the vault lacked)
 * @param added       entries the vault did not have, conflict copies not counted
 * @param updated     entries whose content the copy's version replaced
 * @param removed     entries removed because the copy had purged them
 * @param copies      the conflict copies made: entries that keep a version that lost (concept 5.4)
 * @param heldSlots   unlock methods that differ between the copy and the vault; never taken over
 * @param settings    settings the copy's value replaced ({@code cardNumberHint}, {@code browserAccess}): a setting
 *                    that differs is merged by a rule that gives every device the same result (docs/sync-1.md 9.2),
 *                    not by which side changed it last
 * @param sha256      SHA-256 (64 hex digits) of the file, read before it was copied for the merge: only a file that
 *                    still has it may be moved to the trash as merged
 */
public record MergeOutcome(boolean changed, int added, int updated, int removed, List<UUID> copies, int heldSlots,
                           List<String> settings, String sha256) {

    public MergeOutcome {
        copies = List.copyOf(copies);
        settings = List.copyOf(settings);
    }

    /** Whether entries or settings that the user sees are other ones now; news about devices and their edits are not. */
    boolean isVisible() {
        return added + updated + removed > 0 || !copies.isEmpty() || !settings.isEmpty();
    }
}
