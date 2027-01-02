package app.hatchlock.vault;

import java.util.List;
import java.util.UUID;

/**
 * What a catch-up did (concept folder-sync 7.2): the vault is the one of the later epoch, and what only this computer had was added
 * for review.
 *
 * @param added        entries that only this computer had, under their own ids
 * @param copies       this computer's versions of entries that differ there or were deleted there, as copies
 * @param deletedHere  entries that this computer had deleted and that are back
 * @param notAdded     entries of which this computer's version was not added, since the other vault has such a copy already or
 *                     had it and deleted it
 * @param droppedSlots unlock methods of this computer's former vault that open it no more
 * @param rotationList whether the added entries and copies are on a rotation list. Not if the other computer has closed it already:
 *                     then only this tells that their passwords have to be changed as well
 * @param earlier      as in {@link CatchUpPreview#earlier}
 * @param formerId     the id that this computer gave up, so that the others go on listing it until the user removes it. Null if it kept its id,
 *                     and if that must not be removed: somebody uses it in the later epoch, or its file holds changes that the vault lacks, or could not be read
 */
public record CatchUpOutcome(List<UUID> added, List<UUID> copies, List<UUID> deletedHere, List<UUID> notAdded,
                             List<SlotInfo> droppedSlots, boolean rotationList, List<String> earlier, String formerId) {
}
