package app.hatchlock.vault;

import java.util.List;

/**
 * A later epoch of this vault that the new master passphrase opened, and what taking it over would do here (concept folder-sync
 * 7.2 step 5). Nothing has changed yet. What it says of its making is what its writer claims.
 *
 * @param epoch               16 hex digits
 * @param file                the snapshot's file name
 * @param deviceId            the computer that made the snapshot, 8 hex digits
 * @param seq                 its number
 * @param ident               with the epoch, the computer and the number: which snapshot this is about, 64 hex digits
 * @param device              the name of the computer that made the snapshot, which need not be the one that re-keyed; null if it has none
 * @param publishedAt         when
 * @param rekeyedAt           when the vault was re-keyed; null if it does not say
 * @param concurrent          whether this computer re-keyed the vault as well, which would be given up (7.3)
 * @param givenUp             whether the user decided against this very epoch on this computer, or this computer left it for another one: then it
 *                            is no later re-key, whatever it says
 * @param fromRemoved         whether another file of the epoch says that the computer that made it was removed from sync
 * @param thisComputerRemoved whether this computer is marked as removed there
 * @param needsKeyFile        whether its master passphrase needs a key file
 * @param recoveryCode        its recovery code; null if there is none
 * @param slots               all its unlock methods
 * @param added               how many entries only this computer has: they are added
 * @param copies              how many entries differ here, or were deleted there: this computer's version is added as a copy
 * @param deletedHere         how many entries this computer deleted that are still there: they come back
 * @param formerUnknown       whether this computer does not know every former master passphrase, or could not try one: of a former epoch of
 *                            this vault, of one that was given up here, or one that other computers had set and that waits. Then the one typed may be a former one all the same, and
 *                            only the user can tell. False is no proof: nobody remembers one that was changed without a re-key, and
 *                            this computer may never have heard of one
 * @param others              other epochs in the folder that this vault never had and that the passphrase did not open, or that
 *                            were not tried: one of them may be the later one. {@code former} if this epoch replaced it
 * @param unread              files that could not be read
 * @param tooMany             whether there are more files than were looked at
 * @param earlier             files of this computer with changes that this vault does not hold, as after it was restored from a backup: a
 *                            take-over leaves them out, since somebody with the former key may have made them
 */
public record CatchUpPreview(String epoch, String file, String deviceId, long seq, String ident, String device, String publishedAt, String rekeyedAt, boolean concurrent, boolean givenUp,
                             boolean fromRemoved, boolean thisComputerRemoved, boolean needsKeyFile,
                             RecoveryCodeInfo recoveryCode, List<SlotInfo> slots, int added, int copies, int deletedHere,
                             boolean formerUnknown, List<JoinChoiceException.Unopened> others, List<String> unread, boolean tooMany,
                             List<String> earlier) {

    /**
     * Which snapshot the user said yes to.
     *
     * @param file       its name when it was shown, where it is looked for first
     * @param concurrent    whether the user was told that this computer re-keyed the vault as well
     * @param givenUp       whether the user was told that this epoch was given up here
     * @param formerUnknown whether the user was told that the passphrase may be a former one
     */
    public record Shown(String file, String epoch, String deviceId, long seq, String ident, boolean fromRemoved, boolean concurrent,
                        boolean givenUp, boolean formerUnknown) {

        /** Whether the user was shown this one with all its doubts, whatever its file is called by now. */
        boolean isCoveredBy(Shown other) {
            return epoch.equals(other.epoch) && deviceId.equals(other.deviceId) && seq == other.seq && ident.equals(other.ident)
                    && fromRemoved == other.fromRemoved && concurrent == other.concurrent && givenUp == other.givenUp
                    && (other.formerUnknown || !formerUnknown);
        }
    }

    public Shown shown() {
        return new Shown(file, epoch, deviceId, seq, ident, fromRemoved, concurrent, givenUp, formerUnknown);
    }
}
