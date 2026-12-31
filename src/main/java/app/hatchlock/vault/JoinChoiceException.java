package app.hatchlock.vault;

import app.hatchlock.sync.Epochs;

import java.util.List;
import java.util.Map;

/**
 * The folder to join holds more than the snapshots of one key epoch, or files that could not be looked at, or only the
 * snapshot of a removed computer opens, so the user decides which epoch to join (concept folder-sync 8.2); nothing was created. It is never decided here: a re-key may be the
 * answer to a leak, and what a file says of its own past is what its writer claims.
 */
public final class JoinChoiceException extends RuntimeException {

    @java.io.Serial
    private static final long serialVersionUID = 1L;

    /**
     * An epoch that the passphrase opens, as its first good snapshot describes it. All of it is what the writer says.
     *
     * @param epoch        what to join with
     * @param file         the snapshot's file name
     * @param device       the name of the computer that made it; null if it has none
     * @param publishedAt  when
     * @param needsKeyFile whether its master passphrase needs a key file
     * @param recoveryCode its recovery code; null if there is none
     * @param slots        all its unlock methods
     * @param removed      whether another file of this epoch says that this computer was removed from sync, and none of a
     *                     computer that was not opens: its edits since then would come along
     * @param others       by epoch, what each other opened one is to this one: {@code FORMER} is one that this one replaced
     */
    public record Choice(String epoch, String file, String device, String publishedAt, boolean needsKeyFile,
                         RecoveryCodeInfo recoveryCode, List<SlotInfo> slots, boolean removed, Map<String, Epochs.Verdict> others) {
    }

    /**
     * An epoch that did not open, maybe since its master passphrase is another one: nothing vouches for its files.
     *
     * @param former whether an opened epoch says that it replaced this one
     */
    public record Unopened(String epoch, List<String> files, boolean former) {
    }

    private final transient List<Choice> choices;
    private final transient List<Unopened> unopened;
    private final transient List<String> unread;
    private final boolean tooMany;

    JoinChoiceException(List<Choice> choices, List<Unopened> unopened, List<String> unread, boolean tooMany) {
        super("The folder may hold more than one state of the vault: choose the one to join");
        this.choices = List.copyOf(choices);
        this.unopened = List.copyOf(unopened);
        this.unread = List.copyOf(unread);
        this.tooMany = tooMany;
    }

    /** At least one. */
    public List<Choice> choices() {
        return choices;
    }

    public List<Unopened> unopened() {
        return unopened;
    }

    /** Files that could not be read: not downloaded yet, being written, or damaged. */
    public List<String> unread() {
        return unread;
    }

    /** Whether there are more files than were looked at. */
    public boolean tooMany() {
        return tooMany;
    }
}
