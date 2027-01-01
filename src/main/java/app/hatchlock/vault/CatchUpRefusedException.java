package app.hatchlock.vault;

/** A snapshot with another key is not taken for a re-key of this vault (concept folder-sync 7.2); nothing has changed. */
public final class CatchUpRefusedException extends RuntimeException {

    @java.io.Serial
    private static final long serialVersionUID = 1L;

    public enum Reason {
        /**
         * The passphrase is one that this vault has, or that another computer set before the re-key. A re-key always sets a
         * new one, so somebody who knows the former secrets may have made the file.
         */
        FORMER_MASTER,
        /** Whether it is, cannot be told without the key file that this vault's master passphrase needs. */
        FORMER_KEY_FILE_NEEDED,
        /**
         * It cannot be told for a master passphrase that another computer set and that waits: it needs a key file that was not
         * given or too much memory, or too many wait. The user decides about those first; where that is not possible, this computer
         * has to join again.
         */
        WAITING_MASTER,
        /** It is the snapshot of another vault, or its epochs are not a continuation of this vault's. */
        NOT_THIS_VAULT,
        /** There were more re-keys than a vault remembers: this computer has to join again. */
        TOO_FAR_BEHIND,
        /** The vault was re-keyed or got another master passphrase while the file was looked at. */
        CHANGED_MEANWHILE,
        /** What the passphrase opens now is not the snapshot that the user was shown: the user has to look at it first. */
        ANOTHER_SNAPSHOT,
        /** This computer re-keyed the vault as well: one of the two has to be given up, which this version does not do. */
        REKEYED_HERE
    }

    private final Reason reason;
    private final String file;
    private final boolean partly;

    CatchUpRefusedException(Reason reason, String file) {
        this(reason, file, false);
    }

    CatchUpRefusedException(Reason reason, String file, boolean partly) {
        super("The snapshot is not taken over: " + reason);
        this.reason = reason;
        this.file = file;
        this.partly = partly;
    }

    public Reason reason() {
        return reason;
    }

    /** Whether other files were not tried, could not be read or are damaged: one of them may be the right one. */
    public boolean isPartly() {
        return partly;
    }

    /** The name of the file that it is about; null if it is not about one. */
    public String file() {
        return file;
    }
}
