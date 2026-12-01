package app.hatchlock.crypto;

/**
 * Rules for a new master passphrase, shared by the command line and the web frontend.
 */
public final class MasterPassphrase {

    /** A floor, not a goal: several randomly chosen words are recommended. */
    public static final int MIN_CHARACTERS = 12;

    private MasterPassphrase() {
    }

    /**
     * @throws IllegalArgumentException if the passphrase is too short
     */
    public static void requireStrongEnough(Secret passphrase) {
        if (passphrase.characterCount() < MIN_CHARACTERS) {
            throw new IllegalArgumentException("The master passphrase needs at least " + MIN_CHARACTERS
                    + " characters - better several random words.");
        }
    }
}
