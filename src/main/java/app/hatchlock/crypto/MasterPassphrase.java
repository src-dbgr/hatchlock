package app.hatchlock.crypto;

import java.security.MessageDigest;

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
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.MASTER_TOO_SHORT, "The master passphrase needs at least "
                    + MIN_CHARACTERS + " characters - better several random words.", java.util.Map.of("min", MIN_CHARACTERS));
        }
    }

    /**
     * True if both are the same passphrase: compared in constant time on their canonical
     * encoding ({@link Secret#fromPassphrase}: NFC, then UTF-8), which is exactly what the key
     * derivation receives. So two inputs that differ only in Unicode normalisation are the same.
     * No copy is made; neither secret is closed.
     */
    public static boolean same(Secret first, Secret second) {
        return MessageDigest.isEqual(first.bytes(), second.bytes());
    }
}
