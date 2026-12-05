package app.hatchlock.age;

import java.util.Objects;

/**
 * An age file that cannot be decrypted. The message says why in words a user understands and
 * never contains file content or a passphrase.
 */
public final class AgeException extends Exception {

    /** Why a file cannot be decrypted; the web API sends the reason name (see docs/API.md). */
    public enum Reason {
        /** Not an age file at all (e.g. a CSV file). */
        NOT_AN_AGE_FILE,
        /**
         * A valid age file that this app does not decrypt: encrypted to a key (X25519, SSH,
         * post-quantum) rather than with a passphrase, ASCII armored, another format version, or
         * a scrypt work factor below the accepted range.
         */
        AGE_UNSUPPORTED,
        /**
         * A passphrase-encrypted age file whose scrypt work factor is above what this app can run
         * in its fixed heap (2^20, 1 GiB); the age tool accepts up to 2^22.
         */
        AGE_WORK_FACTOR_TOO_HIGH,
        /** The passphrase does not open the file (or the file was made with another one). */
        WRONG_EXPORT_PASSPHRASE,
        /** Malformed, truncated or modified: the header, its MAC or the payload failed a check. */
        AGE_DAMAGED,
        /** The decrypted content would exceed the size limit. */
        AGE_TOO_LARGE
    }

    private final Reason reason;

    public AgeException(Reason reason, String message) {
        super(message, null, false, false);
        this.reason = Objects.requireNonNull(reason, "reason");
    }

    public Reason reason() {
        return reason;
    }

    static AgeException damaged(String what) {
        return new AgeException(Reason.AGE_DAMAGED, "The age file is damaged or was modified: " + what + ".");
    }
}
