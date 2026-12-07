package app.hatchlock.otp;

/**
 * A one-time code value that breaks the rules of docs/vault-format-7.md, section 11. The message
 * says what is wrong for the user and never contains the key.
 */
public final class InvalidOtpException extends IllegalArgumentException {

    public InvalidOtpException(String message) {
        super(message);
    }
}
