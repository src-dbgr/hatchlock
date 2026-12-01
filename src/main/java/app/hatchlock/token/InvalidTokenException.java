package app.hatchlock.token;

/**
 * The token text is malformed, mistyped or uses unsupported parameters.
 */
public class InvalidTokenException extends Exception {

    public InvalidTokenException(String message) {
        super(message);
    }

    public InvalidTokenException(String message, Throwable cause) {
        super(message, cause);
    }
}
