package app.hatchlock.message;

import java.util.Map;

/**
 * Input that is refused, with a {@link Code} for the web app (a {@code 400} there) and an English
 * message for the command line. An {@link IllegalArgumentException}, so every caller that handles
 * invalid input handles this one.
 */
public class InvalidInputException extends IllegalArgumentException implements Coded {

    private final Code code;
    private final transient Map<String, Object> data;

    public InvalidInputException(Code code, String message) {
        this(code, message, Map.of(), null);
    }

    public InvalidInputException(Code code, String message, Map<String, Object> data) {
        this(code, message, data, null);
    }

    public InvalidInputException(Code code, String message, Map<String, Object> data, Throwable cause) {
        super(message, cause);
        this.code = java.util.Objects.requireNonNull(code, "code");
        this.data = Map.copyOf(data);
    }

    @Override
    public Code code() {
        return code;
    }

    @Override
    public Map<String, Object> data() {
        return data;
    }
}
