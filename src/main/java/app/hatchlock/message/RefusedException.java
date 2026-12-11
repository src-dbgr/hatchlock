package app.hatchlock.message;

import java.util.Map;

/**
 * An operation the vault refuses in its current state or for this entry, with a {@link Code} for the
 * web app (a {@code 409} there) and an English message for the command line. An
 * {@link IllegalStateException}, so every caller that handles a refused state handles this one.
 */
public class RefusedException extends IllegalStateException implements Coded {

    private final Code code;
    private final transient Map<String, Object> data;

    public RefusedException(Code code, String message) {
        this(code, message, Map.of(), null);
    }

    public RefusedException(Code code, String message, Map<String, Object> data) {
        this(code, message, data, null);
    }

    public RefusedException(Code code, String message, Map<String, Object> data, Throwable cause) {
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
