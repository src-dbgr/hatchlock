package app.hatchlock.token;

import app.hatchlock.message.Code;
import app.hatchlock.message.Coded;

import java.util.Map;

/**
 * The token text is malformed, mistyped or uses unsupported parameters. The {@code problem} of
 * {@link Code#INVALID_TOKEN} says which (docs/API.md).
 */
public class InvalidTokenException extends Exception implements Coded {

    private final transient Map<String, Object> data;

    /** @param problem {@code prefix}, {@code characters}, {@code length}, {@code checksum}, {@code version} or {@code parameters} */
    public InvalidTokenException(String problem, String message) {
        this(problem, message, null);
    }

    public InvalidTokenException(String problem, String message, Throwable cause) {
        super(message, cause);
        this.data = Map.of("problem", problem);
    }

    @Override
    public Code code() {
        return Code.INVALID_TOKEN;
    }

    @Override
    public Map<String, Object> data() {
        return data;
    }
}
