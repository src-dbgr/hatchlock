package app.hatchlock.message;

import java.util.Map;
import java.util.Objects;

/**
 * A warning or note of an import or export (e.g. a skipped row): a {@link Code}, the values it names
 * (never a secret) and the English text for the command line.
 *
 * @param code    what happened
 * @param data    the values it names, e.g. {@code {"line": 7}}
 * @param message the English text
 */
public record Notice(Code code, Map<String, Object> data, String message) implements Coded {

    public Notice {
        Objects.requireNonNull(code, "code");
        data = Map.copyOf(data);
        Objects.requireNonNull(message, "message");
    }

    public static Notice of(Code code, String message, Map<String, Object> data) {
        return new Notice(code, data, message);
    }

    /** The English text. */
    @Override
    public String toString() {
        return message;
    }
}
