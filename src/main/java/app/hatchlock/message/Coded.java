package app.hatchlock.message;

import java.util.Map;

/**
 * A message for the user with a stable machine code and the values it names (docs/API.md, "Message
 * codes"). The web app shows its own text for the code in the user's language; the English message
 * ({@link Throwable#getMessage()} or {@link Notice#message()}) is for the command line and for clients
 * that do not know the code.
 *
 * <p>Data values are numbers, strings, booleans, lists of them or a nested coded message
 * ({@link #nested}); never a secret.
 */
public interface Coded {

    Code code();

    /** The values the message names, e.g. {@code {"line": 7}}; empty if none. */
    Map<String, Object> data();

    /** The code and data of a message as one map, for a field of a JSON body (e.g. the cause of a warning). */
    static Map<String, Object> nested(Coded coded) {
        Map<String, Object> map = new java.util.LinkedHashMap<>(coded.data());
        map.put("reason", coded.code().name());
        return map;
    }

    /** The code of a throwable, if it carries one. */
    static java.util.Optional<Coded> of(Throwable t) {
        return t instanceof Coded coded ? java.util.Optional.of(coded) : java.util.Optional.empty();
    }
}
