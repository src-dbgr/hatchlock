package app.hatchlock.vault;

import java.time.Instant;
import java.util.HashSet;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Reader rules of format 7 for the values of section 8.2 and for {@code ext} (8.3), shared by the
 * records besides entries (tombstones, attachment headers, the state record). Every method throws
 * {@link IllegalArgumentException} naming what is wrong.
 */
final class Format7Json {

    private static final Pattern INTEGER = Pattern.compile("0|[1-9][0-9]*");
    private static final Pattern EXT_KEY = Pattern.compile("[a-z][a-zA-Z0-9]{0,39}");
    static final Pattern UUID_TEXT = Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");

    private Format7Json() {
    }

    /** Exactly these keys, every one present. */
    static void requireKeys(JsonValue.Obj json, Set<String> keys, String what) {
        if (!new HashSet<>(json.keys()).equals(keys)) {
            throw new IllegalArgumentException(what + " does not have exactly the keys " + keys);
        }
    }

    static String string(JsonValue value, String what) {
        if (!(value instanceof JsonValue.Str(String text))) {
            throw new IllegalArgumentException(what + " is not a string");
        }
        return text;
    }

    /** An instant of 8.2 (1 to 9 fraction digits, years 0001 to 9999, {@code Z}). */
    static Instant instant(JsonValue value, String what) {
        String text = string(value, what);
        if (!EntryV2Codec.validInstant(text)) {
            throw new IllegalArgumentException(what + " is not a valid instant");
        }
        return Instant.parse(text);
    }

    /** An integer of 8.2: {@code 0} or {@code [1-9][0-9]*}, within {@code min} and {@code max}. */
    static long integer(JsonValue value, long min, long max, String what) {
        if (!(value instanceof JsonValue.Num(String literal)) || !INTEGER.matcher(literal).matches()
                || literal.length() > 19) {
            throw new IllegalArgumentException(what + " is not an integer");
        }
        long parsed;
        try {
            parsed = Long.parseLong(literal);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(what + " is out of range", e);
        }
        if (parsed < min || parsed > max) {
            throw new IllegalArgumentException(what + " is out of range");
        }
        return parsed;
    }

    static boolean bool(JsonValue value, String what) {
        if (!(value instanceof JsonValue.Bool(boolean b))) {
            throw new IllegalArgumentException(what + " is not a boolean");
        }
        return b;
    }

    /** {@code ext} (8.3) without {@code crit}: an object, its keys of the grammar, at most 32 deep. */
    static JsonValue.Obj ext(JsonValue value) {
        if (!(value instanceof JsonValue.Obj ext)) {
            throw new IllegalArgumentException("ext is not an object");
        }
        for (String key : ext.keys()) {
            if (!EXT_KEY.matcher(key).matches()) {
                throw new IllegalArgumentException("a key of ext is invalid");
            }
        }
        undefined(ext, "ext");
        return ext;
    }

    /** An undefined value (8.1): at most 32 deep, counting itself as 1 (numbers are bounded by the parser). */
    static void undefined(JsonValue value, String what) {
        if (value.depth() > EntryV2Codec.MAX_EXT_DEPTH) {
            throw new IllegalArgumentException(what + " is nested deeper than " + EntryV2Codec.MAX_EXT_DEPTH);
        }
    }

    /** A canonical UUID (section 1). */
    static boolean canonicalId(String text) {
        return UUID_TEXT.matcher(text).matches();
    }
}
