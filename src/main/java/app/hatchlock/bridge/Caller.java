package app.hatchlock.bridge;

import java.util.Objects;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * The canonical caller {@code O} of a bridge connection (docs/concepts/browser-extension.md 3.2): the extension
 * as the browser named it to the relay, {@code chromium:<32-letter id>} for Chrome, Edge and other Chromium
 * browsers, or {@code gecko:<add-on id>} for Firefox. ASCII only; the id is checked against its syntax: a
 * Chromium id is 32 letters {@code a} to {@code p}, a Firefox add-on id an e-mail-like id or a GUID in braces.
 * Pairings and sessions are bound to it.
 */
public record Caller(String value) {

    /** The longest canonical caller accepted. */
    static final int MAX_LENGTH = 80;

    private static final Pattern CHROMIUM = Pattern.compile("chromium:[a-p]{32}");
    private static final Pattern GECKO = Pattern.compile(
            "gecko:(?:[A-Za-z0-9._+-]{1,64}@[A-Za-z0-9.-]{1,64}"
                    + "|\\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\\})");

    public Caller {
        Objects.requireNonNull(value, "value");
        if (!valid(value)) {
            throw new IllegalArgumentException("Not a canonical caller");
        }
    }

    /** The caller if {@code text} is a canonical caller, else empty. */
    public static Optional<Caller> parse(String text) {
        return text != null && valid(text) ? Optional.of(new Caller(text)) : Optional.empty();
    }

    private static boolean valid(String text) {
        return text.length() <= MAX_LENGTH && (CHROMIUM.matcher(text).matches() || GECKO.matcher(text).matches());
    }

    @Override
    public String toString() {
        return value;
    }
}
