package app.hatchlock.bridge;

import java.util.Optional;
import java.util.Set;

/**
 * What a browser may say about itself when it asks to pair (docs/concepts/browser-extension.md 4.1): the browser
 * from a fixed list, and a label the user may edit in the extension, cleaned before the app shows or stores it.
 */
final class Labels {

    /** The most characters (code points) a label keeps. */
    static final int MAX_LABEL = 40;
    /** The label of a browser that sends none, or one that is empty once cleaned. */
    static final String DEFAULT_LABEL = "Browser";
    /** The browsers a pairing may name; any other is refused. */
    static final Set<String> BROWSERS = Set.of("Chrome", "Edge", "Brave", "Chromium", "Opera", "Vivaldi", "Firefox");

    private Labels() {
    }

    /**
     * The label as the app shows and stores it: every control, format and bidirectional character (Unicode
     * categories Cc, Cf, Zl and Zp) removed, white space at both ends stripped, at most {@link #MAX_LABEL}
     * characters; {@link #DEFAULT_LABEL} if nothing is left. Unpaired surrogates, unassigned and private-use code
     * points are removed as well. It is always shown as text, never as markup.
     */
    static String clean(String label) {
        if (label == null) {
            return DEFAULT_LABEL;
        }
        StringBuilder out = new StringBuilder();
        int count = 0;
        for (int i = 0; i < label.length() && count < MAX_LABEL; ) {
            int c = label.codePointAt(i);
            i += Character.charCount(c);
            int type = Character.getType(c);
            if (type == Character.CONTROL || type == Character.FORMAT || type == Character.LINE_SEPARATOR
                    || type == Character.PARAGRAPH_SEPARATOR || type == Character.SURROGATE
                    || type == Character.UNASSIGNED || type == Character.PRIVATE_USE) {
                continue;
            }
            out.appendCodePoint(c);
            count++;
        }
        String cleaned = out.toString().strip();
        return cleaned.isEmpty() ? DEFAULT_LABEL : cleaned;
    }

    /** The browser if it is one of {@link #BROWSERS}. */
    static Optional<String> browser(String browser) {
        return browser != null && BROWSERS.contains(browser) ? Optional.of(browser) : Optional.empty();
    }
}
