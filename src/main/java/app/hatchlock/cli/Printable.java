package app.hatchlock.cli;

/**
 * Makes text from a vault, a CSV file or the file system safe to print: every control
 * character (C0, DEL and C1) becomes {@value #PLACEHOLDER}. A site name such as
 * {@code "evil\u001b]52;c;...\u0007"} could otherwise send escape sequences to the terminal
 * (rewrite the screen, set the window title, write the clipboard).
 * <p>
 * Invisible formatting characters are replaced as well: bidi overrides and isolates
 * (U+202E shows {@code "moc.evil"} as {@code "live.com"}), zero-width characters, the byte
 * order mark, tag characters, and the Unicode line and paragraph separators.
 */
final class Printable {

    static final char PLACEHOLDER = '?';

    private Printable() {
    }

    /** One line: line breaks are replaced as well. */
    static String of(String text) {
        return replaceUnsafe(text, false);
    }

    /** For whole messages: keeps their line breaks, replaces every other unsafe character. */
    static String keepingLineBreaks(String text) {
        return replaceUnsafe(text, true);
    }

    private static String replaceUnsafe(String text, boolean keepLineBreaks) {
        if (text == null) {
            return null;
        }
        if (text.codePoints().noneMatch(c -> isUnsafe(c) && !(keepLineBreaks && c == '\n'))) {
            return text;
        }
        StringBuilder printable = new StringBuilder(text.length());
        text.codePoints().forEach(c -> {
            if (isUnsafe(c) && !(keepLineBreaks && c == '\n')) {
                printable.append(PLACEHOLDER);
            } else {
                printable.appendCodePoint(c);
            }
        });
        return printable.toString();
    }

    /**
     * Replaces every unsafe character in place, each of its {@code char}s by the placeholder
     * (for secrets, which never become a String).
     *
     * @return the number of characters (code points) replaced
     */
    static int replaceInPlace(char[] text) {
        int replaced = 0;
        for (int i = 0; i < text.length; ) {
            int codePoint = Character.codePointAt(text, i);
            int length = Character.charCount(codePoint);
            if (isUnsafe(codePoint)) {
                for (int j = i; j < i + length; j++) {
                    text[j] = PLACEHOLDER;
                }
                replaced++;
            }
            i += length;
        }
        return replaced;
    }

    /** A control character, an invisible formatting character or a line/paragraph separator. */
    static boolean isUnsafe(int codePoint) {
        if (codePoint < 0x20 || codePoint >= 0x7F && codePoint <= 0x9F) {
            return true;
        }
        int type = Character.getType(codePoint);
        return type == Character.FORMAT || type == Character.LINE_SEPARATOR || type == Character.PARAGRAPH_SEPARATOR;
    }
}
