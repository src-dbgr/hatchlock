package com.sam.key.cli;

/**
 * Makes text from a vault, a CSV file or the file system safe to print: every control
 * character (C0, DEL and C1) becomes {@value #PLACEHOLDER}. A site name such as
 * {@code "evil\u001b]52;c;...\u0007"} could otherwise send escape sequences to the terminal
 * (rewrite the screen, set the window title, write the clipboard).
 */
final class Printable {

    static final char PLACEHOLDER = '?';

    private Printable() {
    }

    /** One line: line breaks are replaced as well. */
    static String of(String text) {
        return replaceControls(text, false);
    }

    /** For whole messages: keeps their line breaks, replaces every other control character. */
    static String keepingLineBreaks(String text) {
        return replaceControls(text, true);
    }

    private static String replaceControls(String text, boolean keepLineBreaks) {
        if (text == null) {
            return null;
        }
        StringBuilder printable = null;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (isControl(c) && !(keepLineBreaks && c == '\n')) {
                if (printable == null) {
                    printable = new StringBuilder(text);
                }
                printable.setCharAt(i, PLACEHOLDER);
            }
        }
        return printable == null ? text : printable.toString();
    }

    static boolean isControl(char c) {
        return c < 0x20 || c >= 0x7F && c <= 0x9F;
    }
}
