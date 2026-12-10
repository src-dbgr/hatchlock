package app.hatchlock.cli;

/**
 * Copies text to the system clipboard as {@code hatch totp --copy} does ({@link SystemClipboard}: the platform's
 * clipboard tool, through its standard input) and clears it after {@link ClipboardCopy#CLEAR_AFTER} on a
 * background thread if it still holds the text. For the browser bridge, whose {@code copyTotp} makes the app copy
 * a one-time code so that it never enters the browser.
 */
public final class BackgroundCopy {

    private BackgroundCopy() {
    }

    /**
     * Puts the text on the clipboard; the array is not modified, the caller wipes it.
     *
     * @throws IllegalStateException if there is no clipboard tool or it fails
     */
    public static void copy(char[] text) {
        ClipboardCopy copied = ClipboardCopy.of(SystemClipboard.detect(), text);
        Thread clearer = new Thread(() -> copied.clearAfter(ClipboardCopy.CLEAR_AFTER), "clear-clipboard");
        clearer.setDaemon(true);
        clearer.start();
    }
}
