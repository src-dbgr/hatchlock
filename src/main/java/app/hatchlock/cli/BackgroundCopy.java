package app.hatchlock.cli;

/**
 * Copies text to the system clipboard as {@code hatch totp --copy} does ({@link SystemClipboard}: the platform's
 * clipboard tool, through its standard input) and clears it after {@link ClipboardCopy#CLEAR_AFTER} on a
 * background thread if it still holds the text. For the browser bridge, whose {@code copy} makes the app copy a
 * username, a password or a one-time code so that the value never enters the browser.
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
        copy(SystemClipboard.detect(), text, Thread::sleep);
    }

    /**
     * Puts the text on {@code clipboard} and starts the thread that waits {@link ClipboardCopy#CLEAR_AFTER} with
     * {@code sleeper} and then clears it if it still holds the text; returns that thread.
     */
    static Thread copy(Clipboard clipboard, char[] text, ClipboardCopy.Sleeper sleeper) {
        ClipboardCopy copied = ClipboardCopy.of(clipboard, text);
        Thread clearer = new Thread(() -> copied.clearAfter(ClipboardCopy.CLEAR_AFTER, sleeper), "clear-clipboard");
        clearer.setDaemon(true);
        clearer.start();
        return clearer;
    }
}
