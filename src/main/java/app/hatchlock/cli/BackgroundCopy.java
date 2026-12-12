package app.hatchlock.cli;

import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Copies text to the system clipboard as {@code hatch totp --copy} does ({@link SystemClipboard}: the platform's
 * clipboard tool, through its standard input) and clears it after {@link ClipboardCopy#CLEAR_AFTER} on a
 * background thread if it still holds the text. For the browser bridge, whose {@code copy} makes the app copy a
 * username, a password or a one-time code so that the value never enters the browser.
 * <p>
 * {@link #clearAll} ends every wait at once and clears what is still unchanged: the app calls it when the vault is
 * locked or switched. The shutdown hook of each copy clears it when the app quits; a crash or SIGKILL leaves the
 * value on the clipboard.
 */
public final class BackgroundCopy {

    /** The clearers still waiting. */
    private static final Set<Thread> WAITING = ConcurrentHashMap.newKeySet();

    private BackgroundCopy() {
    }

    /**
     * Puts the text on the clipboard; the array is not modified, the caller wipes it.
     *
     * @return false if this computer has no clipboard tool (nothing was written)
     * @throws IllegalStateException if the tool failed or hung: the text may have reached the clipboard
     */
    public static boolean copy(char[] text) {
        SystemClipboard clipboard;
        try {
            clipboard = SystemClipboard.detect();
        } catch (IllegalStateException none) {
            return false;
        }
        copy(clipboard, text, Thread::sleep);
        return true;
    }

    /** Ends every wait now: each clearer clears the clipboard if it still holds its text. */
    public static void clearAll() {
        for (Thread clearer : WAITING) {
            clearer.interrupt();
        }
    }

    /**
     * Puts the text on {@code clipboard} and starts the thread that waits {@link ClipboardCopy#CLEAR_AFTER} with
     * {@code sleeper} and then clears it if it still holds the text; returns that thread.
     */
    static Thread copy(Clipboard clipboard, char[] text, ClipboardCopy.Sleeper sleeper) {
        ClipboardCopy copied = ClipboardCopy.of(clipboard, text);
        copied.guardExit(); // before the thread starts: the app quitting at once clears it too
        Thread clearer = new Thread(() -> {
            try {
                copied.clearAfter(ClipboardCopy.CLEAR_AFTER, sleeper);
            } catch (RuntimeException e) {
                // the clipboard tool failed while clearing; nothing more can be done here
            } finally {
                WAITING.remove(Thread.currentThread());
            }
        }, "clear-clipboard");
        clearer.setDaemon(true);
        WAITING.add(clearer);
        clearer.start();
        return clearer;
    }
}
