package app.hatchlock.cli;

import app.hatchlock.crypto.Utf8;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.Arrays;

/**
 * A password on the clipboard that is cleared again after {@link #CLEAR_AFTER}, but only if
 * the clipboard still holds it: something the user copied meanwhile stays. Only a SHA-256
 * fingerprint of the password is kept for that comparison, not the password itself.
 * Ctrl+C while waiting clears it right away.
 * <p>
 * If the clipboard cannot be read back (a technical failure of the clipboard tool), it is
 * cleared anyway: wiping something the user copied in those seconds is a small loss, a
 * password left on the clipboard for good is not.
 */
final class ClipboardCopy {

    static final Duration CLEAR_AFTER = Duration.ofSeconds(20);

    private final Clipboard clipboard;
    private final byte[] fingerprint;
    private Outcome outcome; // null until cleared or left
    private Thread onExit; // the shutdown hook while waiting

    private ClipboardCopy(Clipboard clipboard, byte[] fingerprint) {
        this.clipboard = clipboard;
        this.fingerprint = fingerprint;
    }

    /** Puts the text on the clipboard; the array is not modified. */
    static ClipboardCopy of(Clipboard clipboard, char[] text) {
        byte[] fingerprint = fingerprint(text);
        try {
            clipboard.write(text);
        } catch (RuntimeException e) {
            Arrays.fill(fingerprint, (byte) 0);
            // the tool may have taken the text before it failed or hung: clear it, as far as that still works
            try {
                clipboard.clear();
            } catch (RuntimeException ignored) {
                // nothing more to do; the caller reports the failure
            }
            throw e;
        }
        return new ClipboardCopy(clipboard, fingerprint);
    }

    /** What happened to the clipboard. */
    enum Outcome {
        /** it still held the password and was cleared */
        CLEARED,
        /** it held something else (copied meanwhile) and was left as it is */
        CHANGED,
        /** it could not be read back, so it was cleared without checking */
        CLEARED_UNVERIFIED
    }

    /** How the wait is done: {@link Thread#sleep(Duration)}, or a fake clock in tests. */
    interface Sleeper {
        void sleep(Duration delay) throws InterruptedException;
    }

    /** Waits for {@code delay}, then clears the clipboard if it still holds the text. */
    Outcome clearAfter(Duration delay) {
        return clearAfter(delay, Thread::sleep);
    }

    /**
     * As {@link #clearAfter(Duration)}, waiting with {@code sleeper}. An interrupt ends the wait and clears at once
     * (a lock of the app); the interrupt is restored after the clipboard tool ran, which it would otherwise stop.
     */
    Outcome clearAfter(Duration delay, Sleeper sleeper) {
        guardExit();
        boolean interrupted = false;
        try {
            sleeper.sleep(delay);
        } catch (InterruptedException e) {
            interrupted = true; // clear right away
        }
        try {
            synchronized (this) {
                if (onExit != null) {
                    Runtime.getRuntime().removeShutdownHook(onExit);
                }
            }
        } catch (IllegalStateException shuttingDown) {
            // the hook clears it; the result is the hook's
        }
        try {
            return clearIfUnchanged();
        } finally {
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
        }
    }

    /**
     * Registers the shutdown hook that clears the clipboard if the program ends while it waits (Ctrl+C, the app
     * quitting); called before the waiting thread starts, so there is no moment without it. A crash or SIGKILL runs
     * no hook: the text then stays on the clipboard.
     */
    synchronized void guardExit() {
        if (onExit == null && outcome == null) {
            onExit = new Thread(this::clearQuietly, "clear-clipboard-on-exit");
            Runtime.getRuntime().addShutdownHook(onExit);
        }
    }

    private void clearQuietly() {
        try {
            clearIfUnchanged();
        } catch (RuntimeException e) {
            // the clipboard tool failed: nothing more can be done at exit
        }
    }

    private synchronized Outcome clearIfUnchanged() {
        if (outcome != null) {
            return outcome;
        }
        char[] current = clipboard.read();
        if (current == null) {
            Arrays.fill(fingerprint, (byte) 0);
            clipboard.clear();
            outcome = Outcome.CLEARED_UNVERIFIED;
            return outcome;
        }
        byte[] currentFingerprint = fingerprint(current);
        Arrays.fill(current, '\0');
        try {
            if (!MessageDigest.isEqual(fingerprint, currentFingerprint)) {
                outcome = Outcome.CHANGED;
                return outcome;
            }
            clipboard.clear();
            outcome = Outcome.CLEARED;
            return outcome;
        } finally {
            Arrays.fill(fingerprint, (byte) 0);
            Arrays.fill(currentFingerprint, (byte) 0);
        }
    }

    private static byte[] fingerprint(char[] text) {
        byte[] utf8 = Utf8.encode(text);
        try {
            return MessageDigest.getInstance("SHA-256").digest(utf8);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is part of every Java runtime", e);
        } finally {
            Arrays.fill(utf8, (byte) 0);
        }
    }
}
