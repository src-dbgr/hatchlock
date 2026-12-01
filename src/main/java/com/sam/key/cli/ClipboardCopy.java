package com.sam.key.cli;

import com.sam.key.crypto.Utf8;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.Arrays;

/**
 * A password on the clipboard that is cleared again after {@link #CLEAR_AFTER}, but only if
 * the clipboard still holds it: something the user copied meanwhile stays. Only a SHA-256
 * fingerprint of the password is kept for that comparison, not the password itself.
 * Ctrl+C while waiting clears it right away.
 */
final class ClipboardCopy {

    static final Duration CLEAR_AFTER = Duration.ofSeconds(20);

    private final Clipboard clipboard;
    private final byte[] fingerprint;
    private boolean done = false;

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
            throw e;
        }
        return new ClipboardCopy(clipboard, fingerprint);
    }

    /**
     * Waits for {@code delay}, then clears the clipboard if it still holds the text.
     *
     * @return true if it was cleared, false if the clipboard had changed meanwhile
     */
    boolean clearAfter(Duration delay) {
        Thread onExit = new Thread(this::clearIfUnchanged, "clear-clipboard");
        Runtime.getRuntime().addShutdownHook(onExit); // Ctrl+C while waiting
        try {
            Thread.sleep(delay);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt(); // clear right away
        }
        try {
            Runtime.getRuntime().removeShutdownHook(onExit);
        } catch (IllegalStateException shuttingDown) {
            return false; // the hook clears it
        }
        return clearIfUnchanged();
    }

    private synchronized boolean clearIfUnchanged() {
        if (done) {
            return false;
        }
        done = true;
        char[] current = clipboard.read();
        if (current == null) {
            Arrays.fill(fingerprint, (byte) 0);
            return false;
        }
        byte[] currentFingerprint = fingerprint(current);
        Arrays.fill(current, '\0');
        try {
            if (!MessageDigest.isEqual(fingerprint, currentFingerprint)) {
                return false;
            }
            clipboard.clear();
            return true;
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
