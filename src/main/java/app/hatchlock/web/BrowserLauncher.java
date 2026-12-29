package app.hatchlock.web;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;

import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * Opens the frontend in the default browser without exposing the session token.
 * <p>
 * Passing the URL (with the token) as a command line argument would make it visible
 * to every user of the machine in the process list. Instead a tiny HTML file that
 * redirects to the URL is written with permissions only the owner can read, the
 * browser is asked to open that file, and the file is deleted again shortly after.
 */
public final class BrowserLauncher {

    private BrowserLauncher() {
    }

    /** How long the redirect file stays for the browser to read it. */
    static final long GRACE_MILLIS = 30_000;
    /** How long a start that hands off and then exits waits before deleting the file. */
    static final long HAND_OFF_WAIT_MILLIS = 10_000;
    /** How long the system's opener may take before the start goes on without its answer. */
    static final long OPENER_MILLIS = 10_000;

    /** What the system's opener ({@code open}, {@code xdg-open}, {@code rundll32}) told about the page. */
    public enum Outcome {
        /** It ended without an error. */
        OPENED,
        /**
         * It is still running: {@code xdg-open} without a desktop environment stays until the browser it started
         * ends, but it may also hang and no browser has appeared.
         */
        UNKNOWN,
        /** It ended with an error or could not be started. */
        FAILED
    }

    /** The times of a launch, shorter in tests. */
    record Times(long openerMillis, long handOffMillis, long graceMillis) {
        static final Times DEFAULT = new Times(OPENER_MILLIS, HAND_OFF_WAIT_MILLIS, GRACE_MILLIS);
    }

    /**
     * Opens the page for an app that keeps running: the file is deleted in the background.
     *
     * @return whether the browser opened it, as far as the system's opener tells
     */
    public static Outcome open(String url) {
        return open(url, false);
    }

    /**
     * Opens the page for a start that exits right afterwards (it handed off to a running
     * instance). Exiting would delete the file before the browser has read it
     * (deleteOnExit, and the background cleanup dies with the JVM), so this waits
     * {@link #HAND_OFF_WAIT_MILLIS} before deleting it and returning.
     *
     * @return whether the browser opened it, as far as the system's opener tells
     */
    public static Outcome openAndWait(String url) {
        return open(url, true);
    }

    /**
     * Opens a static page of the app (an {@link ExplanationPage}) through the same kind of private
     * file. {@code wait}: as {@link #openAndWait}, for a start that exits right afterwards.
     *
     * @return false if no browser could be asked to open the page
     */
    static boolean showPage(String html, boolean wait) {
        return launch(() -> writePage(html), wait, BrowserLauncher::command, Times.DEFAULT) != Outcome.FAILED;
    }

    private static Outcome open(String url, boolean wait) {
        return launch(() -> writeRedirect(url), wait, BrowserLauncher::command, Times.DEFAULT);
    }

    @FunctionalInterface
    interface PageWriter {
        Path write() throws IOException;
    }

    static Outcome launch(PageWriter writer, boolean wait, Function<Path, List<String>> opener, Times times) {
        Path redirect = null;
        try {
            redirect = writer.write();
            redirect.toFile().deleteOnExit(); // also when the app is quit within the grace period
            // its output is discarded, not read: a browser that inherits it would keep the read open past the time limit
            Process process = new ProcessBuilder(opener.apply(redirect)).redirectErrorStream(true)
                    .redirectOutput(ProcessBuilder.Redirect.DISCARD).start();
            boolean ended = process.waitFor(times.openerMillis(), TimeUnit.MILLISECONDS);
            Outcome outcome = !ended ? Outcome.UNKNOWN : process.exitValue() == 0 ? Outcome.OPENED : Outcome.FAILED;
            if (outcome == Outcome.FAILED) {
                Files.deleteIfExists(redirect);
            } else if (wait) {
                Thread.sleep(times.handOffMillis()); // the browser needs a moment to read it
                Files.deleteIfExists(redirect);
            } else {
                deleteLater(redirect, times.graceMillis()); // the browser needs a moment to read it
            }
            return outcome;
        } catch (IOException | InterruptedException | UnsupportedOperationException e) {
            deleteQuietly(redirect);
            return Outcome.FAILED;
        }
    }

    static Path writeRedirect(String url) throws IOException {
        return writePage("<!doctype html><meta charset=\"utf-8\"><meta name=\"referrer\" content=\"no-referrer\">"
                + "<meta http-equiv=\"refresh\" content=\"0;url=" + url + "\"><title>Opening...</title>");
    }

    static Path writePage(String html) throws IOException {
        Path file;
        try {
            file = Files.createTempFile("hatchlock-", ".html",
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        } catch (UnsupportedOperationException e) {
            file = Files.createTempFile("hatchlock-", ".html"); // Windows: user-private temp directory
        }
        Files.writeString(file, html, UTF_8);
        return file;
    }

    private static List<String> command(Path file) {
        String os = System.getProperty("os.name").toLowerCase(Locale.ROOT);
        String path = file.toAbsolutePath().toString();
        if (os.contains("mac")) {
            return List.of("open", path);
        }
        if (os.contains("win")) {
            return List.of("rundll32", "url.dll,FileProtocolHandler", path);
        }
        return List.of("xdg-open", path);
    }

    private static void deleteQuietly(Path file) {
        if (file != null) {
            try {
                Files.deleteIfExists(file);
            } catch (IOException ignored) {
                // deleteOnExit is still registered
            }
        }
    }

    private static void deleteLater(Path file, long graceMillis) {
        Thread cleanup = new Thread(() -> {
            try {
                Thread.sleep(graceMillis);
            } catch (InterruptedException ignored) {
                // delete right away
            }
            try {
                Files.deleteIfExists(file);
            } catch (IOException ignored) {
                // the operating system cleans the temp directory eventually
            }
        }, "launcher-cleanup");
        cleanup.setDaemon(true);
        cleanup.start();
    }
}
