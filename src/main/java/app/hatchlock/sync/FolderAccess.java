package app.hatchlock.sync;

import java.io.Closeable;
import java.io.IOException;
import java.nio.file.Path;
import java.util.Locale;
import java.util.function.Predicate;

/**
 * The exchange folder as an open handle (concept folder-sync 3.6 step 0): every name is looked up relative to it, no
 * link is ever followed, and what a file is gets decided on the open file, never on its name. {@code java.nio} cannot
 * express this on every system, so each implementation calls the system itself: {@link PosixFolder} (Linux, macOS)
 * and {@link WindowsFolder}. For one thread; an open file is a descriptor or handle that the caller closes.
 */
interface FolderAccess extends Closeable {

    /** Opens a folder; its last component must not be a link. Fails where neither implementation applies. */
    static FolderAccess open(Path folder) throws IOException {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        return os.startsWith("windows") ? WindowsFolder.open(folder) : PosixFolder.open(folder);
    }

    /** Why the system refused a call. */
    enum Cause {
        /** Nothing has this name (any more). */
        GONE,
        /** Something has this name already. */
        EXISTS,
        /** A link, a socket or the like, which an open refuses. */
        NOT_REGULAR,
        /** Another program holds the file and shares it with nobody (Windows). */
        BUSY,
        OTHER
    }

    /** A failed call on the exchange folder, as opposed to one on this device's own files. */
    final class Failure extends IOException {
        @java.io.Serial
        private static final long serialVersionUID = 1L;
        private final Cause cause;

        Failure(Cause cause, String message) {
            super(message);
            this.cause = cause;
        }

        Cause why() {
            return cause;
        }

        /** None: a folder can hold a thousand names that fail, and in this JVM no garbage is ever collected. */
        @Override
        public synchronized Throwable fillInStackTrace() {
            return this;
        }
    }

    /**
     * Which file it is, and in which state: volume and file number, size and modification time (as the system keeps
     * it). A file number alone is not enough, since file systems give the number of a deleted file to the next one.
     */
    record Stamp(long volume, long file, long size, long seconds, long nanos) {
    }

    /**
     * @param regular a regular file: no link, folder, FIFO, socket or device
     * @param local   false for a placeholder whose content a sync client would first have to download
     * @param hidden  hidden by an attribute (Windows), not by its name
     */
    record Stat(boolean regular, boolean local, boolean hidden, Stamp stamp) {
    }

    /**
     * Passes on the names in the folder but {@code .} and {@code ..}, in no order and one at a time, until there are
     * no more or {@code goOn} returns false: a folder on a network can go on for ever.
     *
     * @param goOn gets null for a name that no file can be opened by (no valid text, too long, a character that
     *             means something else)
     */
    void list(Predicate<String> goOn) throws IOException;

    /** What has this name, a link itself and not its target; null if nothing has. */
    Stat stat(String name) throws IOException;

    /** Opens a file for reading, without waiting for a FIFO's writer. The caller then checks {@link #stat(long)}. */
    long open(String name) throws IOException;

    /** What the open file is, whatever its name stands for by now. */
    Stat stat(long file) throws IOException;

    /** Reads at least one byte; 0 at the end of the file. */
    int read(long file, byte[] buffer, int offset, int length) throws IOException;

    /** Creates a file that did not exist, for the owner only where the system has modes. */
    long create(String name) throws IOException;

    /** Writes all bytes. */
    void write(long file, byte[] buffer, int length) throws IOException;

    /** Brings the file's content to the disk. */
    void sync(long file) throws IOException;

    /** Closes an open file; a failure may mean that written bytes were lost. */
    void close(long file) throws IOException;

    /** Renames atomically, replacing what has the new name: a link itself, never its target. */
    void rename(String from, String to) throws IOException;

    /** Deletes a file if its name still stands for exactly this one; returns whether it did. */
    boolean delete(String name, Stamp expected) throws IOException;

    /** Brings renames to the disk where the system can; best effort. */
    void syncFolder();

    /** A failure of the native calls themselves (no native access, a missing function) as an IOException. */
    static IOException asIoException(Throwable e) {
        if (e instanceof IOException io) {
            return io;
        }
        if (e instanceof VirtualMachineError fatal && !(e instanceof StackOverflowError)) {
            throw fatal;
        }
        return new IOException("The exchange folder cannot be used on this system: " + e, e);
    }
}
