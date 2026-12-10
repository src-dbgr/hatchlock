package app.hatchlock.bridge;

import java.io.IOException;
import java.util.List;

/**
 * A per-user, local, never-synced folder whose files only the user can read and write (DESIGN.md 9.4): where the
 * pairings of the browser bridge live. Implemented by the web package with the checks of the instance folder;
 * tests use a plain folder.
 */
public interface PrivateStore {

    /**
     * The content of a file as an owned array the caller wipes; null if there is no such file.
     *
     * @throws IOException if the file is not trustworthy (a link, someone else's, writable by others, too large)
     *                     or cannot be read
     */
    byte[] read(String name) throws IOException;

    /**
     * Writes a file owner-only and atomically (a reader sees the old or the new content), its content on the
     * disk (fsync) before it replaces the old one, so a crash never leaves an empty file.
     */
    void write(String name, byte[] content) throws IOException;

    /** A held lock of {@link #lock}. */
    interface Lock extends AutoCloseable {
        @Override
        void close();
    }

    /**
     * Takes the exclusive lock named {@code name} for every process of the user (a lock file beside the files,
     * never deleted), waiting a short while if another holds it. Read-modify-write of a file goes under it, so two
     * instances never lose each other's update.
     *
     * @throws IOException if it cannot be taken in time
     */
    Lock lock(String name) throws IOException;

    /** Deletes a file; false if there was none. */
    boolean delete(String name) throws IOException;

    /** The names of the files. */
    List<String> list() throws IOException;
}
