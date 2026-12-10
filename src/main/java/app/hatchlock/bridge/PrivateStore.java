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

    /** Writes a file owner-only and atomically (a reader sees the old or the new content). */
    void write(String name, byte[] content) throws IOException;

    /** Deletes a file; false if there was none. */
    boolean delete(String name) throws IOException;

    /** The names of the files. */
    List<String> list() throws IOException;
}
