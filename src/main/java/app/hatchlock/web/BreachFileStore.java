package app.hatchlock.web;

import app.hatchlock.health.BreachList;
import app.hatchlock.vault.LocalState;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.CharacterCodingException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.UUID;

import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * The Pwned Passwords file that the user last checked with ("Check passwords", DESIGN.md 9.16): only its absolute
 * path, in {@code settings/breach-file} of the per-user, local, never-synced folder of DESIGN.md 9.4, created and
 * checked by the rules of the {@code instances} folder ({@link InstanceDirectory}). The browser cannot keep it: its
 * storage belongs to the app's address, and the port changes at every start.
 * <p>
 * The file is read once and then kept in memory, so another running instance's change is seen at the next start.
 * Whatever is wrong with it counts as no file: the state of the app never fails because of it.
 */
final class BreachFileStore {

    static final String FOLDER = "settings";
    static final String FILE = "breach-file";

    /** What became of a path given to {@link #remember}. */
    enum Remembered {
        /** Written: known at the next start as well. */
        SAVED("saved"),
        /** Could not be written: known until the app stops. */
        UNTIL_STOP("untilStop"),
        /** Not a path that can be kept; the one remembered before, if any, stays. */
        NO("no");

        private final String json;

        Remembered(String json) {
            this.json = json;
        }

        /** The value in the API (docs/API.md). */
        String json() {
            return json;
        }
    }

    /** Where the folder is; a supplier, since finding the user can fail. */
    interface Location {
        InstanceDirectory directory() throws IOException;
    }

    private final Location location;
    private boolean read;
    private String path;
    /** The path known to be in the file, or null. */
    private String saved;

    BreachFileStore(Location location) {
        this.location = location;
    }

    static BreachFileStore forCurrentUser() {
        return new BreachFileStore(() -> {
            LocalState.Location settings = LocalState.forCurrentUser().below(FOLDER);
            return new InstanceDirectory(settings.base(), settings.components(), PrivateFiles.forCurrentUser());
        });
    }

    /** The remembered absolute path, or null. */
    synchronized String path() {
        if (!read) {
            read = true;
            // a second try: another instance may be replacing the file at this moment
            for (int attempt = 0; attempt < 2 && path == null; attempt++) {
                try {
                    path = load();
                    break;
                } catch (IOException | RuntimeException e) {
                    // not private, a link, damaged: as if there were none
                }
            }
            saved = path;
        }
        return path;
    }

    /** Remembers a file that a check has just used. Never throws: the check is done. */
    synchronized Remembered remember(Path file) {
        String absolute;
        byte[] content;
        try {
            // not normalized: "link/../x" names another file once a symbolic link is left out of it
            absolute = file.toAbsolutePath().toString();
            BreachList.localPath(absolute); // a relative name in a network folder becomes a network path
            content = encode(absolute);
        } catch (CharacterCodingException | RuntimeException e) {
            return Remembered.NO;
        }
        if (absolute.equals(path()) && absolute.equals(saved)) {
            return Remembered.SAVED;
        }
        path = absolute;
        saved = null;
        try {
            if (content.length > PrivateFiles.MAX_SIZE) {
                throw new IOException("the path is too long");
            }
            write(content);
            saved = absolute;
            return Remembered.SAVED;
        } catch (IOException | RuntimeException e) {
            try {
                delete(); // the older path must not come back at the next start
            } catch (IOException | RuntimeException again) {
                // it may
            }
            return Remembered.UNTIL_STOP;
        }
    }

    /**
     * Forgets the path, on the disk first.
     *
     * @throws IOException if the file is still there; the path then stays remembered
     */
    synchronized void forget() throws IOException {
        try {
            delete();
        } catch (RuntimeException e) {
            throw new IOException(e);
        }
        read = true;
        path = null;
        saved = null;
    }

    /** Strict UTF-8: a name with half a surrogate pair (possible on Windows) is refused, not altered. */
    static byte[] encode(String text) throws CharacterCodingException {
        ByteBuffer bytes = UTF_8.newEncoder().encode(java.nio.CharBuffer.wrap(text));
        byte[] content = new byte[bytes.remaining()];
        bytes.get(content);
        return content;
    }

    private String load() throws IOException {
        InstanceDirectory directory = location.directory();
        Path folder = directory.existing().orElse(null);
        byte[] content = folder == null ? null : directory.files().readOwned(folder.resolve(FILE));
        if (content == null) {
            return null;
        }
        String text = UTF_8.newDecoder().decode(ByteBuffer.wrap(content)).toString();
        return BreachList.localPath(text).isAbsolute() ? text : null;
    }

    private void write(byte[] content) throws IOException {
        InstanceDirectory directory = location.directory();
        Path target = directory.create().resolve(FILE);
        Path temporary = target.resolveSibling(FILE + "-" + UUID.randomUUID() + ".tmp");
        try {
            directory.files().createPrivateFile(temporary);
            try (FileChannel channel = FileChannel.open(temporary, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)) {
                ByteBuffer buffer = ByteBuffer.wrap(content);
                while (buffer.hasRemaining()) {
                    channel.write(buffer);
                }
                channel.force(true);
            }
            Files.move(temporary, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } finally {
            Files.deleteIfExists(temporary);
        }
    }

    /** Deletes the file. In a folder that is not private it is neither read nor touched: that is an error. */
    private void delete() throws IOException {
        Path folder = location.directory().existing().orElse(null);
        if (folder != null) {
            Files.deleteIfExists(folder.resolve(FILE));
            try (var leftovers = Files.newDirectoryStream(folder, FILE + "-*.tmp")) { // of a crash: they hold a path too
                for (Path leftover : leftovers) {
                    Files.deleteIfExists(leftover);
                }
            }
        }
    }
}
