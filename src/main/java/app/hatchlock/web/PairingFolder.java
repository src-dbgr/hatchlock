package app.hatchlock.web;

import app.hatchlock.bridge.PrivateStore;
import app.hatchlock.vault.LocalState;

import java.io.IOException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * The {@code pairings} folder of the browser bridge (docs/concepts/browser-extension.md 4.1), beside
 * {@code instances} and {@code locks} in the per-user, local, never-synced folder of DESIGN.md 9.4, created and
 * checked by the same rules ({@link InstanceDirectory}): every folder on the way private, the last one owner-only.
 * Files are written owner-only and atomically (a temporary file in the folder, then an atomic move) and read only
 * if they are trustworthy ({@link PrivateFiles#readOwned}). Only names of pairings and their day counts are
 * accepted, so a name can never become a path.
 */
final class PairingFolder implements PrivateStore {

    static final String FOLDER = "pairings";
    private static final Pattern NAME = Pattern.compile("[0-9a-f]{32}(\\.day)?");

    private final InstanceDirectory directory;
    private Path folder;

    PairingFolder(InstanceDirectory directory) {
        this.directory = directory;
    }

    /** The folder of the current user. */
    static PairingFolder forCurrentUser() throws IOException {
        LocalState.Location location = LocalState.forCurrentUser().below(FOLDER);
        return new PairingFolder(new InstanceDirectory(location.base(), location.components(),
                PrivateFiles.forCurrentUser()));
    }

    /** The folder, created and checked at first use, then checked to be still owner-only at every use. */
    private synchronized Path folder() throws IOException {
        if (folder == null) {
            folder = directory.create();
        } else if (!directory.files().isPrivateFolder(folder, true) || !directory.files().isRestricted(folder)) {
            throw new InstanceDirectory.NotPrivateException(folder);
        }
        return folder;
    }

    private Path file(String name) throws IOException {
        if (name == null || !NAME.matcher(name).matches()) {
            throw new IOException("invalid name");
        }
        return folder().resolve(name);
    }

    @Override
    public byte[] read(String name) throws IOException {
        return directory.files().readOwned(file(name));
    }

    @Override
    public void write(String name, byte[] content) throws IOException {
        Path target = file(name);
        Path temporary = target.resolveSibling(name + "-" + UUID.randomUUID() + ".tmp");
        try {
            directory.files().createPrivateFile(temporary);
            Files.write(temporary, content, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING);
            Files.move(temporary, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } finally {
            if (Files.exists(temporary, LinkOption.NOFOLLOW_LINKS)) {
                // a failed write: the bytes (a key) are overwritten before the file goes
                try {
                    Files.write(temporary, new byte[content.length], StandardOpenOption.WRITE);
                } catch (IOException ignored) {
                    // deleted below anyway
                }
                Files.deleteIfExists(temporary);
            }
        }
    }

    @Override
    public boolean delete(String name) throws IOException {
        return Files.deleteIfExists(file(name));
    }

    @Override
    public List<String> list() throws IOException {
        List<String> names = new ArrayList<>();
        try (DirectoryStream<Path> files = Files.newDirectoryStream(folder())) {
            for (Path file : files) {
                String name = file.getFileName().toString();
                if (NAME.matcher(name).matches()) {
                    names.add(name);
                }
            }
        }
        return names;
    }
}
