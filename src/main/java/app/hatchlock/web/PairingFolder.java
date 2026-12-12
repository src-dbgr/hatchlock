package app.hatchlock.web;

import app.hatchlock.bridge.PrivateStore;
import app.hatchlock.vault.LocalState;
import app.hatchlock.vault.VaultInUseException;
import app.hatchlock.vault.VaultLock;
import app.hatchlock.vault.VaultStorageException;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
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
 * if they are trustworthy ({@link PrivateFiles#readOwned}). Only names of pairings and their day counts (of secrets,
 * {@code .day}, and of writes, {@code .writes}) and the record of logins whose password a browser replaced
 * today ({@code replaced}) are accepted, so a name can never become a path.
 */
final class PairingFolder implements PrivateStore {

    static final String FOLDER = "pairings";
    private static final Pattern NAME = Pattern.compile("[0-9a-f]{32}(\\.day|\\.writes)?|replaced");
    private static final Pattern LOCK_NAME = Pattern.compile("[0-9a-f]{32}|replaced");
    static final String LOCK_SUFFIX = ".lock";
    /** How long {@link #lock} waits for another process (or thread) that holds the lock. */
    private static final long LOCK_WAIT_MILLIS = 2000;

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
            try (FileChannel channel = FileChannel.open(temporary, StandardOpenOption.WRITE,
                    StandardOpenOption.TRUNCATE_EXISTING, LinkOption.NOFOLLOW_LINKS)) {
                ByteBuffer buffer = ByteBuffer.wrap(content);
                while (buffer.hasRemaining()) {
                    channel.write(buffer);
                }
                channel.force(true); // on the disk before it replaces the old file: a crash leaves old or new
            }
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

    /**
     * {@code <name>.lock} in the folder, locked with {@link VaultLock} (an operating-system lock that every
     * instance of the user honours; the file stays, as lock files always do).
     */
    @Override
    public Lock lock(String name) throws IOException {
        if (name == null || !LOCK_NAME.matcher(name).matches()) {
            throw new IOException("invalid name");
        }
        Path file = folder().resolve(name + LOCK_SUFFIX);
        long deadline = System.nanoTime() + LOCK_WAIT_MILLIS * 1_000_000;
        while (true) {
            try {
                VaultLock lock = VaultLock.acquireFile(file);
                return lock::close;
            } catch (VaultInUseException e) {
                if (System.nanoTime() > deadline) {
                    throw new IOException("the pairing is locked by another instance", e);
                }
            } catch (VaultStorageException e) {
                throw new IOException(e.getMessage(), e);
            }
            try {
                Thread.sleep(5);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("interrupted", e);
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
