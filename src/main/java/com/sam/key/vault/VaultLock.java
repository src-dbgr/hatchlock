package com.sam.key.vault;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * Exclusive, operating-system level lock on a vault: only one process (web app or
 * command line) may use a vault file at a time.
 * <p>
 * A vault instance keeps the manifest generation in memory, so two processes writing
 * the same file would overwrite each other's manifest (and the next unlock would report
 * tampering). The lock lives in {@code <vault>.lock} next to the database.
 * <p>
 * <b>The operating system lock is the truth, not the file.</b> The OS releases the lock when
 * the process ends, also after a crash, so a lock file left behind is never mistaken for a
 * held lock: it is simply locked again. On a clean {@link #close()} the lock file is deleted
 * while the lock is still held. Deleting a lock file opens a race (another process may have
 * opened the old file just before and then lock the deleted file, while a third one creates
 * and locks a new file), so every holder checks after locking that the path still leads to
 * its file: it writes a random marker into its locked file and reads it back through the
 * path. If the path shows something else, it lost the race and retries.
 * <p>
 * Lock files never count as vaults ({@link VaultDirectory#names()} lists {@code *.db} only).
 */
public final class VaultLock implements AutoCloseable {

    private static final int MARKER_LENGTH = 16;
    private static final int ATTEMPTS = 5;
    private static final SecureRandom MARKERS = new SecureRandom();

    private final Path lockFile;
    private final FileChannel channel;
    private final FileLock lock;
    private boolean closed;

    private VaultLock(Path lockFile, FileChannel channel, FileLock lock) {
        this.lockFile = lockFile;
        this.channel = channel;
        this.lock = lock;
    }

    static Path lockFileOf(Path vaultFile) {
        return vaultFile.resolveSibling(vaultFile.getFileName() + ".lock");
    }

    /**
     * @throws VaultInUseException if another process (or another vault instance in this
     *                             process) already holds the lock
     */
    public static VaultLock acquire(Path vaultFile) {
        Path lockFile = lockFileOf(vaultFile);
        try {
            createPrivateDirectories(lockFile.toAbsolutePath().getParent());
        } catch (IOException e) {
            throw new VaultStorageException("Could not lock the vault: " + e.getMessage(), e);
        }
        for (int attempt = 1; attempt <= ATTEMPTS; attempt++) {
            VaultLock lock = tryAcquire(lockFile);
            if (lock != null) {
                return lock;
            }
        }
        throw new VaultInUseException(); // the lock file keeps changing under us: someone is using it
    }

    /** @return the lock, or null if the locked file was deleted meanwhile (try again) */
    private static VaultLock tryAcquire(Path lockFile) {
        FileChannel channel = null;
        try {
            channel = FileChannel.open(lockFile, StandardOpenOption.CREATE, StandardOpenOption.READ,
                    StandardOpenOption.WRITE);
            FileLock lock = channel.tryLock();
            if (lock == null) {
                channel.close();
                throw new VaultInUseException();
            }
            if (!stillAtPath(lockFile, channel)) {
                lock.release();
                channel.close();
                return null;
            }
            return new VaultLock(lockFile, channel, lock);
        } catch (OverlappingFileLockException e) {
            closeQuietly(channel);
            throw new VaultInUseException();
        } catch (IOException e) {
            closeQuietly(channel);
            throw new VaultStorageException("Could not lock the vault: " + e.getMessage(), e);
        }
    }

    /** Writes a random marker into the locked file and checks that the path shows it. */
    private static boolean stillAtPath(Path lockFile, FileChannel channel) throws IOException {
        byte[] marker = new byte[MARKER_LENGTH];
        MARKERS.nextBytes(marker);
        channel.truncate(0);
        channel.write(ByteBuffer.wrap(marker), 0);
        channel.force(false);
        try {
            return Arrays.equals(Files.readAllBytes(lockFile), marker);
        } catch (NoSuchFileException e) {
            return false;
        }
    }

    /**
     * Deletes the lock file while the lock is still held, e.g. after the vault file was moved
     * away (renamed or moved to the trash). Best effort: a lock file left behind (e.g. on
     * Windows, where an open file cannot be deleted) is harmless. Then call {@link #close()}.
     */
    void deleteLockFile() {
        try {
            Files.deleteIfExists(lockFile);
        } catch (IOException ignored) {
            // harmless, see above
        }
    }

    /** Deletes the lock file and releases the lock. Idempotent. */
    @Override
    public void close() {
        if (closed) {
            return;
        }
        closed = true;
        deleteLockFile(); // still held: whoever opened the file meanwhile sees the marker mismatch
        try {
            lock.release();
        } catch (IOException ignored) {
            // closing the channel releases the lock as well
        }
        closeQuietly(channel);
    }

    private static void createPrivateDirectories(Path directory) throws IOException {
        if (directory == null || Files.isDirectory(directory)) {
            return;
        }
        try {
            FileAttribute<?> owner = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"));
            Files.createDirectories(directory, owner);
        } catch (UnsupportedOperationException e) {
            Files.createDirectories(directory);
        } catch (FileAlreadyExistsException ignored) {
            // created concurrently
        }
    }

    private static void closeQuietly(FileChannel channel) {
        if (channel != null) {
            try {
                channel.close();
            } catch (IOException ignored) {
                // nothing left to do
            }
        }
    }
}
