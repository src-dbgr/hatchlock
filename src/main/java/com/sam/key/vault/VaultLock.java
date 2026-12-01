package com.sam.key.vault;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermissions;

/**
 * Exclusive, operating-system level lock on a vault: only one process (web app or
 * command line) may use a vault file at a time.
 * <p>
 * A vault instance keeps the manifest generation in memory, so two processes writing
 * the same file would overwrite each other's manifest (and the next unlock would report
 * tampering). The lock lives in {@code <vault>.lock} next to the database. The operating
 * system releases it when the process ends, also after a crash, so it never goes stale.
 */
public final class VaultLock implements AutoCloseable {

    private final Path lockFile;
    private final FileChannel channel;
    private final FileLock lock;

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
        FileChannel channel = null;
        try {
            createPrivateDirectories(lockFile.toAbsolutePath().getParent());
            channel = FileChannel.open(lockFile, StandardOpenOption.CREATE, StandardOpenOption.WRITE);
            FileLock lock = channel.tryLock();
            if (lock == null) {
                channel.close();
                throw new VaultInUseException();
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

    /**
     * Deletes the lock file while the lock is still held, after the vault file was moved
     * away (renamed or moved to the trash). Someone who opens the old name afterwards gets a
     * new lock file for a vault that does not exist. Best effort: a lock file left behind
     * (e.g. on Windows, where an open file cannot be deleted) is harmless. Then call
     * {@link #close()}.
     */
    void deleteLockFile() {
        try {
            Files.deleteIfExists(lockFile);
        } catch (IOException ignored) {
            // harmless, see above
        }
    }

    @Override
    public void close() {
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

    /** The vault is open in another instance of the program. */
    public static final class VaultInUseException extends RuntimeException {
        VaultInUseException() {
            super("The vault is already open in another instance (web app or command line). Quit it first.");
        }
    }
}
