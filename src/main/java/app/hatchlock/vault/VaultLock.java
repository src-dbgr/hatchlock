package app.hatchlock.vault;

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
import java.util.HashSet;
import java.util.Set;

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
 * held lock: it is simply locked again. Lock files are therefore never deleted - they are
 * empty and harmless, and deleting one while another process waits on it would let two
 * processes hold "the" lock on two different files.
 * <p>
 * <b>Never a second descriptor of a locked file.</b> On Linux and macOS the lock belongs to
 * the process and is dropped as soon as the process closes <i>any</i> descriptor of the file;
 * on Windows the lock is mandatory, so a second handle could not even read the file. This
 * class therefore never reads, writes or re-opens a lock file it holds, and it remembers the
 * lock files this process holds: a second attempt from the same process is refused without
 * opening the file (opening and closing it would release the first lock).
 * <p>
 * Lock files never count as vaults ({@link VaultDirectory#names()} lists {@code *.db} only).
 */
public final class VaultLock implements AutoCloseable {

    /** Lock files held by this process (absolute, real directory); guarded by itself. */
    private static final Set<Path> HELD = new HashSet<>();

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
        Path lockFile;
        try {
            lockFile = canonicalLockFile(vaultFile, true);
        } catch (IOException e) {
            throw new VaultStorageException("Could not lock the vault: " + e.getMessage(), e);
        }
        synchronized (HELD) {
            if (HELD.contains(lockFile)) {
                throw new VaultInUseException(); // held by this process: do not touch the file
            }
            FileLock lock = tryLock(lockFile);
            if (lock == null) {
                throw new VaultInUseException();
            }
            HELD.add(lockFile);
            return new VaultLock(lockFile, lock.channel(), lock);
        }
    }

    /**
     * Whether some process - this one or another - currently holds the lock of this vault.
     * Takes the lock for a moment if it is free, and releases it again.
     */
    public static boolean isHeld(Path vaultFile) {
        Path lockFile;
        try {
            lockFile = canonicalLockFile(vaultFile, false);
        } catch (IOException e) {
            return false; // no folder: nobody can hold a lock in it
        }
        synchronized (HELD) {
            if (HELD.contains(lockFile)) {
                return true;
            }
            if (!Files.isRegularFile(lockFile)) {
                return false;
            }
            try {
                FileLock lock = tryLock(lockFile);
                if (lock == null) {
                    return true;
                }
                closeQuietly(lock.channel()); // releases the lock
                return false;
            } catch (VaultInUseException e) {
                return true;
            } catch (VaultStorageException e) {
                return false;
            }
        }
    }

    /**
     * Opens (creating it owner-only if needed) and locks the file.
     *
     * @return the lock, or null if another process holds it
     */
    private static FileLock tryLock(Path lockFile) {
        FileChannel channel = null;
        try {
            channel = openPrivate(lockFile);
            FileLock lock = channel.tryLock();
            if (lock == null) {
                channel.close();
            }
            return lock;
        } catch (OverlappingFileLockException e) {
            // held through another channel of this JVM; closing ours would release that lock
            // on POSIX, so the channel is deliberately left open (this does not happen: HELD
            // is checked first)
            throw new VaultInUseException();
        } catch (IOException e) {
            closeQuietly(channel);
            throw new VaultStorageException("Could not lock the vault: " + e.getMessage(), e);
        }
    }

    private static FileChannel openPrivate(Path lockFile) throws IOException {
        Set<StandardOpenOption> options = Set.of(StandardOpenOption.CREATE, StandardOpenOption.WRITE);
        try {
            FileAttribute<?> owner = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"));
            return FileChannel.open(lockFile, options, owner); // the mode applies only when created
        } catch (UnsupportedOperationException e) {
            return FileChannel.open(lockFile, options); // Windows: no POSIX permissions
        }
    }

    /**
     * The lock file with the real path of its folder, so that two spellings of the same folder
     * (e.g. through a symbolic link) are recognised as the same lock.
     */
    private static Path canonicalLockFile(Path vaultFile, boolean createFolder) throws IOException {
        Path lockFile = lockFileOf(vaultFile.toAbsolutePath().normalize());
        Path folder = lockFile.getParent();
        if (createFolder) {
            createPrivateDirectories(folder);
        }
        return folder.toRealPath().resolve(lockFile.getFileName());
    }

    /** Releases the lock. The lock file stays (see the class comment). Idempotent. */
    @Override
    public void close() {
        synchronized (HELD) {
            if (closed) {
                return;
            }
            closed = true;
            try {
                lock.release();
            } catch (IOException ignored) {
                // closing the channel releases the lock as well
            }
            closeQuietly(channel);
            HELD.remove(lockFile);
        }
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
