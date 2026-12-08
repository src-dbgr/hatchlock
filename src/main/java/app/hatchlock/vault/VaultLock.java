package app.hatchlock.vault;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Set;

import static java.nio.charset.StandardCharsets.UTF_8;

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
 * <b>A second lock outside the vault folder.</b> The vault folder may be synced, and a sync
 * service (or a peer device) may delete a lock file while it is held: on Linux and macOS the
 * holder keeps its lock on the deleted file, and the next process would create a new file, lock
 * it and open the vault as well. So every lock is also taken on a file in the per-user, local
 * folder ({@link LocalState}, folder {@code locks}), named after the lower-case hex SHA-256 of
 * the UTF-8 bytes of the lock file's real path ({@code <id>.lock}). That folder is never synced,
 * so it is the one that counts; the lock file next to the vault stays, so that versions up to
 * 2.1, which know only that one, find the vault in use (and are found). The local lock is taken
 * first and released last. If the local folder cannot be created or locked (an unusual setup,
 * a read-only home), the lock file next to the vault is used alone, as up to 2.1.
 * <p>
 * Lock files never count as vaults ({@link VaultDirectory#names()} lists {@code *.db} only).
 */
public final class VaultLock implements AutoCloseable {

    /** Lock files held by this process (absolute, real directory); guarded by itself. */
    private static final Set<Path> HELD = new HashSet<>();

    /** The folder of the local locks (below {@link LocalState}). */
    static Path localFolder() {
        return LocalState.forCurrentUser().below("locks").path();
    }

    private final Path lockFile;
    private final FileLock lock;
    /** null if the local folder could not be used */
    private final FileLock localLock;
    private boolean closed;

    private VaultLock(Path lockFile, FileLock lock, FileLock localLock) {
        this.lockFile = lockFile;
        this.lock = lock;
        this.localLock = localLock;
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
            Path localFile = localLockFile(lockFile, true);
            FileLock localLock = null;
            if (localFile != null) {
                try {
                    localLock = tryLock(localFile);
                } catch (VaultStorageException e) {
                    localFile = null; // the local folder cannot be used: the lock next to the vault alone
                }
                if (localFile != null && localLock == null) {
                    throw new VaultInUseException(); // even if a sync peer deleted the file next to the vault
                }
            }
            FileLock lock;
            try {
                lock = tryLock(lockFile);
            } catch (RuntimeException e) {
                release(localLock);
                throw e;
            }
            if (lock == null) {
                release(localLock);
                throw new VaultInUseException();
            }
            HELD.add(lockFile);
            return new VaultLock(lockFile, lock, localLock);
        }
    }

    /**
     * The local lock file of a lock file next to a vault, or null if the local folder cannot be
     * used (or, without {@code create}, does not exist).
     */
    private static Path localLockFile(Path lockFile, boolean create) {
        try {
            Path folder = localFolder();
            if (create) {
                createPrivateDirectories(folder);
            } else if (!Files.isDirectory(folder)) {
                return null;
            }
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(lockFile.toString().getBytes(UTF_8));
            return folder.resolve(HexFormat.of().formatHex(digest) + ".lock");
        } catch (IOException | SecurityException | InvalidPathException e) {
            return null;
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is missing", e);
        }
    }

    private static boolean isLocked(Path file) {
        if (!Files.isRegularFile(file)) {
            return false;
        }
        try {
            FileLock lock = tryLock(file);
            if (lock == null) {
                return true;
            }
            release(lock);
            return false;
        } catch (VaultInUseException e) {
            return true;
        } catch (VaultStorageException e) {
            return false;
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
            Path localFile = localLockFile(lockFile, false);
            return localFile != null && isLocked(localFile) || isLocked(lockFile);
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
            release(lock);
            release(localLock); // last: see the class comment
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

    /** Releases a lock and closes its channel; null does nothing. */
    private static void release(FileLock lock) {
        if (lock == null) {
            return;
        }
        try {
            lock.release();
        } catch (IOException ignored) {
            // closing the channel releases the lock as well
        }
        closeQuietly(lock.channel());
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
