package app.hatchlock.vault;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.DirectoryIteratorException;
import java.nio.file.DirectoryStream;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.function.Predicate;

import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * Exclusive, operating-system level lock on a vault: only one process (web app or
 * command line) may use a vault file at a time.
 * <p>
 * A vault instance keeps the manifest generation in memory, so two processes writing
 * the same file would overwrite each other's manifest (and the next unlock would report
 * tampering).
 * <p>
 * <b>Where.</b> The lock lives in the per-user, local folder ({@link LocalState}, folder
 * {@code locks}), never in the vault folder: that folder may be synced, and a sync service (or a
 * peer device) may delete a file there while it is held. On Linux and macOS the holder keeps its
 * lock on the deleted file, so the next process would create a new file, lock it and open the
 * vault as well. Nothing of the lock is written next to the vault. The lock file is named
 * {@code <key>.lock}, where {@code <key>} is the lower-case hex SHA-256 of the UTF-8 bytes of
 * {@code <real path of the vault's folder>/<vault file name>.lock} (the folder's
 * {@link Path#toRealPath}, so that two spellings of the same folder, e.g. through a symbolic
 * link, give the same lock). The file name is the one the folder lists, not the one that was typed:
 * where the file system ignores case, {@code Work.db} and {@code work.db} open the same file and
 * must be the same lock. A vault that does not exist yet has the name as given. That string is only
 * a key; no file of that name is created.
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
 * <b>No local folder, no lock.</b> If the local folder cannot be created or the lock file there
 * cannot be opened (an unusual setup, a read-only home), {@link #acquire} fails with
 * {@link VaultStorageException} ("Could not lock the vault: ...") instead of going on without a
 * lock, which would let a second process open the vault as well.
 * <p>
 * {@link #acquireFile} locks a given file by the same rules; the web app uses it for its
 * instance lock in its own local folder.
 */
public final class VaultLock implements AutoCloseable {

    /** Lock files held by this process (absolute, real folder); guarded by itself. */
    private static final Set<Path> HELD = new HashSet<>();

    /** Attempts to lock a vault whose stored name changes at that moment. */
    private static final int KEY_ATTEMPTS = 3;

    /** The folder of the local locks (below {@link LocalState}). */
    static Path localFolder() {
        return LocalState.forCurrentUser().below("locks").path();
    }

    private final Path lockFile;
    private final FileLock lock;
    private boolean closed;

    private VaultLock(Path lockFile, FileLock lock) {
        this.lockFile = lockFile;
        this.lock = lock;
    }

    /**
     * Locks a vault, whether its file exists or not. Creates the vault's folder (owner-only) if it
     * is missing, but nothing in it.
     *
     * @throws VaultInUseException   if another process (or another vault instance in this
     *                               process) already holds the lock
     * @throws VaultStorageException if the lock cannot be taken, also if the local folder cannot be used
     */
    public static VaultLock acquire(Path vaultFile) {
        for (int attempt = 1; ; attempt++) {
            VaultLock lock = lock(localFileOf(vaultFile));
            try {
                if (lock.lockFile.equals(localFileOf(vaultFile))) {
                    return lock;
                }
            } catch (RuntimeException | Error e) {
                lock.close();
                throw e;
            }
            // meanwhile another process created or renamed the file, under another spelling of the name
            lock.close();
            if (attempt == KEY_ATTEMPTS) {
                throw new VaultInUseException();
            }
        }
    }

    /** The local lock file of a vault; creates the vault's folder and the local folder if they are missing. */
    private static Path localFileOf(Path vaultFile) {
        try {
            Path key = key(vaultFile, true);
            Path folder = localFolder();
            createPrivateDirectories(folder);
            return folder.toRealPath().resolve(fileName(key));
        } catch (IOException | SecurityException | InvalidPathException e) {
            throw new VaultStorageException("Could not lock the vault: " + e.getMessage(), e);
        }
    }

    /** Whether two existing files have one lock: the same file under two spellings of one name, not two links to it. */
    static boolean sameLock(Path vaultFile, Path other) {
        return localFileOf(vaultFile).equals(localFileOf(other));
    }

    /**
     * Locks exactly this file (creating it owner-only if needed) by the rules of this class. Its
     * folder must exist and should be a local, private one, never a synced folder.
     *
     * @throws VaultInUseException   if another process (or this one) holds it
     * @throws VaultStorageException if it cannot be locked
     */
    public static VaultLock acquireFile(Path lockFile) {
        Path real;
        try {
            real = realFile(lockFile);
        } catch (IOException | SecurityException | InvalidPathException e) {
            throw new VaultStorageException("Could not lock the vault: " + e.getMessage(), e);
        }
        return lock(real);
    }

    private static VaultLock lock(Path file) {
        synchronized (HELD) {
            if (HELD.contains(file)) {
                throw new VaultInUseException(); // held by this process: do not touch the file
            }
            FileLock lock = tryLock(file);
            if (lock == null) {
                throw new VaultInUseException();
            }
            HELD.add(file);
            return new VaultLock(file, lock);
        }
    }

    /**
     * Whether some process - this one or another - currently holds the lock of this vault.
     * Takes the lock for a moment if it is free, and releases it again.
     */
    public static boolean isHeld(Path vaultFile) {
        Path localFile;
        try {
            Path folder = localFolder();
            if (!Files.isDirectory(folder)) {
                return false; // no lock was ever taken by this user
            }
            localFile = folder.toRealPath().resolve(fileName(key(vaultFile, false)));
        } catch (IOException | SecurityException | InvalidPathException e) {
            return false; // no vault folder (nobody can hold a lock for it), or no usable local folder
        }
        return isLockedFile(localFile);
    }

    /** Whether some process - this one or another - holds the lock of exactly this file ({@link #acquireFile}). */
    public static boolean isFileHeld(Path lockFile) {
        try {
            return isLockedFile(realFile(lockFile));
        } catch (IOException | SecurityException | InvalidPathException e) {
            return false; // no folder: nobody can hold a lock in it
        }
    }

    private static boolean isLockedFile(Path file) {
        synchronized (HELD) {
            if (HELD.contains(file)) {
                return true;
            }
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
    }

    /**
     * The key of a vault: {@code <real path of its folder>/<file name>.lock} (see the class
     * comment). The real path makes two spellings of the same folder the same key.
     */
    private static Path key(Path vaultFile, boolean createFolder) throws IOException {
        Path absolute = vaultFile.toAbsolutePath().normalize();
        Path folder = absolute.getParent();
        if (createFolder) {
            createPrivateDirectories(folder);
        }
        Path realFolder = folder.toRealPath();
        return realFolder.resolve(storedName(realFolder.resolve(absolute.getFileName())) + ".lock");
    }

    /**
     * The name under which the folder lists this file; the given one if it does not exist, or if the folder
     * cannot be listed.
     */
    private static String storedName(Path file) {
        String given = file.getFileName().toString();
        if (!Files.exists(file)) {
            return given;
        }
        List<String> listed = new ArrayList<>();
        try (DirectoryStream<Path> files = Files.newDirectoryStream(file.getParent())) {
            for (Path entry : files) {
                String name = entry.getFileName().toString();
                if (name.equals(given)) {
                    return given;
                }
                listed.add(name);
            }
        } catch (IOException | DirectoryIteratorException | SecurityException e) {
            return given;
        }
        return storedName(given, listed, name -> {
            try {
                return Files.isSameFile(file.resolveSibling(name), file);
            } catch (IOException | SecurityException e) {
                return false; // deleted meanwhile, or not readable: another file
            }
        });
    }

    /**
     * The listed name that opens the same file as {@code given}, which is not listed itself: first one that differs
     * only in case (a link beside it is the same file as well), else the first of any other name (a short name on
     * Windows, another Unicode form); {@code given} if there is none.
     */
    static String storedName(String given, List<String> listed, Predicate<String> sameFile) {
        return listed.stream().filter(name -> name.equalsIgnoreCase(given)).sorted().filter(sameFile).findFirst()
                .or(() -> listed.stream().sorted().filter(sameFile).findFirst())
                .orElse(given);
    }

    /** The name of a vault's local lock file: hex SHA-256 of its key, then {@code .lock}. */
    private static String fileName(Path key) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(key.toString().getBytes(UTF_8));
            return HexFormat.of().formatHex(digest) + ".lock";
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is missing", e);
        }
    }

    /** The file with the real path of its folder (which must exist). */
    private static Path realFile(Path file) throws IOException {
        Path absolute = file.toAbsolutePath().normalize();
        return absolute.getParent().toRealPath().resolve(absolute.getFileName());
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
     * The local sync configuration of the locked vault (concept folder-sync 3.1):
     * {@code <local folder>/sync/<sha256>.json}, {@code <sha256>} as for the lock file. Not created here.
     */
    Path syncConfig() {
        String name = lockFile.getFileName().toString();
        String stem = name.endsWith(".lock") ? name.substring(0, name.length() - ".lock".length()) : name;
        return lockFile.getParent().resolveSibling("sync").resolve(stem + ".json");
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
