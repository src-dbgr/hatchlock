package com.sam.key.vault;

import java.io.IOException;
import java.nio.file.DirectoryStream;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Clock;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.regex.Pattern;

/**
 * The folder that holds the vaults: one file {@code <name>.db} per vault.
 * <p>
 * Names are restricted to {@code a-z 0-9 - _} (1-40 characters), so a name can never
 * become a path ("..", "/", drive letters) or clash with case-insensitive file systems.
 * <p>
 * {@link #rename}, {@link #delete} and {@link #backup} manage vault files. Renaming and
 * deleting take the vault's lock (see {@link VaultLock}) while they move the file, so they
 * fail with {@link VaultLock.VaultInUseException} for a vault that is open anywhere,
 * including in this process ({@link SwitchableVault} handles its current vault itself).
 * Deleting never destroys data: the file is moved to {@code .trash/}.
 */
public final class VaultDirectory {

    public static final String DEFAULT_NAME = "vault";
    static final String SUFFIX = ".db";
    static final String TRASH = ".trash";
    private static final Pattern NAME = Pattern.compile("[a-z0-9][a-z0-9_-]{0,39}");
    private static final DateTimeFormatter TIMESTAMP = DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss'Z'")
            .withZone(ZoneOffset.UTC);

    private final Path directory;
    private final Clock clock;

    public VaultDirectory(Path directory) {
        this(directory, Clock.systemUTC());
    }

    VaultDirectory(Path directory, Clock clock) {
        this.directory = directory.toAbsolutePath().normalize();
        this.clock = clock;
    }

    public Path path() {
        return directory;
    }

    /**
     * @throws IllegalArgumentException if the name is not allowed
     */
    public static String requireValidName(String name) {
        if (name == null || !NAME.matcher(name).matches()) {
            throw new IllegalArgumentException("A vault name has 1-40 characters: a-z, 0-9, - and _, starting with a letter or digit");
        }
        return name;
    }

    public Path fileOf(String name) {
        return directory.resolve(requireValidName(name) + SUFFIX);
    }

    public boolean exists(String name) {
        return Files.isRegularFile(fileOf(name));
    }

    /** Names of all vault files in the directory, sorted. Files with other names are ignored. */
    public List<String> names() {
        List<String> names = new ArrayList<>();
        if (!Files.isDirectory(directory)) {
            return names;
        }
        try (DirectoryStream<Path> files = Files.newDirectoryStream(directory, "*" + SUFFIX)) {
            for (Path file : files) {
                String fileName = file.getFileName().toString();
                String name = fileName.substring(0, fileName.length() - SUFFIX.length());
                if (NAME.matcher(name).matches() && Files.isRegularFile(file)) {
                    names.add(name);
                }
            }
        } catch (IOException e) {
            throw new VaultStorageException("Cannot list the vaults in " + directory, e);
        }
        names.sort(null);
        return names;
    }

    /**
     * Renames a vault that is not open anywhere (atomic move of {@code <from>.db}).
     *
     * @throws NoSuchElementException               if {@code from} does not exist
     * @throws SwitchableVault.VaultExistsException if {@code to} exists already
     * @throws VaultLock.VaultInUseException        if either name is open in an instance
     * @throws IllegalArgumentException             if a name is invalid or both are the same
     */
    public void rename(String from, String to) {
        if (!exists(from)) { // checked before taking the lock, which would create a lock file
            throw new NoSuchElementException("There is no vault named " + from);
        }
        try (VaultLock fromLock = VaultLock.acquire(fileOf(from))) {
            renameLocked(from, to, fromLock).close();
        }
    }

    /**
     * Renames a vault whose lock the caller holds. On success the lock file of {@code from}
     * is deleted (the caller still closes {@code fromLock}) and the lock of {@code to} is
     * returned, held; on failure nothing has changed.
     */
    VaultLock renameLocked(String from, String to, VaultLock fromLock) {
        requireValidName(from);
        requireValidName(to);
        if (from.equals(to)) {
            throw new IllegalArgumentException("The new name is the old name");
        }
        Path source = fileOf(from);
        if (!Files.isRegularFile(source)) {
            throw new NoSuchElementException("There is no vault named " + from);
        }
        Path target = fileOf(to);
        VaultLock toLock = VaultLock.acquire(target); // nobody may create or open "to" meanwhile
        boolean done = false;
        try {
            if (Files.exists(target)) {
                throw new SwitchableVault.VaultExistsException(to);
            }
            requireNoHotJournal(source);
            Files.move(source, target, StandardCopyOption.ATOMIC_MOVE);
            fromLock.deleteLockFile();
            done = true;
            return toLock;
        } catch (IOException e) {
            throw new VaultStorageException("Cannot rename the vault " + from + " to " + to + ": " + e.getMessage(), e);
        } finally {
            if (!done) {
                if (!Files.exists(target)) {
                    toLock.deleteLockFile();
                }
                toLock.close();
            }
        }
    }

    /**
     * Moves a vault that is not open anywhere to {@code <directory>/.trash/<name>-<UTC timestamp>.db}
     * (owner-only folder). Nothing is overwritten or destroyed; the file can be opened from
     * there with {@code --vault <file>} or moved back.
     *
     * @return the file in the trash
     * @throws NoSuchElementException        if there is no such vault
     * @throws VaultLock.VaultInUseException if the vault is open in an instance
     */
    public Path delete(String name) {
        Path source = fileOf(name);
        if (!Files.isRegularFile(source)) {
            throw new NoSuchElementException("There is no vault named " + name);
        }
        try (VaultLock lock = VaultLock.acquire(source)) {
            if (!Files.isRegularFile(source)) {
                throw new NoSuchElementException("There is no vault named " + name);
            }
            requireNoHotJournal(source);
            Path trash = directory.resolve(TRASH);
            createPrivateDirectory(trash);
            String stamp = TIMESTAMP.format(clock.instant());
            for (int attempt = 1; ; attempt++) {
                Path target = trash.resolve(name + "-" + stamp + (attempt == 1 ? "" : "-" + attempt) + SUFFIX);
                if (Files.exists(target)) {
                    continue;
                }
                Files.move(source, target, StandardCopyOption.ATOMIC_MOVE);
                lock.deleteLockFile();
                return target;
            }
        } catch (IOException e) {
            throw new VaultStorageException("Cannot move the vault " + name + " to the trash: " + e.getMessage(), e);
        }
    }

    /**
     * Writes a consistent copy of a vault to {@code <targetDirectory>/<name>-<UTC timestamp>.db}
     * (permissions 600). Works while the vault is open, in this instance or another one. The
     * copy is a complete vault: open it with {@code --vault <file>}, with the master
     * passphrase (and key file) the vault had at the time of the backup.
     *
     * @return the backup file
     * @throws NoSuchElementException   if there is no such vault
     * @throws IllegalArgumentException if a backup with that name exists already
     */
    public Path backup(String name, Path targetDirectory) {
        Path source = fileOf(name);
        if (!Files.isRegularFile(source)) {
            throw new NoSuchElementException("There is no vault named " + name);
        }
        Path folder = targetDirectory.toAbsolutePath().normalize();
        try {
            createPrivateDirectory(folder);
        } catch (IOException e) {
            throw new VaultStorageException("Cannot create the backup folder " + folder, e);
        }
        String stamp = TIMESTAMP.format(clock.instant());
        for (int attempt = 1; ; attempt++) { // several backups within one second get a counter
            Path target = folder.resolve(name + "-" + stamp + (attempt == 1 ? "" : "-" + attempt) + SUFFIX);
            if (!Files.exists(target)) {
                new VaultRepository(source).backupTo(target); // never overwrites (fails if created meanwhile)
                return target;
            }
        }
    }

    /**
     * A journal next to the database means an interrupted transaction that SQLite rolls back
     * on the next open. Moving the database without it would lose that rollback.
     */
    private static void requireNoHotJournal(Path vaultFile) {
        if (Files.exists(vaultFile.resolveSibling(vaultFile.getFileName() + "-journal"))) {
            throw new VaultStorageException("The vault " + vaultFile + " has an unfinished transaction; open it once first");
        }
    }

    private static void createPrivateDirectory(Path path) throws IOException {
        if (Files.isDirectory(path)) {
            return;
        }
        try {
            Files.createDirectories(path, PosixFilePermissions.asFileAttribute(VaultRepository.DIRECTORY_PERMISSIONS));
        } catch (UnsupportedOperationException e) {
            Files.createDirectories(path);
        } catch (FileAlreadyExistsException ignored) {
            // created concurrently
        }
    }

    /**
     * Splits a vault file given on the command line into directory and name.
     *
     * @throws IllegalArgumentException if the file name is not {@code <valid name>.db}
     */
    public static VaultDirectory.Location locate(Path file) {
        Path absolute = file.toAbsolutePath().normalize();
        String fileName = absolute.getFileName().toString();
        if (!fileName.endsWith(SUFFIX)) {
            throw new IllegalArgumentException("A vault file must end with " + SUFFIX + ": " + file);
        }
        String name = fileName.substring(0, fileName.length() - SUFFIX.length());
        requireValidName(name);
        return new Location(new VaultDirectory(absolute.getParent()), name);
    }

    public record Location(VaultDirectory directory, String name) {
    }
}
