package app.hatchlock.vault;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.DirectoryStream;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Function;
import java.util.regex.Pattern;

/**
 * The folder that holds the vaults: one file {@code <name>.db} per vault, the trash folder
 * {@value #TRASH} and the default backup folder {@value #BACKUP_FOLDER}. Vault locks live in a
 * local folder outside it (see {@link VaultLock}).
 * <p>
 * Names are restricted to {@code a-z 0-9 - _} (1-40 characters), so a name can never
 * become a path ("..", "/", drive letters) or clash with case-insensitive file systems.
 * <p>
 * {@link #rename}, {@link #delete} and {@link #backup} manage vault files that are not open
 * in this process. Renaming and deleting take the vault's lock while they move the file, so
 * they fail with {@link VaultInUseException} for a vault that is open in any instance,
 * including this one: {@link SwitchableVault} renames its current vault itself (with the
 * lock it holds) and refuses to delete it. A backup takes no lock and works on an open
 * vault. Deleting never destroys data: the file is moved to {@value #TRASH}.
 * <p>
 * {@link #restore} takes a vault file from anywhere (a backup, a file from the trash, a sync
 * conflict copy) in under a new name, as a copy; {@link #conflictCopies} lists the other
 * {@code .db} files of the folder, which sync services leave as conflict copies and which are
 * never listed or changed as vaults.
 */
public final class VaultDirectory {

    public static final String DEFAULT_NAME = "vault";
    static final String SUFFIX = ".db";
    /** Folder inside the vault directory that receives deleted vaults. */
    public static final String TRASH = ".trash";
    /** Default folder inside the vault directory for backups (web app and command line). */
    public static final String BACKUP_FOLDER = "backups";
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

    /** {@code <directory>/backups}, where backups go unless the user chooses another folder. */
    public Path backupFolder() {
        return directory.resolve(BACKUP_FOLDER);
    }

    /** {@code <directory>/.trash}, where {@link #delete} moves vaults. */
    public Path trashFolder() {
        return directory.resolve(TRASH);
    }

    /**
     * @throws VaultNotFoundException if there is no vault with this name
     */
    public void requireExists(String name) {
        if (!exists(name)) {
            throw new VaultNotFoundException(name);
        }
    }

    /**
     * @throws IllegalArgumentException if the name is not allowed
     */
    public static String requireValidName(String name) {
        if (name == null || !NAME.matcher(name).matches()) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.VAULT_NAME_INVALID,
                    "A vault name has 1-40 characters: a-z, 0-9, - and _, starting with a letter or digit",
                    name == null ? Map.of() : Map.of("name", name));
        }
        return name;
    }

    public Path fileOf(String name) {
        return directory.resolve(requireValidName(name) + SUFFIX);
    }

    public boolean exists(String name) {
        return Files.isRegularFile(fileOf(name));
    }

    /**
     * Names of all vault files in the directory, sorted. Files with other names (lock files,
     * journals, anything else) and folders are ignored.
     */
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
     * @throws VaultNotFoundException   if {@code from} does not exist
     * @throws VaultExistsException     if {@code to} exists already
     * @throws VaultInUseException      if either name is open in an instance
     * @throws IllegalArgumentException if a name is invalid or both are the same
     */
    public void rename(String from, String to) {
        if (requireValidName(to).equals(from)) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.SAME_NAME,
                    "The new name is the old name");
        }
        requireExists(from); // checked before taking the lock
        // the source first: if it is in use, the new name is not locked at all
        try (VaultLock fromLock = VaultLock.acquire(fileOf(from));
             VaultLock toLock = lockNewName(to)) {
            renameLocked(from, to, fromLock, toLock);
        }
    }

    /**
     * Takes the lock of a name that a vault is about to get, so that nobody creates or opens
     * it meanwhile, and checks that no vault has it. Nothing else changes, so a caller can do
     * this before anything it would have to undo.
     *
     * @throws VaultInUseException if another instance holds the name
     * @throws VaultExistsException if a vault with this name exists
     */
    VaultLock lockNewName(String name) {
        requireNewName(name);
        VaultLock lock = VaultLock.acquire(fileOf(name));
        if (exists(name)) {
            lock.close();
            throw new VaultExistsException(name);
        }
        return lock;
    }

    /**
     * Renames a vault while the caller holds both locks (the one of {@code to} from
     * {@link #lockNewName}); the caller still closes both locks. The local sync files go with it
     * ({@link DeviceIdentity#follow}; an error there is no failure). On failure nothing has changed.
     */
    void renameLocked(String from, String to, VaultLock fromLock, VaultLock toLock) {
        requireValidName(from);
        requireValidName(to);
        if (from.equals(to)) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.SAME_NAME,
                    "The new name is the old name");
        }
        Path source = fileOf(from);
        if (!Files.isRegularFile(source)) {
            throw new VaultNotFoundException(from);
        }
        Path target = fileOf(to);
        if (Files.exists(target)) {
            throw new VaultExistsException(to);
        }
        requireNoHotJournal(from);
        try {
            Files.move(source, target, StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException e) {
            throw new VaultStorageException("Cannot rename the vault " + from + " to " + to + ": " + e.getMessage(), e);
        }
        DeviceIdentity.follow(fromLock.syncConfig(), toLock.syncConfig());
    }

    /**
     * Moves a vault that is not open anywhere to {@code <directory>/.trash/<name>-<UTC timestamp>.db}
     * (owner-only folder). Nothing is overwritten or destroyed; the file can be opened from
     * there with {@code --vault <file>} or moved back.
     *
     * @return the file in the trash
     * @throws VaultNotFoundException if there is no such vault
     * @throws VaultInUseException    if the vault is open in an instance
     */
    public Path delete(String name) {
        Path source = fileOf(name);
        requireExists(name);
        try (VaultLock lock = VaultLock.acquire(source)) {
            requireExists(name);
            requireNoHotJournal(name);
            Path trash = trashFolder();
            createPrivateDirectory(trash);
            String stamp = TIMESTAMP.format(clock.instant());
            for (int attempt = 1; ; attempt++) {
                Path target = trash.resolve(name + "-" + stamp + (attempt == 1 ? "" : "-" + attempt) + SUFFIX);
                if (Files.exists(target)) {
                    continue;
                }
                Files.move(source, target, StandardCopyOption.ATOMIC_MOVE);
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
     * @throws VaultNotFoundException   if there is no such vault
     * @throws IllegalArgumentException if a backup with that name exists already
     */
    public Path backup(String name, Path targetDirectory) {
        Path source = fileOf(name);
        requireExists(name);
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
     * A {@code .db} file in the vault folder whose name is no vault name, so it is not one of the
     * vaults: typically a copy that a sync service made when two computers changed the vault at
     * the same time ({@code vault (conflicted copy 2026-12-24).db} of Dropbox,
     * {@code vault 2.db} of iCloud Drive, {@code vault-LAPTOP.db} of OneDrive,
     * {@code vault.sync-conflict-20261224-101500-ABCDEFG.db} of Syncthing). Changes made in it are
     * not in the vault.
     *
     * @param file  the file
     * @param vault the vault whose name the file name starts with (the longest such name), or
     *              null: probably the vault it is a copy of
     */
    public record ConflictCopy(Path file, String vault) {
    }

    /**
     * The other {@code .db} files of the folder (not in subfolders, not hidden), sorted by name,
     * as possible sync conflict copies. A copy whose name is a valid vault name (OneDrive's
     * {@code vault-laptop.db} from a computer named in lower case) is a vault of its own here. Only names are read: nothing is opened (a cloud
     * placeholder is not downloaded) and nothing is changed; the user decides, and takes one in
     * with {@link #restore}.
     */
    public List<ConflictCopy> conflictCopies() {
        List<ConflictCopy> copies = new ArrayList<>();
        if (!Files.isDirectory(directory)) {
            return copies;
        }
        List<String> vaults = names();
        try (DirectoryStream<Path> files = Files.newDirectoryStream(directory, "*" + SUFFIX)) {
            for (Path file : files) {
                String fileName = file.getFileName().toString();
                String stem = fileName.substring(0, fileName.length() - SUFFIX.length());
                if (NAME.matcher(stem).matches() || fileName.startsWith(".")
                        || !Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
                    continue;
                }
                copies.add(new ConflictCopy(file, copyOf(stem, vaults)));
            }
        } catch (IOException e) {
            throw new VaultStorageException("Cannot list the files in " + directory, e);
        }
        copies.sort(java.util.Comparator.comparing(copy -> copy.file().getFileName().toString()));
        return copies;
    }

    /**
     * The longest vault name that {@code stem} starts with, followed by a character no vault name
     * has (a space, a dot, a bracket), or by {@code -} and a rest with an upper-case letter
     * (OneDrive's {@code -<COMPUTER>}).
     */
    static String copyOf(String stem, List<String> vaults) {
        String best = null;
        for (String vault : vaults) {
            if (!stem.startsWith(vault) || stem.length() == vault.length()) {
                continue;
            }
            char next = stem.charAt(vault.length());
            boolean nameCharacter = next >= 'a' && next <= 'z' || next >= '0' && next <= '9' || next == '_' || next == '-';
            boolean computerName = next == '-' && !stem.substring(vault.length()).equals(stem.substring(vault.length())
                    .toLowerCase(java.util.Locale.ROOT));
            if ((!nameCharacter || computerName) && (best == null || vault.length() > best.length())) {
                best = vault;
            }
        }
        return best;
    }

    /**
     * A vault name for a file to restore: its file name in lower case, every run of characters
     * that no vault name has replaced by {@code -}, trimmed to 40 characters
     * ({@code vault (conflicted copy 2026-12-24).db} becomes {@code vault-conflicted-copy-2026-12-24}).
     * Empty if nothing usable is left.
     */
    public static java.util.Optional<String> suggestedName(Path file) {
        String fileName = file.getFileName() == null ? "" : file.getFileName().toString();
        String stem = fileName.endsWith(SUFFIX) ? fileName.substring(0, fileName.length() - SUFFIX.length()) : fileName;
        // a copy's suffix (a backup's time) is dropped: vault-20261206T101500Z.db becomes "vault"
        stem = COPY_SUFFIX.matcher(stem).replaceFirst("");
        String name = stem.toLowerCase(java.util.Locale.ROOT).replaceAll("[^a-z0-9_-]+", "-");
        name = name.replaceAll("^[-_]+", "");
        if (name.length() > 40) {
            name = name.substring(0, 40);
        }
        name = name.replaceAll("[-_]+$", "");
        return NAME.matcher(name).matches() ? java.util.Optional.of(name) : java.util.Optional.empty();
    }

    /**
     * Takes a vault file in as the vault {@code name} of this folder: a consistent copy
     * ({@code VACUUM INTO} through a read-only connection, so the source is never changed, also
     * while another program has it open), verified ({@code integrity_check}, the same format, a
     * schema with only the vault's tables, the vault metadata readable), then put in place under
     * the new name's lock with an operation that fails if the name exists. The source's format is
     * read from its header first, before SQLite opens it; a source with an unfinished
     * transaction or in write-ahead-logging mode is refused, as SQLite would have to change
     * it to read it. The source
     * stays where it is. A backup restored this way opens with the master passphrase (and key
     * file) the vault had when the backup was made.
     *
     * @return the new vault file
     * @throws VaultExistsException     if a vault with this name exists
     * @throws VaultInUseException      if another instance holds the name
     * @throws VaultTooNewException     if the file has a newer format than this version reads
     * @throws IllegalArgumentException if the name is invalid, or the source is no vault file
     *                                  this version can read
     */
    public Path restore(Path source, String name) {
        return restore(source, name, () -> {
        });
    }

    /** {@link #restore}, running {@code beforeCommit} right before the copy is put in place (tests). */
    Path restore(Path source, String name, Runnable beforeCommit) {
        requireNewName(name);
        Path from = source.toAbsolutePath().normalize();
        requireReadableSource(from, "restore the copy", IllegalArgumentException::new);
        try {
            createPrivateDirectory(directory);
        } catch (IOException e) {
            throw new VaultStorageException("Cannot create the vault folder " + directory, e);
        }
        try (VaultLock lock = lockNewName(name)) {
            return putInPlace(from, name, beforeCommit);
        }
    }

    /**
     * For the name of a new vault, whose lock the caller holds.
     *
     * @throws VaultStorageException if an earlier vault of this name left an unfinished transaction
     */
    void requireNoJournalLeft(String name) {
        Path journal = fileOf(name).resolveSibling(name + SUFFIX + "-journal");
        if (isHotJournal(journal)) { // SQLite would play it into the new vault
            throw new VaultStorageException("An earlier vault of this name left an unfinished transaction (" + journal
                    + "). Move that file away, or choose another name.");
        }
    }

    /**
     * The second half of {@link #restore}, for a readable source, while the caller holds the lock of the new name.
     *
     * @throws VaultExistsException if a vault with this name appeared meanwhile; it is not touched
     */
    Path putInPlace(Path from, String name, Runnable beforeCommit) {
        requireNoJournalLeft(name);
        Path temporary = directory.resolve("." + name + "-restore-" + java.util.UUID.randomUUID() + ".tmp");
        try {
            new VaultRepository(from).backupTo(temporary);
            VaultRepository copy = new VaultRepository(temporary);
            copy.requireIntact();
            if (copy.loadMetadata().isEmpty()) {
                throw new IllegalArgumentException(from + " is not a Hatchlock vault (it has no vault data)");
            }
            Path target = fileOf(name);
            beforeCommit.run();
            commitWithoutReplacing(temporary, target, name);
            return target;
        } catch (VaultCorruptedException e) {
            throw new IllegalArgumentException(from + " is not a valid vault: " + e.getMessage(), e);
        } catch (IOException e) {
            throw new VaultStorageException("Cannot restore " + from + " as " + name + ": " + e.getMessage(), e);
        } finally {
            deleteQuietly(temporary);
            deleteQuietly(temporary.resolveSibling(temporary.getFileName() + "-journal"));
        }
    }

    /**
     * Checks a vault file to be read as a copy ({@link #restore}, a merge): a regular file of this
     * format, read from its header before SQLite opens it, without write-ahead logging and without an
     * unfinished transaction, which SQLite would have to change to read it.
     *
     * @param what what the user does with the file afterwards, for the message about a -journal file
     * @param unfinished makes the exception for an unfinished transaction from that message
     * @throws VaultTooNewException     if the file has a newer format than this version reads
     * @throws IllegalArgumentException if the file is no vault file this version can read
     */
    static void requireReadableSource(Path from, String what, Function<String, RuntimeException> unfinished) {
        if (!Files.isRegularFile(from)) {
            throw new IllegalArgumentException("There is no file " + from);
        }
        java.util.Optional<VaultRepository.Header> header = VaultRepository.header(from);
        if (header.isEmpty()) {
            throw new IllegalArgumentException(from + " is not a vault file");
        }
        int version = header.get().version();
        if (version > VaultRepository.SCHEMA_VERSION) {
            throw new VaultTooNewException(version);
        }
        if (version > 0 && version < VaultRepository.SCHEMA_VERSION) {
            throw new IllegalArgumentException(VaultRepository.olderFormat(version).getMessage());
        }
        if (!VaultRepository.isVaultVersion(version) || header.get().wal()) {
            throw new IllegalArgumentException(from + " is not a Hatchlock vault");
        }
        if (isHotJournal(from.resolveSibling(from.getFileName() + "-journal"))) {
            throw unfinished.apply(from + " has an unfinished transaction (a -journal file next to it), so it"
                    + " cannot be read without changing it. Copy it together with its -journal file to another folder,"
                    + " under a vault name (e.g. copy.db and copy.db-journal), open that copy once with --vault, then"
                    + " " + what + ".");
        }
    }

    /**
     * Puts {@code temporary} in place as {@code target} only if {@code target} does not exist,
     * in one step: a hard link fails if the name exists (a rename would replace it on Linux and
     * macOS). Where hard links are not supported (FAT, some network shares), a move without
     * {@code REPLACE_EXISTING}, which also refuses an existing target, under the name's lock.
     */
    private static void commitWithoutReplacing(Path temporary, Path target, String name) throws IOException {
        try {
            Files.createLink(target, temporary);
            deleteQuietly(temporary); // the vault is in place; a left-over temporary name is removed in finally
            return;
        } catch (FileAlreadyExistsException e) {
            throw new VaultExistsException(name);
        } catch (UnsupportedOperationException | java.nio.file.FileSystemException e) {
            // no hard links here: fall through
        }
        try {
            Files.move(temporary, target);
        } catch (FileAlreadyExistsException e) {
            throw new VaultExistsException(name);
        }
    }

    private static void deleteQuietly(Path file) {
        try {
            Files.deleteIfExists(file);
        } catch (IOException ignored) {
            // an owner-only leftover with a dot name; never listed as a vault
        }
    }

    /**
     * A hot journal next to the database means an interrupted transaction that SQLite rolls
     * back on the next open. Moving the database without it would lose that rollback.
     *
     * @throws UnfinishedTransactionException if there is one
     */
    private void requireNoHotJournal(String name) {
        Path vaultFile = fileOf(name);
        if (isHotJournal(vaultFile.resolveSibling(vaultFile.getFileName() + "-journal"))) {
            throw new UnfinishedTransactionException(name);
        }
    }

    /**
     * Whether SQLite would roll this journal back (called while the vault's lock is held, so no
     * transaction is running on it): it exists and its first byte is not zero. An empty or
     * zeroed journal is ignored by SQLite and never goes away by opening the vault, so it must
     * not block anything.
     */
    static boolean isHotJournal(Path journal) {
        try (InputStream in = Files.newInputStream(journal, LinkOption.NOFOLLOW_LINKS)) {
            int first = in.read();
            return first > 0;
        } catch (NoSuchFileException e) {
            return false;
        } catch (IOException e) {
            return true; // cannot tell: the safe answer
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
     * Splits a vault file given on the command line into directory and name. A file whose name
     * is a vault name ({@code <name>.db}) is that vault of its folder (it may not exist yet:
     * {@code hatch init} creates it). Any other existing {@code .db} file, for example a backup
     * ({@code vault-20261206T101500Z.db}), is opened as it is, by its path: the
     * location then carries the file ({@link Location#explicitFile()}), and operations that need a
     * vault name (create, rename, the vault menu of the browser app) are not available for it.
     *
     * @throws IllegalArgumentException if the file name does not end with {@code .db}, or it is no vault
     *                                  name and the file does not exist
     */
    public static VaultDirectory.Location locate(Path file) {
        Path absolute = file.toAbsolutePath().normalize();
        String fileName = absolute.getFileName().toString();
        if (!fileName.endsWith(SUFFIX)) {
            throw new IllegalArgumentException("A vault file must end with " + SUFFIX + ": " + file);
        }
        String name = fileName.substring(0, fileName.length() - SUFFIX.length());
        if (NAME.matcher(name).matches()) {
            return new Location(new VaultDirectory(absolute.getParent()), name);
        }
        if (!Files.isRegularFile(absolute)) {
            throw new IllegalArgumentException("There is no vault file " + absolute + ". A new vault needs a name of 1-40"
                    + " characters: a-z, 0-9, - and _, starting with a letter or digit.");
        }
        return new Location(new VaultDirectory(absolute.getParent()), name, absolute);
    }

    /**
     * Where a command works: a vault of a folder, by name, or (with {@code explicitFile}) an
     * existing vault file whose name is no vault name, by its path.
     *
     * @param name         the vault name; for an explicit file the file name without {@code .db}
     * @param explicitFile the file given by path whose name is no vault name, else null
     */
    public record Location(VaultDirectory directory, String name, Path explicitFile) {

        public Location(VaultDirectory directory, String name) {
            this(directory, name, null);
        }

        /** The vault file. */
        public Path file() {
            return explicitFile != null ? explicitFile : directory.fileOf(name);
        }
    }

    /** A backup or a vault in the trash: {@code <name>-<UTC time>[-<k>].db}. */
    private static final Pattern TIMESTAMPED_COPY = Pattern.compile("(.+)-\\d{8}T\\d{6}Z(-\\d+)?\\.db");

    /**
     * Whether a file is a copy that Hatchlock made, wherever it lies: its name is that of a backup
     * or a vault in the trash ({@code <name>-<UTC time>[-<k>].db}, which is never a vault name: it
     * has upper-case letters), also in a folder the user chose for it
     * ({@code hatch vaults backup <name> <folder>}); or it lies in a folder
     * named {@code .trash} (in any case). Such a file is opened read-only, without a lock file, and
     * never updated (concept 15.4). A vault that merely lies in a folder called {@code backups}
     * (a live vault under a vault name) is not a copy.
     */
    /** The suffix of a copy's stem: a backup's UTC time, with an optional counter. */
    private static final Pattern COPY_SUFFIX = Pattern.compile("-\\d{8}T\\d{6}Z(-\\d+)?$");

    /**
     * A name for a new vault (create, rename, restore): a valid vault name that does not look like
     * the name of a copy, since such a file would be opened as a copy, read-only.
     *
     * @throws IllegalArgumentException if not
     */
    public static String requireNewName(String name) {
        requireValidName(name);
        if (TIMESTAMPED_COPY.matcher(name + SUFFIX).matches()) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.VAULT_NAME_OF_COPY,
                    "\"" + name + "\" looks like the name of a copy that Hatchlock saves, which opens read-only. Choose"
                    + " another name.", Map.of("name", name));
        }
        return name;
    }

    public static boolean isCopy(Path file) {
        Path absolute = file.toAbsolutePath().normalize();
        Path folder = absolute.getParent();
        if (absolute.getFileName() == null) {
            return false;
        }
        String name = absolute.getFileName().toString();
        if (TIMESTAMPED_COPY.matcher(name).matches()) {
            return true;
        }
        return folder != null && folder.getFileName() != null && folder.getFileName().toString().equalsIgnoreCase(TRASH)
                && name.endsWith(SUFFIX);
    }

    /**
     * The copies of the vault {@code name} in {@code backups/} of this folder: backups
     * ({@code <name>-<UTC time>.db}), sorted by name. They open with the master passphrase (and key file) the vault had when they were
     * made. Only names are read.
     */
    public List<Path> backupsOf(String name) {
        requireValidName(name);
        Path folder = backupFolder();
        List<Path> copies = new ArrayList<>();
        if (!Files.isDirectory(folder, LinkOption.NOFOLLOW_LINKS)) {
            return copies;
        }
        try (DirectoryStream<Path> files = Files.newDirectoryStream(folder, name + "-*" + SUFFIX)) {
            for (Path file : files) {
                java.util.regex.Matcher timestamped = TIMESTAMPED_COPY.matcher(file.getFileName().toString());
                boolean ofThisVault = timestamped.matches() && timestamped.group(1).equals(name);
                if (ofThisVault && Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
                    copies.add(file);
                }
            }
        } catch (IOException e) {
            return List.of();
        }
        copies.sort(null);
        return copies;
    }

    /**
     * Moves a conflict copy ({@link #conflictCopies}) into {@code .trash/} like {@link #moveToTrash}, but only while
     * no instance has it open and without an unfinished transaction, as {@link #delete} does for a vault: its lock is
     * held while the file moves. Where the file system ignores case, a name like {@code Work.db} is listed as a copy
     * but is the vault {@code work}, with the same lock ({@link VaultLock}). A file that is a vault under another name
     * by a link needs that vault's lock as well.
     *
     * @param sha256 the hash of the file that was merged ({@link MergeOutcome#sha256}): a sync service may have
     *               replaced the file since, and changes that nobody merged must not end up in the trash
     * @return the file in the trash
     * @throws IllegalArgumentException       if the file does not exist
     * @throws VaultInUseException            if an instance has the file open, under either name
     * @throws CopyUnfinishedException        if there is a hot journal next to it
     * @throws UnfinishedTransactionException if there is one next to the vault it is under another name
     * @throws CopyChangedException           if it is not the file that was merged
     */
    public Path trashConflictCopy(Path copy, String sha256) {
        return trashConflictCopy(copy, sha256, () -> {
        });
    }

    /** What a test does between the reading of the file and its move. */
    @FunctionalInterface
    interface Meanwhile {
        void run() throws IOException;
    }

    /** {@link #trashConflictCopy}, running {@code meanwhile} right after the file was read (tests). */
    Path trashConflictCopy(Path copy, String sha256, Meanwhile meanwhile) {
        Path source = copy.toAbsolutePath().normalize();
        if (!Files.isRegularFile(source, LinkOption.NOFOLLOW_LINKS)) {
            throw new IllegalArgumentException("There is no file " + source);
        }
        String vault = vaultOfSameFile(source);
        try (VaultLock copyLock = VaultLock.acquire(source);
             VaultLock vaultLock = vault == null || VaultLock.sameLock(source, fileOf(vault)) ? null
                     : VaultLock.acquire(fileOf(vault))) {
            if (vault != null) {
                requireNoHotJournal(vault); // first: where case is ignored, both names have one journal
            }
            // before the copy's own journal: its message leaves the move to the user, which fits the merged file only
            requireSameFile(source, sha256, meanwhile);
            String name = source.getFileName().toString();
            if (isHotJournal(source.resolveSibling(name + "-journal"))) {
                throw new CopyUnfinishedException(name);
            }
            return moveToTrash(source);
        }
    }

    /** The file is hashed, and must be the same one (not replaced by a rename, not written) right after that. */
    private static void requireSameFile(Path file, String sha256, Meanwhile meanwhile) {
        String name = file.getFileName().toString();
        try {
            BasicFileAttributes before = attributes(file);
            if (before.size() > SqliteVault.MAX_MERGE_FILE || !sha256(file).equals(sha256)) {
                throw new CopyChangedException(name);
            }
            meanwhile.run();
            BasicFileAttributes after = attributes(file);
            if (!Objects.equals(before.fileKey(), after.fileKey()) || before.size() != after.size()
                    || !before.lastModifiedTime().equals(after.lastModifiedTime())) {
                throw new CopyChangedException(name);
            }
        } catch (IOException e) {
            throw new VaultStorageException("Cannot read " + file + ": " + e.getMessage(), e);
        }
    }

    private static BasicFileAttributes attributes(Path file) throws IOException {
        return Files.readAttributes(file, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
    }

    /** SHA-256 of a file as 64 hex digits, read through one buffer (the app never frees memory while it runs). */
    static String sha256(Path file) throws IOException {
        try (InputStream in = Files.newInputStream(file)) {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] buffer = new byte[64 * 1024];
            for (int n; (n = in.read(buffer)) > 0; ) {
                digest.update(buffer, 0, n);
            }
            return HexFormat.of().formatHex(digest.digest());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * The vault that a file of this folder is under another name, or null: one that is the same file (a link), or the
     * one its name in lower case opens although the folder lists none of that name (the file system ignores case).
     */
    private String vaultOfSameFile(Path file) {
        String name = stemOf(file).toLowerCase(java.util.Locale.ROOT);
        if (!directory.equals(file.getParent())) {
            return null;
        }
        List<String> names = names();
        try {
            for (String vault : names) {
                if (Files.isSameFile(file, fileOf(vault))) {
                    return vault;
                }
            }
            return NAME.matcher(name).matches() && !names.contains(name) && exists(name) ? name : null;
        } catch (IOException e) {
            throw new VaultStorageException("Cannot read " + file + ": " + e.getMessage(), e);
        }
    }

    /** The file name without {@code .db}, in any case: Windows lists {@code Work.DB} as well. */
    static String stemOf(Path file) {
        String fileName = file.getFileName().toString();
        return fileName.toLowerCase(java.util.Locale.ROOT).endsWith(SUFFIX) ? fileName.substring(0, fileName.length() - SUFFIX.length()) : fileName;
    }

    /**
     * Moves a copy of a vault (a backup) into {@code .trash/}
     * of this folder, e.g. after the master passphrase was changed: a copy opens with the master
     * of its time. Nothing is deleted; a name that exists in the trash gets a counter.
     *
     * @return the file in the trash
     * @throws IllegalArgumentException if the file does not exist
     */
    public Path moveToTrash(Path copy) {
        Path source = copy.toAbsolutePath().normalize();
        if (!Files.isRegularFile(source, LinkOption.NOFOLLOW_LINKS)) {
            throw new IllegalArgumentException("There is no file " + source);
        }
        try {
            Path trash = trashFolder();
            createPrivateDirectory(trash);
            String stem = stemOf(source);
            for (int attempt = 1; ; attempt++) {
                // a counter the copy patterns allow (<stem>-<k>.db): the moved file stays a copy by its name too
                Path target = trash.resolve(stem + (attempt == 1 ? "" : "-" + attempt) + SUFFIX);
                if (Files.exists(target, LinkOption.NOFOLLOW_LINKS)) {
                    continue;
                }
                Files.move(source, target); // across file systems (a folder the user chose): copied, then deleted
                return target;
            }
        } catch (IOException e) {
            throw new VaultStorageException("Cannot move " + source + " to the trash: " + e.getMessage(), e);
        }
    }
}
