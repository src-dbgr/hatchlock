package app.hatchlock.vault;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.function.Consumer;

/**
 * The verified copy of a vault written before its format is updated (concept 15.4):
 * <ul>
 *   <li><b>Where:</b> {@code <folder of the vault file>/backups/}, or a folder the user chose
 *       after a failed attempt;</li>
 *   <li><b>Name:</b> {@code <vault>-before-format-7-g<generation>-<digest>.db} (the format the
 *       update writes, {@link VaultRepository#SCHEMA_VERSION}), the manifest
 *       generation of the verified vault and the first 8 hex digits of the SHA-256 of its
 *       manifest record (a generation alone is not unique: two computers, an old synced copy or
 *       a re-created vault can share it);</li>
 *   <li><b>Reuse:</b> an existing file of that name is reused, and nothing written, only if its
 *       manifest record is byte-identical and it passes the verification; any other file of that
 *       name is left alone and the copy gets a counter ({@code …-2.db});</li>
 *   <li><b>Verification</b> before the update starts: {@code fsync} of file and folder, reopened
 *       read-only, {@code PRAGMA integrity_check} is {@code ok}, {@code user_version} is the old
 *       format, the manifest record is byte-identical, and with the keys in hand its wrapped data
 *       key opens and its manifest verifies ({@code verifier}).</li>
 * </ul>
 * Backups are never deleted automatically.
 */
final class PreUpdateBackup {

    private static final int MAX_ATTEMPTS = 100;
    /** tests: runs on every new copy before it is verified (to damage it) */
    static volatile Consumer<Path> afterCopyForTest;

    private PreUpdateBackup() {
    }

    /** {@code <vault>-before-format-7-g<generation>-<first 8 hex digits of SHA-256(manifest record)>} (without {@code .db}). */
    static String baseName(String vaultName, long generation, byte[] manifestRecord) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(manifestRecord);
            return vaultName + VaultFormat.PRE_UPDATE_BACKUP_INFIX + VaultRepository.SCHEMA_VERSION + "-g" + generation
                    + "-" + HexFormat.of().formatHex(digest, 0, 4);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }

    /**
     * A verified backup of {@code source} in {@code folder}: an existing identical one, or a new one.
     *
     * @param format         the format of the source (the copy must have it)
     * @param manifestRecord the manifest record of the source as verified with the keys
     * @param verifier       checks a copy with the keys in hand; throws if it does not verify
     * @return the backup file
     * @throws VaultStorageException   if the folder or the copy cannot be written
     * @throws VaultCorruptedException if the new copy does not verify (it is deleted again)
     */
    static Path ensure(VaultRepository source, Path folder, String vaultName, int format, long generation,
                       byte[] manifestRecord, Consumer<VaultRepository> verifier) {
        Path directory = folder.toAbsolutePath().normalize();
        try {
            createPrivateDirectory(directory);
        } catch (IOException e) {
            throw new VaultStorageException("Cannot create the backup folder " + directory + ": " + e.getMessage(), e);
        }
        String base = baseName(vaultName, generation, manifestRecord);
        for (int attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
            Path target = directory.resolve(base + (attempt == 1 ? "" : "-" + attempt) + VaultDirectory.SUFFIX);
            if (Files.exists(target, LinkOption.NOFOLLOW_LINKS)) {
                if (Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS) && verifies(target, format, manifestRecord, verifier)) {
                    return target; // the same records: nothing is written
                }
                continue; // another vault's copy, or a broken one: never touched
            }
            try {
                source.backupTo(target);
            } catch (IllegalArgumentException e) { // created meanwhile
                continue;
            }
            try {
                Consumer<Path> hook = afterCopyForTest;
                if (hook != null) {
                    hook.accept(target);
                }
                sync(target);
                sync(directory);
                verify(target, format, manifestRecord, verifier);
            } catch (RuntimeException | Error e) {
                deleteQuietly(target);
                throw e;
            }
            return target;
        }
        throw new VaultStorageException("Too many backups named " + base + " in " + directory);
    }

    private static boolean verifies(Path copy, int format, byte[] manifestRecord, Consumer<VaultRepository> verifier) {
        try {
            verify(copy, format, manifestRecord, verifier);
            return true;
        } catch (RuntimeException e) {
            return false;
        }
    }

    private static void verify(Path copy, int format, byte[] manifestRecord, Consumer<VaultRepository> verifier) {
        VaultRepository repository = new VaultRepository(copy, true);
        repository.requireIntact(format);
        byte[] stored = repository.manifestRecord().orElseThrow(
                () -> new VaultCorruptedException("The backup " + copy + " has no manifest", null));
        if (!MessageDigest.isEqual(stored, manifestRecord)) {
            throw new VaultCorruptedException("The backup " + copy + " holds other records than the vault", null);
        }
        verifier.accept(repository);
    }

    /** fsync of a file or (where the system allows it) a folder. */
    static void sync(Path path) {
        boolean folder = Files.isDirectory(path);
        try (FileChannel channel = FileChannel.open(path, folder ? StandardOpenOption.READ : StandardOpenOption.WRITE)) {
            channel.force(true);
        } catch (IOException e) {
            if (!folder) {
                throw new VaultStorageException("Cannot write the backup " + path + " to the disk: " + e.getMessage(), e);
            }
            // Windows cannot open a folder for fsync; NTFS journals its metadata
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

    private static void deleteQuietly(Path file) {
        try {
            Files.deleteIfExists(file);
        } catch (IOException ignored) {
            // an owner-only leftover in the backup folder; never used as a backup (it does not verify)
        }
    }
}
