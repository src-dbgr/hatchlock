package app.hatchlock.vault;

import java.io.IOException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * The vault formats ({@code PRAGMA user_version}) and which Hatchlock version reads them.
 * <p>
 * This build reads formats 2 to {@value #CURRENT}. A file with a higher format was written by
 * a newer Hatchlock: it is opened in the state {@link VaultService.State#TOO_NEW}, and nothing
 * is written to it (DESIGN.md, section 9.11). {@link #FIRST_VERSION} names, for each format this
 * build knows to exist, the first Hatchlock version that reads it, so that the message can say
 * which version to install. The table can only grow: a released build keeps its table forever,
 * so an entry must stay true for every later release (a format listed as "2.0" must never ship
 * in a version below 2.0).
 */
public final class VaultFormat {

    /** The newest format this build reads and writes. */
    public static final int CURRENT = VaultRepository.SCHEMA_VERSION;

    /**
     * Format → first Hatchlock version that reads it: format 6 (key slots) from 2.0 on, format 7
     * (entry model 2) from 2.1 on. Entries stay when the format becomes {@link #CURRENT}, since the
     * table only grows; a later format that a reader of an older format could damage gets a new row
     * (docs/vault-format-7.md, section 19).
     */
    static final Map<Integer, String> FIRST_VERSION = Map.of(6, "2.0", 7, "2.1");

    /** Prefix of the backups a newer version writes before it updates a vault's format. */
    static final String PRE_UPDATE_BACKUP_INFIX = "-before-format-";

    private VaultFormat() {
    }

    /** The first Hatchlock version that reads {@code format}, if this build knows it. */
    public static Optional<String> firstVersionFor(int format) {
        return Optional.ofNullable(FIRST_VERSION.get(format));
    }

    /** What the user is told about a vault of a newer format (web app and command line alike). */
    public static String tooNewMessage(int format) {
        String install = firstVersionFor(format)
                .map(version -> "Install Hatchlock " + version + " or newer to open it.")
                .orElse("Install the latest Hatchlock to open it.");
        return "This vault was created or updated by a newer Hatchlock (vault format " + format
                + "); this version reads vault formats up to " + CURRENT + ". " + install + " Nothing was changed.";
    }

    /**
     * Backups of the vault {@code name} that a newer version wrote before it updated the vault's
     * format ({@code <backups>/<name>-before-format-<n>-….db}); they open with this version and
     * the master passphrase of that time. Sorted by name; empty if there are none or the folder
     * cannot be read. Only names are looked at: nothing is opened.
     */
    public static List<Path> preUpdateBackups(VaultDirectory directory, String name) {
        VaultDirectory.requireValidName(name);
        Path folder = directory.backupFolder();
        List<Path> backups = new ArrayList<>();
        if (!Files.isDirectory(folder, LinkOption.NOFOLLOW_LINKS)) {
            return backups;
        }
        try (DirectoryStream<Path> files = Files.newDirectoryStream(folder, name + PRE_UPDATE_BACKUP_INFIX + "*" + VaultDirectory.SUFFIX)) {
            for (Path file : files) {
                if (Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
                    backups.add(file);
                }
            }
        } catch (IOException e) {
            return List.of();
        }
        backups.sort(null);
        return backups;
    }
}
