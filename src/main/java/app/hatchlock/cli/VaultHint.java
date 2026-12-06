package app.hatchlock.cli;

import app.hatchlock.vault.VaultDirectory;
import app.hatchlock.vault.VaultFormat;

import java.nio.file.Path;
import java.util.List;

/**
 * How the user selects a vault on the command line, for the hints in messages: a bare name
 * ({@code --vault work}) always means the default folder, so outside of it a hint needs the
 * file ({@code --vault /backup/work.db}).
 *
 * @param directory     the vault folder; null if unknown (then no other vaults are listed)
 * @param name          the vault the command works on
 * @param defaultFolder true if {@code directory} is the default folder
 */
public record VaultHint(VaultDirectory directory, String name, boolean defaultFolder, Path file) {

    /** A vault of a folder, by name. */
    public VaultHint(VaultDirectory directory, String name, boolean defaultFolder) {
        this(directory, name, defaultFolder, null);
    }

    /** Whether the vault was given by a path whose name is no vault name (a backup, opened as it is). */
    boolean byPath() {
        return file != null;
    }

    /** A hint for a vault of the default folder whose folder is not known (tests). */
    static VaultHint named(String name) {
        return new VaultHint(null, name, true);
    }

    public static VaultHint of(VaultDirectory.Location location, Path defaultDirectory) {
        return new VaultHint(location.directory(), location.name(),
                location.directory().path().equals(defaultDirectory.toAbsolutePath().normalize()), location.explicitFile());
    }

    /** The option that selects this vault, with a leading space; "" for the default vault in the default folder. */
    String option() {
        if (file != null) {
            return " --vault " + file;
        }
        return option(name);
    }

    /** The option that selects another vault of the same folder, with a leading space, or "". */
    String option(String vault) {
        if (defaultFolder || directory == null) {
            return vault.equals(VaultDirectory.DEFAULT_NAME) ? "" : " --vault " + vault;
        }
        return " --vault " + directory.fileOf(vault);
    }

    /**
     * What to do with a vault of a newer format: install a newer version, or open a backup that
     * a newer version wrote before it updated the vault (they open with this version).
     */
    String tooNewMessage(int format) {
        String message = VaultFormat.tooNewMessage(format);
        List<Path> backups = directory == null || file != null ? List.of() : VaultFormat.preUpdateBackups(directory, name);
        if (backups.isEmpty()) {
            return message;
        }
        return message + "\nCopies from before the update, which this version opens (with the master passphrase of that"
                + " time): " + String.join(", ", backups.stream().map(file -> Printable.of(file.toString())).toList())
                + ". To use one, take it in under a new name: hatch vaults restore <file> <name>";
    }

    /** What to do when the vault does not exist: create it, or open one of the vaults there. */
    String noVaultMessage() {
        String where = directory == null ? "" : " in " + directory.path();
        String message = "There is no vault \"" + name + "\"" + where + " yet. Create it with: hatch init" + option();
        List<String> others = directory == null ? List.of() : directory.names();
        if (others.isEmpty()) {
            return message;
        }
        return message + "\nVaults there: " + String.join(", ", others) + ". Open one with e.g.: hatch list"
                + option(others.getLast());
    }
}
