package app.hatchlock.cli;

import app.hatchlock.vault.VaultDirectory;
import app.hatchlock.vault.VaultExistsException;
import app.hatchlock.vault.VaultInUseException;
import app.hatchlock.vault.VaultNotFoundException;
import app.hatchlock.vault.UnfinishedTransactionException;
import app.hatchlock.vault.VaultStorageException;
import app.hatchlock.vault.VaultTooNewException;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.NoSuchElementException;

/**
 * Manages the vault files of a {@link VaultDirectory} from the command line. Needs no master
 * passphrase: nothing is decrypted.
 * <pre>
 *   hatch vaults                        list the vaults
 *   hatch vaults rename &lt;from&gt; &lt;to&gt;     rename a vault
 *   hatch vaults delete &lt;name&gt;          move a vault to the trash folder
 *   hatch vaults backup &lt;name&gt; [&lt;dir&gt;]  consistent copy, by default into &lt;vault folder&gt;/backups
 *   hatch vaults restore &lt;file&gt; [&lt;name&gt;] take a vault file in as a new vault (a copy)
 * </pre>
 * The list also names the other {@code .db} files of the folder as possible sync conflict
 * copies; nothing touches them unless the user restores one.
 * A vault that is open in another instance (browser app or command line) cannot be renamed
 * or deleted.
 */
public final class VaultsCli {

    private final Terminal terminal;
    private final VaultDirectory directory;
    /** true if {@link #directory} is the default folder, where a bare name selects a vault */
    private final boolean defaultFolder;

    public VaultsCli(Terminal terminal, VaultDirectory directory, boolean defaultFolder) {
        this.terminal = terminal;
        this.directory = directory;
        this.defaultFolder = defaultFolder;
    }

    /** Runs "hatch vaults ..." and returns the exit code. */
    public int run(Arguments args) {
        List<String> words = args.positional();
        String action = words.isEmpty() ? "" : words.getFirst();
        try {
            switch (action) {
                case "" -> list();
                case "rename" -> {
                    requireArguments(words, 3, 3, "hatch vaults rename <from> <to>");
                    rename(words.get(1), words.get(2));
                }
                case "delete" -> {
                    requireArguments(words, 2, 2, "hatch vaults delete <name> [--yes]");
                    delete(words.get(1), args.flag("--yes"));
                }
                case "backup" -> {
                    requireArguments(words, 2, 3, "hatch vaults backup <name> [<folder>]");
                    backup(words.get(1), words.size() == 3 ? Path.of(words.get(2)) : directory.backupFolder());
                }
                case "restore" -> {
                    requireArguments(words, 2, 3, "hatch vaults restore <file> [<name>]");
                    restore(Path.of(words.get(1)), words.size() == 3 ? words.get(2) : null);
                }
                default -> throw new UsageException("Usage: hatch vaults [rename <from> <to> | delete <name>"
                        + " | backup <name> [<folder>] | restore <file> [<name>]]");
            }
            return VaultCli.OK;
        } catch (UsageException e) {
            terminal.error(e.getMessage());
            return VaultCli.USAGE;
        } catch (VaultInUseException e) {
            terminal.error("The vault is open in another instance (browser app or command line). Quit it first.");
        } catch (VaultTooNewException e) {
            terminal.error(e.getMessage());
            return VaultCli.TOO_NEW;
        } catch (VaultExistsException | NoSuchElementException | IllegalArgumentException
                 | UnfinishedTransactionException e) {
            terminal.error(e.getMessage());
        } catch (VaultStorageException e) {
            terminal.error("The vault file could not be changed: " + e.getMessage());
        } catch (Terminal.EndOfInputException e) {
            terminal.error("Input ended unexpectedly.");
        }
        return VaultCli.FAILED;
    }

    private void list() {
        List<String> names = directory.names();
        terminal.info("Vaults in " + directory.path() + ":");
        if (names.isEmpty()) {
            terminal.info("  (none yet - start the app or run: hatch init" + folderOption(VaultDirectory.DEFAULT_NAME) + ")");
        }
        for (String name : names) {
            terminal.info("  " + name);
        }
        String example = names.isEmpty() ? "work" : names.getLast();
        // a bare name always means the default folder, so outside of it the hint needs the path
        terminal.info("Use one with --vault, e.g. hatch list --vault " + (defaultFolder ? example : directory.fileOf(example)));
        terminal.info("Manage them with: hatch vaults rename <from> <to> | delete <name> | backup <name> [<folder>]"
                + " | restore <file> [<name>]" + (defaultFolder ? "" : ", each with" + folderOption(example)));
        conflictCopies();
        oldFolderNote().ifPresent(terminal::info);
    }

    /**
     * Other .db files of the folder: copies a sync service may have made. A hint only; they are
     * never changed, and edits made in them are not in any vault until one is restored.
     */
    private void conflictCopies() {
        List<VaultDirectory.ConflictCopy> copies = directory.conflictCopies();
        if (copies.isEmpty()) {
            return;
        }
        terminal.warning("Possible sync conflict copies in this folder (not vaults; Hatchlock does not change them):");
        for (VaultDirectory.ConflictCopy copy : copies) {
            terminal.info("  " + Printable.of(copy.file().getFileName().toString())
                    + (copy.vault() == null ? "" : "   (a copy of \"" + copy.vault() + "\"?)"));
        }
        terminal.info("Changes made in such a copy are not in the vault. To look at one, take it in as a new vault:"
                + " hatch vaults restore <file> <new name>" + folderOption(VaultDirectory.DEFAULT_NAME)
                + ". Delete it yourself when you no longer need it.");
    }

    /** The vault folder of the original name (Seed Perm); see Main.defaultDirectory. */
    public static final String OLD_FOLDER_NAME = ".seed-perm-pw-mgr";

    /**
     * Once {@code ~/.hatchlock} exists, the folder of the original name next to it is no longer
     * used by default. Its vaults are not lost; this says where they are.
     */
    private java.util.Optional<String> oldFolderNote() {
        Path path = directory.path();
        if (!defaultFolder || path.getFileName() == null || path.getParent() == null
                || !path.getFileName().toString().equals(".hatchlock")) {
            return java.util.Optional.empty();
        }
        Path old = path.resolveSibling(OLD_FOLDER_NAME);
        if (!Files.isDirectory(old)) {
            return java.util.Optional.empty();
        }
        return java.util.Optional.of("Vaults from before the rename to Hatchlock may be in " + old
                // a string, not old.resolve(...): '<' and '>' are not allowed in Windows paths
                + ". Open one with --vault " + old + java.io.File.separator + "<name>.db"
                + ", or quit the app and move its .db files into " + path + ".");
    }

    /**
     * Outside the default folder every command needs {@code --vault} with a vault file of this
     * folder; without it, it would act on the default folder (where a vault of the same name
     * may exist).
     */
    private String folderOption(String name) {
        return defaultFolder ? "" : " --vault " + directory.fileOf(name);
    }

    private void rename(String from, String to) {
        directory.rename(from, to);
        // a bare name always means the default folder, so outside of it the hint needs the path
        terminal.info("Renamed " + from + " to " + to + ". Open it with --vault " + (defaultFolder ? to : directory.fileOf(to)) + ".");
    }

    private void delete(String name, boolean yes) {
        VaultDirectory.requireValidName(name);
        if (!directory.exists(name)) {
            throw new VaultNotFoundException(name);
        }
        terminal.warning("This moves the vault \"" + name + "\" into the trash folder " + directory.trashFolder()
                + ". It can be moved back from there; nothing is erased.");
        if (!yes && !terminal.readLine("Type the vault name (" + name + ") to delete it:").equals(name)) {
            terminal.info("Nothing changed.");
            return;
        }
        Path trashed = directory.delete(name);
        terminal.info("Moved " + name + " to " + trashed + ".");
    }

    private void backup(String name, Path folder) {
        VaultDirectory.requireValidName(name);
        Path file = directory.backup(name, folder);
        terminal.info("Backup written to " + file + " (readable only by you).");
        terminal.info("It is a complete vault: open it with --vault " + file
                + " and the master passphrase (and key file) the vault has now.");
    }

    private void restore(Path file, String requestedName) {
        String name = requestedName;
        if (name == null) {
            name = VaultDirectory.suggestedName(file).orElseThrow(() -> new IllegalArgumentException(
                    "Choose a name for the restored vault: hatch vaults restore <file> <name>"));
            if (directory.exists(name)) {
                throw new IllegalArgumentException("A vault \"" + name + "\" exists already. Choose another name:"
                        + " hatch vaults restore <file> <name>");
            }
        }
        VaultDirectory.requireValidName(name);
        Path restored = directory.restore(file, name);
        terminal.info("Restored " + file + " as the vault \"" + name + "\" (" + restored + "). The file itself was not changed.");
        terminal.info("Open it with --vault " + (defaultFolder ? name : restored.toString())
                + ", with the master passphrase (and key file) it had when the copy was made.");
    }

    private static void requireArguments(List<String> words, int min, int max, String usage) {
        if (words.size() < min || words.size() > max) {
            throw new UsageException("Usage: " + usage);
        }
    }

    /** Wrong usage (an unknown action, the wrong number of arguments): exit code {@link VaultCli#USAGE}. */
    private static final class UsageException extends IllegalArgumentException {
        UsageException(String message) {
            super(message);
        }
    }
}
