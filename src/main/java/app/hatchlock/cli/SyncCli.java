package app.hatchlock.cli;

import app.hatchlock.crypto.KeyFile;
import app.hatchlock.crypto.Secret;
import app.hatchlock.sync.SyncSetupException;
import app.hatchlock.vault.EntryDetails;
import app.hatchlock.vault.FolderSync;
import app.hatchlock.vault.HeapCheck;
import app.hatchlock.vault.JoinChoiceException;
import app.hatchlock.vault.KeyFileRequiredException;
import app.hatchlock.vault.ReEntry;
import app.hatchlock.vault.SwitchableVault;
import app.hatchlock.vault.SyncDetails;
import app.hatchlock.vault.VaultDirectory;
import app.hatchlock.vault.VaultExistsException;
import app.hatchlock.vault.VaultInUseException;
import app.hatchlock.vault.VaultStorageException;
import app.hatchlock.vault.WrongKeyFileException;
import app.hatchlock.vault.WrongMasterException;

import java.nio.file.Path;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * {@code hatch sync}: the folder sync from the command line (concept folder-sync 9.4). A command syncs while it runs, never
 * in the background, and only in a terminal. {@link VaultCli} unlocks the vault before and locks it after; only
 * {@link #join} opens a vault itself, since there is none yet.
 * <p>
 * Names of computers and files come from other computers: all of them are printed through {@link Printable}.
 */
public final class SyncCli {

    static final String USAGE = "Usage: hatch sync [status] | now | enable <folder> [<name>] [--label <computer>]"
            + " | join <folder> [--label <computer>] [--file <file>] | leave [--at-once] | devices [remove <computer>] | conflicts";
    /** What writes the vault or the sync folder; the others only read the vault. */
    private static final Set<String> WRITING = Set.of("now", "enable", "leave");
    private static final Set<String> READING = Set.of("", "status", "devices", "conflicts");
    private static final int SHOWN = 20;
    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm");

    /** What to do about a problem of a cycle or a set-up; the same advice as in the web app. */
    private static final Map<String, String> PROBLEMS = Map.ofEntries(
            Map.entry("NO_FOLDER", "The sync folder cannot be opened. Check that the drive is connected and your sync service is running."),
            Map.entry("REMOVED", "This computer was removed from the sync on another computer. Run hatch sync leave --at-once{vault}"
                    + " here; then you can set it up again through the same folder: hatch sync enable <folder> <name>{vault}"),
            Map.entry("LEAVING", "Stopping the sync is not finished. Run hatch sync leave{vault} again, or hatch sync leave"
                    + " --at-once{vault}"),
            Map.entry("SPLIT", "Another computer syncs as if it were this one, probably from a copy of this computer's files."
                    + " Run hatch sync leave --at-once{vault} here, then set it up again through the same folder: hatch sync enable"
                    + " <folder> <name>{vault}"),
            Map.entry("OWN_FILE_UNREAD", "This computer's own file in the folder cannot be read yet. Wait until your sync"
                    + " service has finished, then try again."),
            Map.entry("NO_MEMORY", "Hatchlock has too little memory for this sync. What was merged is saved; run hatch sync now{vault} again."),
            Map.entry("VAULT_REFUSED", "The vault cannot be synced as it is: it breaks a limit or is damaged."),
            Map.entry("REGISTRY", "The vault has no room for another computer, or its sync settings are damaged."),
            Map.entry("TOO_LARGE", "The vault is too large to sync. Remove large attachments."),
            Map.entry("CANNOT_PUBLISH", "Hatchlock cannot write into the sync folder. Check its free space and your permissions."),
            Map.entry("OTHER_KEY", "A file in the sync folder is made with a key that this vault does not know, as after a re-key on"
                    + " another computer. The changes of the other computers are not taken in; those of this one still go into the folder."
                    + " If you re-keyed the vault there, take it over in the app (Sync, \"Look at the re-keyed vault\"). If nobody did, have the"
                    + " file ignored there."),
            Map.entry("LOCAL_FILES", "Hatchlock cannot read or write its own files on this computer. Check the free space and"
                    + " your permissions."),
            Map.entry("READ_ONLY", "The vault is read-only here, so nothing is synced."));

    private static final Map<String, String> REFUSED = Map.ofEntries(
            Map.entry("DAMAGED", "damaged"),
            Map.entry("TOO_LARGE", "too large"),
            Map.entry("NOT_A_SNAPSHOT", "not a file of Hatchlock"),
            Map.entry("NOT_REGULAR", "not an ordinary file"),
            Map.entry("NOT_DOWNLOADED", "not downloaded yet"),
            Map.entry("UNREADABLE", "cannot be read"),
            Map.entry("OTHER_EPOCH", "made with another key (after a re-key)"),
            Map.entry("FORMER_KEY", "made with a former key: that computer seems not to have taken over the re-key yet. Do that there in the app (Sync)"),
            Map.entry("NEWER_FORMAT", "made by a newer version of Hatchlock: update this one"),
            Map.entry("OLDER", "an older state than the one merged before"),
            Map.entry("OWN_OLDER", "an older state of this computer"),
            Map.entry("OWN_SPLIT", "made by another computer under this one's id"),
            Map.entry("REUSED_NUMBER", "has the number of another state that was merged before"),
            Map.entry("OWN_IMPLAUSIBLE", "under this computer's id, but not made by it"),
            Map.entry("MERGED_IMPLAUSIBLE", "was merged, but its number cannot be right"),
            Map.entry("CONTRADICTS", "contradicts this vault"),
            Map.entry("NO_ROOM", "the vault has no room for what it holds"),
            Map.entry("NO_MEMORY", "too little memory for it this time"));

    private final Terminal terminal;
    private final boolean interactive;
    private final VaultHint hint;

    SyncCli(Terminal terminal, boolean interactive, VaultHint hint) {
        this.terminal = terminal;
        this.interactive = interactive;
        this.hint = hint;
    }

    /** Whether the subcommand writes the vault. */
    static boolean writes(Arguments args) {
        return WRITING.contains(action(args)) || removes(args);
    }

    /** {@code devices remove <computer>}, which also asks for the master passphrase itself. */
    static boolean removes(Arguments args) {
        return action(args).equals("devices") && args.positional().size() > 1;
    }

    private static String action(Arguments args) {
        return args.positional().isEmpty() ? "" : args.positional().getFirst();
    }

    /** Why the subcommand cannot run, before anything is asked; null if it can. */
    static String refusal(Arguments args) {
        String action = action(args);
        int words = args.positional().size();
        boolean right = action.equals("enable") ? words == 2 || words == 3
                : removes(args) ? words == 3 && args.positional().get(1).equals("remove")
                : (WRITING.contains(action) || READING.contains(action)) && words <= 1;
        if (!right) {
            return USAGE;
        }
        String foreign = args.value("--file").isPresent() ? "--file" : args.flag("--at-once") && !action.equals("leave") && !removes(args) ? "--at-once"
                : args.flag("--yes") && !Set.of("leave", "enable").contains(action) && !removes(args) ? "--yes"
                : args.value("--label").isPresent() && !action.equals("enable") ? "--label" : null;
        return foreign == null ? null : foreign + " does not apply to hatch sync " + action + ".\n" + USAGE;
    }

    /** Refuses a run without a terminal, before the master passphrase is asked for. */
    void requireTerminal(Arguments args) {
        if (writes(args) && !interactive) {
            throw needsATerminal(action(args));
        }
    }

    private static IllegalArgumentException needsATerminal(String action) {
        return new IllegalArgumentException("hatch sync " + action + " needs a terminal: a script never syncs the vault."
                + " Nothing was changed." + VaultCli.noConsoleHint());
    }

    /**
     * Runs the subcommand on the open vault.
     *
     * @param reEntry the master passphrase as it was typed for this command; only for {@link #removes}, else null
     * @param entries the entries of the vault, for the conflicts
     * @return the exit code
     */
    int run(Arguments args, FolderSync sync, ReEntry reEntry, java.util.function.Supplier<List<EntryDetails>> entries)
            throws WrongMasterException, WrongKeyFileException {
        try {
            if ("TAKEN_OVER".equals(sync.masterAtUnlock())) {
                terminal.info("The new master passphrase from the other computer now applies here too.");
            } else if ("WAITS".equals(sync.masterAtUnlock())) {
                terminal.note("You unlocked with the new master passphrase of another computer. It does not apply here yet: take it"
                        + " over in the app (Sync).");
            }
            return switch (action(args)) {
                case "", "status" -> status(sync);
                case "devices" -> removes(args) ? remove(args, sync, reEntry) : devices(sync);
                case "conflicts" -> conflicts(entries.get());
                case "now" -> now(sync);
                case "enable" -> enable(args, sync);
                case "leave" -> leave(args, sync);
                default -> throw new IllegalArgumentException(USAGE);
            };
        } catch (SyncSetupException e) {
            terminal.error(setUpProblem(e));
            return VaultCli.FAILED;
        }
    }

    // ---- a re-key of a vault that syncs (concept folder-sync 7.2)

    /** @return what {@link #afterRekey} needs: null if this computer does not sync the vault, else whether the others will hear of a re-key */
    Boolean beforeRekey(FolderSync sync) {
        if (sync.details().folder() == null) {
            return null;
        }
        String problem = sync.standing().problem();
        boolean heard = !"REMOVED".equals(problem) && !"LEAVING".equals(problem);
        if (!heard) {
            terminal.warning("This computer was removed from the sync, or is about to stop syncing, so the others will not hear of this re-key. If"
                    + " another computer of yours still syncs, re-key there.");
        } else {
            if (problem != null) {
                terminal.warning(problem(problem, null));
            }
            if (sync.isPausedByAnotherKey()) {
                terminal.warning("A file in the sync folder already has another key. If you re-keyed this vault on another computer, press Ctrl+C and take"
                        + " that one over in the app (Sync). If you re-key here as well, only one of the two can stay.");
            }
            terminal.warning("This vault syncs. Changes of another computer that have not arrived here are lost if that computer is gone: Ctrl+C,"
                    + " then hatch sync now" + hint.option() + ", brings them first. What is changed there until it takes the re-key over is protected by"
                    + " the former key only.");
        }
        terminal.info("Choose a master passphrase that you never used for this vault, on any computer: the others refuse an earlier one.");
        return heard;
    }

    /** Nothing syncs by itself here, so nobody else knows of the re-key yet. */
    void afterRekey(boolean heard) {
        terminal.warning("Your other computers do not know of the re-key yet and go on with the former key. Bring it into the sync folder now: "
                + (heard ? "hatch sync now" + hint.option() : "hatch sync leave --at-once" + hint.option() + ", then set the sync up again through the"
                        + " same folder: hatch sync enable <folder> <name>" + hint.option()));
        terminal.info("Then take it over on each of them in the app: Sync, \"Look at the re-keyed vault\", with the new master passphrase. Your sync"
                + " service may keep earlier files of the folder; they still open with the former secrets.");
    }

    // ---- what only reads

    private int status(FolderSync sync) {
        SyncDetails details = details(sync);
        if (details.folder() == null) {
            terminal.info("This computer does not sync the vault. Set it up with: hatch sync enable <folder> [<name>]" + hint.option());
            return VaultCli.OK;
        }
        terminal.info("Folder:        " + Printable.of(Path.of(details.folder()).resolve(details.exchange()).toString()));
        terminal.info("This computer: " + Printable.of(details.label()));
        terminal.info("Computers:     " + details.devices().size() + " (hatch sync devices" + hint.option() + ")");
        FolderSync.Standing standing = sync.standing();
        if (standing.problem() != null) {
            terminal.warning(problem(standing.problem(), null));
        } else {
            terminal.info(standing.unpublished()
                    ? "Changes made here may not be in the folder yet: hatch sync now" + hint.option()
                    : "Nothing was changed here since this computer last made a file for the folder. Whether it arrived, and what"
                            + " the others changed, only a sync tells: hatch sync now" + hint.option());
        }
        waiting(sync);
        return VaultCli.OK;
    }

    private int devices(FolderSync sync) {
        SyncDetails details = details(sync);
        if (details.folder() == null) {
            throw new IllegalStateException("This computer does not sync the vault.");
        }
        Instant now = Instant.now();
        List<String> unseen = sync.newDevices().stream().map(SyncDetails.NewDevice::id).toList();
        for (SyncDetails.Device device : details.devices()) {
            terminal.info(device.id() + "  " + name(device.label())
                    + (device.added() == null ? "" : ", since " + time(device.added()))
                    + (device.self() ? " (this computer)" : unseen.contains(device.id()) ? " (new: not confirmed here)" : ""));
            if (!device.self()) {
                heard(device, now);
            }
        }
        waiting(sync);
        return VaultCli.OK;
    }

    /** After this long without a new state of a computer, which makes one daily while it is in use. */
    private static final java.time.Duration SILENT = java.time.Duration.ofDays(14);

    /** How old the latest state is that this vault holds of another computer. */
    private void heard(SyncDetails.Device device, Instant now) {
        Instant since = device.heard() != null ? device.heard() : device.added();
        boolean silent = since != null && since.isBefore(now.minus(SILENT));
        String text = device.heard() == null ? "no state of it is on record here"
                : "latest state from " + time(device.heard().isAfter(now) ? now : device.heard()) + " by its clock";
        if (silent) {
            terminal.warning("  " + text + ". If it is in use, its changes may not get here: hatch sync now" + hint.option());
        } else {
            terminal.info("  " + text);
        }
    }

    /** Conflict copies, also those of a vault that does not sync: a manual merge makes them too. */
    private int conflicts(List<EntryDetails> entries) {
        List<EntryDetails> copies = entries.stream().filter(entry -> entry.conflict() != null).toList();
        if (copies.isEmpty()) {
            terminal.info("No entry was changed on two computers at the same time.");
            return VaultCli.OK;
        }
        for (EntryDetails copy : copies) {
            terminal.info(Printable.of(copy.title()) + (copy.username() == null || copy.username().isEmpty() ? ""
                    : " (" + Printable.of(copy.username()) + ")") + ", last changed " + time(copy.updated()) + ": "
                    + switch (copy.conflict().why()) {
                        case "purge" -> "changed on one computer and deleted on another";
                        case "rekey" -> "changed before the vault was re-keyed";
                        default -> "changed on two computers; the other version is "
                                + switch (copy.conflict().main()) {
                                    case ENTRY -> "the entry itself";
                                    case TRASH -> "in the trash";
                                    case GONE -> "deleted";
                                };
                    });
        }
        terminal.info("No change was lost. Keep or delete these versions in the app (filter Conflicts).");
        return VaultCli.OK;
    }

    private SyncDetails details(FolderSync sync) {
        SyncDetails details = sync.details();
        if (details.vaultCopiedBy() != null) {
            terminal.warning("The vault file itself seems to lie in a folder that is copied to other computers ("
                    + details.vaultCopiedBy().toLowerCase(java.util.Locale.ROOT).replace('_', ' ') + "). Two computers changing one"
                    + " file can lose changes. Move the vault out of that folder; only the sync folder belongs there.");
        }
        return details;
    }

    /** What only the user can decide, in the app. */
    private void waiting(FolderSync sync) {
        int slots = sync.heldSlotChanges().size();
        if (slots > 0) {
            terminal.warning((slots == 1 ? "An unlock method of this vault was" : slots + " unlock methods of this vault were")
                    + " changed on another computer. Whether that was you is asked in the app (Sync).");
        }
        int devices = sync.newDevices().size();
        if (devices > 0) {
            terminal.warning((devices == 1 ? "1 other computer syncs" : devices + " other computers sync") + " this vault, or did,"
                    + " and you have not confirmed " + (devices == 1 ? "it" : "them") + " here yet: see the app (Sync). Not yours?"
                    + " Then re-key the vault: hatch rekey" + hint.option() + ".");
        }
    }

    // ---- what syncs

    private int now(FolderSync sync) {
        if (sync.details().folder() == null) {
            throw new IllegalStateException("This computer does not sync the vault. Set it up with: hatch sync enable <folder>"
                    + " [<name>]" + hint.option());
        }
        terminal.info("Syncing ... (Ctrl+C ends it if the folder does not answer)");
        FolderSync.Outcome outcome = sync.now(this::waitsForFile);
        tell(outcome, true);
        if (outcome.problem() != null) {
            terminal.error(problem(outcome.problem(), outcome.detail()));
            return VaultCli.FAILED;
        }
        waiting(sync);
        if (!outcome.isComplete()) {
            terminal.error("The changes of this computer are in the folder, but not everything there could be taken in.");
            return VaultCli.FAILED;
        }
        terminal.info("This vault and the folder are up to date.");
        return VaultCli.OK;
    }

    private void waitsForFile() {
        terminal.info("A file in the folder cannot be read yet: maybe your sync service is still working on it."
                + " Waiting for it for up to two minutes ...");
    }

    /** @param again whether a later sync can take in what is missing now: not after a leave */
    private void tell(FolderSync.Outcome outcome, boolean again) {
        int changed = outcome.added() + outcome.updated() + outcome.removed();
        if (changed > 0) {
            terminal.info("From other computers: " + outcome.added() + " new, " + outcome.updated() + " changed, "
                    + outcome.removed() + " deleted " + (changed == 1 ? "entry" : "entries") + ".");
        }
        if (outcome.copies() > 0) {
            terminal.warning(outcome.copies() + (outcome.copies() == 1 ? " entry was" : " entries were") + " changed on two"
                    + " computers. No change was lost: see hatch sync conflicts" + hint.option());
        }
        if (!outcome.settings().isEmpty()) {
            terminal.note("Settings taken from another computer: " + String.join(", ", outcome.settings().stream()
                    .map(key -> key.equals("browserAccess") ? "browser access" : "card number hints").toList())
                    + ". Check them in the app.");
        }
        if (!outcome.refused().isEmpty()) {
            terminal.warning("Files that need a look:");
            outcome.refused().stream().limit(SHOWN).forEach(file -> terminal.warning("  " + Printable.of(file.file()) + ": "
                    + REFUSED.getOrDefault(file.why(), "ignored (" + file.why() + ")")));
            rest(outcome.refused().size());
        }
        if (!outcome.notDownloaded().isEmpty()) {
            terminal.warning("Your sync service has not downloaded these files yet" + (again ? ". Sync again when it has:" : ", so"
                    + " what they hold is missing here:"));
            outcome.notDownloaded().stream().limit(SHOWN).forEach(file -> terminal.warning("  " + Printable.of(file)));
            rest(outcome.notDownloaded().size());
        }
        if (!outcome.unread().isEmpty()) {
            terminal.warning("These files could not be read: they are still being written, or are no ordinary files"
                    + (again ? ". Sync again later:" : ", so what they hold is missing here:"));
            outcome.unread().stream().limit(SHOWN).forEach(file -> terminal.warning("  " + Printable.of(file)));
            rest(outcome.unread().size());
        }
        if (outcome.more()) {
            terminal.warning("The folder holds more files than were looked at"
                    + (again ? ". Run hatch sync now" + hint.option() + " again." : "."));
        }
    }

    private void rest(int all) {
        if (all > SHOWN) {
            terminal.warning("  and " + (all - SHOWN) + " more");
        }
    }

    private int enable(Arguments args, FolderSync sync) {
        Path folder = Path.of(args.positional().get(1)).toAbsolutePath();
        boolean named = args.positional().size() == 3;
        SyncDetails present = sync.details();
        String exchange = named ? args.positional().get(2) : present.folder() != null ? present.exchange() : hint.name();
        VaultDirectory.requireValidName(exchange);
        terminal.info("Looking at the folder ... (Ctrl+C ends it if it does not answer)");
        FolderSync.Look look = sync.look(folder, exchange);
        requireRightFolder(look, named, folder, exchange);
        details(sync); // warns if the vault itself is copied
        terminal.info("The folder will hold complete encrypted copies of this vault, and your sync service may keep old ones."
                + " They open with the master passphrase of their time, so whoever can read the folder can try to guess it."
                + " Use a long one, or add a key file that you keep out of the folder.");
        String label = label(args);
        if (!args.flag("--yes") && !terminal.readLine("Sync this vault through " + Printable.of(folder.normalize()
                .resolve(exchange).toString()) + "? [y/N]:").equalsIgnoreCase("y")) {
            terminal.info("Nothing changed.");
            return VaultCli.OK;
        }
        if (sync.enable(folder, exchange, label)) {
            terminal.info("This computer now syncs the vault through "
                    + Printable.of(folder.normalize().resolve(exchange).toString()) + ".");
        } else {
            terminal.info("This computer syncs the vault through this folder already. Nothing was set up anew.");
        }
        int code = now(sync);
        terminal.info("The app syncs by itself while the vault is open; on the command line: hatch sync now" + hint.option()
                + ". On another computer: hatch sync join <folder>, with the path of \"" + exchange + "\" there.");
        return code;
    }

    /** Two folders for one vault would be two groups of computers that never hear of each other, each of them "up to date". */
    private void requireRightFolder(FolderSync.Look look, boolean named, Path folder, String exchange) {
        String chosen = Printable.of(folder.normalize().resolve(exchange).toString());
        if (look.isOwn()) {
            throw new IllegalArgumentException(Printable.of(folder.normalize().toString()) + " is itself the folder of a synced vault."
                    + " Give the folder above it and then its name: hatch sync enable <folder> <name>" + hint.option());
        }
        if (look.present() != null && !isSame(look.present(), folder.resolve(exchange))) {
            throw new IllegalArgumentException("This vault already syncs through " + Printable.of(look.present().toString()) + "."
                    + " To use " + chosen + " instead, first run hatch sync leave" + hint.option() + ", on every computer.");
        }
        if (look.present() == null && !look.others().isEmpty() && !look.hasFiles()) {
            String others = look.others().stream().limit(SHOWN).map(SyncCli::name).collect(java.util.stream.Collectors.joining(", "));
            String warning = "Other computers sync this vault already, or this one did before: " + others + ". " + chosen + " holds no file of a synced"
                    + " vault, so it is not the folder they use, or that has not arrived here yet. Through another folder no change reaches them.";
            if (!named) {
                throw new IllegalArgumentException(warning + " Give the vault's folder by its name: hatch sync enable <folder> <name>"
                        + hint.option());
            }
            terminal.warning(warning);
        }
    }

    /** As the set-up compares them: the sync folder by its real path. */
    private static boolean isSame(Path present, Path chosen) {
        try {
            return present.equals(chosen.getParent().toRealPath().resolve(chosen.getFileName()));
        } catch (java.io.IOException e) { // it is gone just now: the set-up says so and changes nothing
            return true;
        }
    }

    private String label(Arguments args) {
        return args.value("--label").orElseGet(() -> terminal.readLine("Name of this computer, shown on your others (e.g. MacBook):"));
    }

    private int leave(Arguments args, FolderSync sync) {
        if (sync.details().folder() == null) {
            terminal.info("This computer does not sync the vault.");
            return VaultCli.OK;
        }
        boolean atOnce = args.flag("--at-once");
        int held = sync.heldSlotChanges().size();
        if (held > 0) {
            terminal.warning((held == 1 ? "A change of an unlock method from another computer still waits for you. It is"
                    : held + " changes of unlock methods from other computers still wait for you. They are") + " dropped.");
        }
        terminal.info("The vault stays on this computer, and the others go on syncing. Changes made here afterwards stay here.");
        if (atOnce) {
            terminal.warning("With --at-once the other computers may miss the last changes made here, and keep showing this computer.");
        }
        if (!args.flag("--yes") && !terminal.readLine("Stop syncing the vault \"" + hint.name() + "\" on this computer? [y/N]:").equalsIgnoreCase("y")) {
            terminal.info("Nothing changed.");
            return VaultCli.OK;
        }
        if (atOnce) {
            sync.leaveAtOnce();
        } else {
            terminal.info("Bringing the last changes into the folder ... (Ctrl+C ends it if the folder does not answer)");
            FolderSync.Outcome outcome = sync.leave(this::waitsForFile);
            tell(outcome, false);
            if (outcome.problem() != null) {
                terminal.error("This computer still syncs the vault. " + problem(outcome.problem(), outcome.detail())
                        + " To stop without telling the others: hatch sync leave --at-once" + hint.option());
                return VaultCli.FAILED;
            }
        }
        terminal.info("This computer no longer syncs the vault.");
        return VaultCli.OK;
    }

    /**
     * Removes another computer from the sync for good (concept folder-sync 7.4). What it put into the folder by now is taken
     * in first; if that fails, only {@code --at-once} goes on.
     */
    private int remove(Arguments args, FolderSync sync, ReEntry reEntry) throws WrongMasterException, WrongKeyFileException {
        String ended = sync.standing().problem();
        if (ended != null) {
            throw new IllegalStateException(problem(ended, null));
        }
        int code = now(sync); // also tells which computers there are
        if (sync.standing().problem() != null) {
            return code; // this computer learned right now that it was removed itself, and said so
        }
        SyncDetails.Device device = find(sync, args.positional().get(2));
        String shown = name(device.label()) + " (" + device.id() + ")";
        if (!sync.hasTakenIn(device.id()) && !args.flag("--at-once")) {
            terminal.error("Nothing was removed, since the file of that computer is not in the folder or could not be taken in: its last"
                    + " changes may be missing here. To remove it all the same: hatch"
                    + " sync devices remove " + device.id() + " --at-once" + hint.option());
            return VaultCli.FAILED;
        }
        terminal.warning("The computer " + shown + " then stops syncing, for good under this id. Its vault stays on it, and changes"
                + " made there that are not in the folder yet are only there: if it is gone, they are lost.");
        if (!sync.hasTakenIn(device.id())) {
            terminal.warning("Its file in the folder is missing, or could not be taken in: what it holds is then ignored by all your"
                    + " computers, and missing on them.");
        }
        terminal.warning("It can still open every copy of the vault that it has. Could someone else use it? Then also remove its"
                + " Touch ID or Face ID (hatch slots" + hint.option() + ") and re-key the vault: hatch rekey" + hint.option() + ".");
        if (!args.flag("--yes") && !terminal.readLine("Remove " + shown + " from the sync? [y/N]:").equalsIgnoreCase("y")) {
            terminal.info("Nothing changed.");
            return VaultCli.OK;
        }
        sync.removeDevice(reEntry, device.id());
        terminal.info("Removed " + shown + " from the sync. Telling the others:");
        code = now(sync);
        if (code != VaultCli.OK) {
            terminal.warning("It is removed here; the others learn it with the next complete sync.");
        }
        return code;
    }

    /** By its id, or by its name if only one other computer has it. */
    private SyncDetails.Device find(FolderSync sync, String wanted) {
        SyncDetails details = sync.details();
        if (details.folder() == null) {
            throw new IllegalStateException("This computer does not sync the vault.");
        }
        List<SyncDetails.Device> others = details.devices().stream().filter(device -> !device.self()).toList();
        List<SyncDetails.Device> found = others.stream().filter(device -> device.id().equals(wanted)).toList();
        if (found.isEmpty()) { // an id comes first: a computer may call itself by the id of another one
            found = others.stream().filter(device -> wanted.equals(device.label())).toList();
        }
        if (found.size() != 1) {
            throw new IllegalArgumentException((found.isEmpty() ? "No other computer that syncs this vault is called "
                    : "Several computers are called ") + Printable.of(wanted) + ". Use the 8 digits that hatch sync devices"
                    + hint.option() + " shows. To stop on this computer: hatch sync leave"
                    + hint.option() + ".");
        }
        return found.getFirst();
    }

    // ---- join

    /**
     * {@code hatch sync join <folder>}: makes the vault {@code name} from the snapshots in the folder (concept folder-sync
     * 8.2), syncs it once and ends.
     *
     * @param vault made by {@link SwitchableVault#withoutBackgroundSync}, whose current one is {@code name}, not created yet
     * @return the exit code
     */
    public static int join(Terminal terminal, boolean interactive, VaultHint hint, SwitchableVault vault, Arguments args) {
        SyncCli cli = new SyncCli(terminal, interactive, hint);
        try {
            return cli.join(vault, args);
        } catch (WrongMasterException e) {
            terminal.error("The master passphrase opens no file in the folder. Nothing was added.");
        } catch (WrongKeyFileException e) {
            terminal.error("Wrong key file - it does not belong to this vault. Nothing was added.");
        } catch (KeyFileRequiredException e) {
            terminal.error("This vault is protected with a key file. Add --keyfile <file>. Nothing was added.");
        } catch (SyncSetupException e) {
            terminal.error(cli.setUpProblem(e) + " Nothing was added.");
        } catch (VaultExistsException e) {
            terminal.error(existsMessage(hint.name()));
        } catch (VaultInUseException e) {
            terminal.error("The vault \"" + hint.name() + "\" is open in another instance. Quit it first, or choose another name"
                    + " with --vault <name>.");
        } catch (VaultStorageException e) {
            terminal.error("The vault could not be read or written: " + Printable.of(e.getMessage()));
        } catch (IllegalArgumentException | IllegalStateException | HeapCheck.Refused e) {
            terminal.error(Printable.of(e.getMessage()));
        } catch (Terminal.EndOfInputException e) {
            terminal.error("Input ended unexpectedly. Nothing was added.");
        }
        return VaultCli.FAILED;
    }

    /** Why {@code hatch sync join} cannot run as it was typed. */
    public static java.util.Optional<String> joinRefusal(Arguments args, boolean byPath) {
        if (args.positional().size() != 2 || args.flag("--at-once") || args.flag("--yes")) {
            return java.util.Optional.of("Usage: hatch sync join <folder> [--vault <name>] [--label <computer>] [--file <file>]");
        }
        return byPath ? java.util.Optional.of("--vault needs the name of the new vault: 1-40 characters a-z, 0-9, - and _.")
                : java.util.Optional.empty();
    }

    public static String existsMessage(String name) {
        return "A vault \"" + name + "\" exists already. Choose another name for the new one with --vault <name>;"
                + " or if an earlier hatch sync join was interrupted, go on with hatch sync now and that vault.";
    }

    private int join(SwitchableVault vault, Arguments args) throws WrongMasterException, WrongKeyFileException {
        if (!interactive) {
            throw needsATerminal("join");
        }
        if (vault.directory().exists(hint.name())) {
            throw new VaultExistsException(hint.name());
        }
        Path exchange = Path.of(args.positional().get(1)).toAbsolutePath();
        String label = label(args);
        String file = args.value("--file").orElse(null);
        String epoch = null;
        SwitchableVault.Joined joined;
        try (KeyFile keyFile = args.value("--keyfile").map(path -> KeyFile.read(Path.of(path))).orElse(null);
             Secret master = Prompts.master(terminal, "Master passphrase of that vault:")) {
            terminal.info("Reading the folder ... (Ctrl+C ends it if it does not answer)");
            while (true) {
                try {
                    joined = vault.join(hint.name(), exchange, file, epoch, label, master, keyFile);
                    break;
                } catch (JoinChoiceException e) {
                    JoinChoiceException.Choice choice = choose(e);
                    if (choice == null) {
                        terminal.info("Nothing was added.");
                        return VaultCli.FAILED;
                    }
                    file = choice.file();
                    epoch = choice.epoch();
                }
            }
        }
        terminal.info("The vault \"" + hint.name() + "\" was added, as " + name(joined.device()) + " had it"
                + (time(joined.publishedAt()) == null ? "" : " on " + time(joined.publishedAt())) + ".");
        if (joined.removed()) {
            terminal.warning("Another file says that this computer was removed from the sync, so what it had may be out of date."
                    + " Check the vault.");
        }
        int code = now(vault.folderSync());
        if (code != VaultCli.OK) {
            terminal.warning("The vault stays on this computer; only its first sync is not complete.");
        }
        return code;
    }

    /** The user sees what each file says of itself and decides: a re-key may be the answer to a leak. Null for none. */
    private JoinChoiceException.Choice choose(JoinChoiceException e) {
        terminal.warning("The folder may hold more than one state of the vault. Nothing was added yet. What stands here is what"
                + " the files say of themselves:");
        int number = 0;
        for (JoinChoiceException.Choice choice : e.choices()) {
            terminal.info("  " + ++number + ": " + name(choice.device())
                    + (time(choice.publishedAt()) == null ? "" : ", " + time(choice.publishedAt()))
                    + (choice.needsKeyFile() ? ", with a key file" : "") + ", " + choice.slots().size() + " unlock method"
                    + (choice.slots().size() == 1 ? "" : "s"));
            if (choice.others().values().stream().anyMatch(verdict -> verdict.name().equals("FORMER"))) {
                terminal.info("     Says that it replaced another state in this folder with a new key (a re-key).");
            }
            if (choice.removed()) {
                terminal.info("     Another file says that this computer was removed from the sync since: may be out of date.");
            }
        }
        if (!e.unopened().isEmpty()) {
            terminal.warning("  " + e.unopened().size() + " further state(s) do not open with this master passphrase. If you changed"
                    + " it elsewhere, start again with the new one.");
        }
        if (!e.unread().isEmpty()) {
            terminal.warning("  " + e.unread().size() + " file(s) could not be read: not downloaded yet, or damaged. They may hold a"
                    + " newer state.");
        }
        if (e.tooMany()) {
            terminal.warning("  The folder holds more files than Hatchlock looked at.");
        }
        String answer = terminal.readLine("Which one do you want to continue with? [1-" + number + ", or nothing to stop]:");
        try {
            int chosen = Integer.parseInt(answer);
            return chosen >= 1 && chosen <= number ? e.choices().get(chosen - 1) : null;
        } catch (NumberFormatException none) {
            return null;
        }
    }

    // ---- texts

    private String problem(String name, String detail) {
        String told = PROBLEMS.get(name);
        return told != null ? told.replace("{vault}", hint.option()) : "An unexpected error stopped the sync" + (detail == null ? "." : ": " + Printable.of(detail));
    }

    private String setUpProblem(SyncSetupException e) {
        return switch (e.problem()) {
            case LABEL -> "Give this computer a name of 1 to 48 bytes (--label <name>).";
            case EXCHANGE_TAKEN -> "That folder already holds a synced vault, this one or another. To add it to this computer: hatch"
                    + " sync join <folder>. To sync this vault beside it, choose another name: hatch sync enable <folder> <name>"
                    + hint.option();
            case REMOVED, LEAVING -> problem(e.problem().name(), null);
            case NO_SNAPSHOT -> "There is no synced vault in that folder. Give the vault's own folder inside the sync folder.";
            case NAME_A_FILE, NOT_ALL_TRIED -> Printable.of(e.getMessage()) + ". Wait until your sync service has finished, or name the file to open"
                    + " with --file <name>.hlsync.";
            default -> Printable.of(e.getMessage()) + ".";
        };
    }

    private static String name(String label) {
        return label == null || label.isBlank() ? "a computer without a name" : "\"" + Printable.of(label) + "\"";
    }

    private static String time(Instant at) {
        return at == null ? "?" : TIME.format(at.atZone(ZoneId.systemDefault()));
    }

    /** What a file says; null if it is no time. */
    private static String time(String at) {
        try {
            return at == null ? null : time(Instant.parse(at));
        } catch (DateTimeParseException e) {
            return null;
        }
    }
}
