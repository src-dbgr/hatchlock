package app.hatchlock.cli;

import app.hatchlock.age.AgeException;
import app.hatchlock.age.AgeFile;
import app.hatchlock.crypto.KeyFile;
import app.hatchlock.crypto.MasterPassphrase;
import app.hatchlock.crypto.Scrypt;
import app.hatchlock.crypto.Secret;
import app.hatchlock.health.BreachList;
import app.hatchlock.importer.CsvExport;
import app.hatchlock.importer.BitwardenJsonExport;
import app.hatchlock.importer.ImportFile;
import app.hatchlock.importer.ImportPreview;
import app.hatchlock.importer.ImportReport;
import app.hatchlock.otp.Totp;
import app.hatchlock.password.CharacterClass;
import app.hatchlock.password.Password;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.token.InvalidTokenException;
import app.hatchlock.token.TokenCodec;
import app.hatchlock.vault.AttachmentDamagedException;
import app.hatchlock.vault.AttachmentInfo;
import app.hatchlock.vault.Entry;
import app.hatchlock.vault.HeapCheck;
import app.hatchlock.vault.EntryContent;
import app.hatchlock.vault.EntryDetails;
import app.hatchlock.vault.EntryDraft;
import app.hatchlock.vault.EntryField;
import app.hatchlock.vault.FieldDraft;
import app.hatchlock.vault.DuplicateMode;
import app.hatchlock.vault.KeyFileRequiredException;
import app.hatchlock.vault.MasterRequiredException;
import app.hatchlock.vault.NoKeyFileException;
import app.hatchlock.vault.NoMasterException;
import app.hatchlock.vault.ReEntry;
import app.hatchlock.vault.ForgetOutcome;
import app.hatchlock.vault.RekeyOutcome;
import app.hatchlock.vault.RotationList;
import app.hatchlock.vault.SlotInfo;
import app.hatchlock.vault.SlotSummary;
import app.hatchlock.vault.ReadOnly;
import app.hatchlock.vault.SlotPolicyException;
import app.hatchlock.vault.SameMasterException;
import app.hatchlock.vault.InvalidRecoveryCodeException;
import app.hatchlock.vault.NoRecoveryCodeException;
import app.hatchlock.vault.RecoveryCodeNotSavedException;
import app.hatchlock.vault.RecoveryCode;
import app.hatchlock.vault.RecoveryCodeOffer;
import app.hatchlock.vault.ReEntryRequiredException;
import app.hatchlock.vault.RecoveryConfirmation;
import app.hatchlock.vault.RecoveryConfirmationException;
import app.hatchlock.vault.WrongRecoveryCodeException;
import app.hatchlock.vault.VaultCorruptedException;
import app.hatchlock.vault.VaultReadOnlyException;
import app.hatchlock.vault.VaultDirectory;
import app.hatchlock.vault.PasswordHealth;
import app.hatchlock.vault.TagRename;
import app.hatchlock.vault.VaultService;
import app.hatchlock.vault.VaultStorageException;
import app.hatchlock.vault.VaultTooNewException;
import app.hatchlock.vault.WrongKeyFileException;
import app.hatchlock.vault.WrongMasterException;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.text.Normalizer;
import java.time.Clock;
import java.time.Duration;
import java.time.LocalDate;
import java.time.YearMonth;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;
import java.util.function.Supplier;

/**
 * The vault from the command line: a second client of the same {@link VaultService} as
 * the web app, but entirely inside the hardened JVM (no browser, no JavaScript strings).
 * <pre>
 *   hatch init                       create the vault, with its recovery code
 *   hatch recover                    forgot the master: new master and new recovery code with the recovery code
 *   hatch recovery-code [new]        whether the vault has a recovery code; a new one that replaces it
 *   hatch slots [remove &lt;id&gt;]        the ways to unlock the vault; remove a passkey or a device (Touch ID, Face ID)
 *   hatch list [search]              list entries
 *   hatch get &lt;search&gt;               show a password (masked unless --show; --copy: clipboard)
 *   hatch notes &lt;search&gt;             show the notes of an entry
 *   hatch fields &lt;search&gt;            show the fields of an entry (hidden values masked unless --show)
 *   hatch field add|set|rm ...       add, change or remove a field (hidden values asked without echo)
 *   hatch totp &lt;search&gt;              show the current one-time code (--copy: clipboard)
 *   hatch new --kind &lt;kind&gt; &lt;title&gt;  new note, card, identity or other entry
 *   hatch add &lt;site&gt; [options]       new entry with a generated password (--stored: a saved one you type)
 *   hatch set-password &lt;search&gt;      replace a saved password
 *   hatch rotate &lt;search&gt; [options]  new password, the old one goes into the history
 *   hatch rm &lt;search&gt;                delete an entry
 *   hatch import &lt;site&gt; &lt;token&gt;      entry for an existing spm1: token
 *   hatch import &lt;file&gt;              import an export: CSV, Bitwarden JSON (also password-protected), age
 *   hatch import-csv &lt;file&gt;          the same as hatch import &lt;file&gt;
 *   hatch export &lt;file&gt; [--plain]    export all entries (age-encrypted; complete Bitwarden JSON, or CSV)
 *   hatch export &lt;file&gt; --select ... export chosen entries (--select words, --tag, --favorites; always encrypted)
 *   hatch export-csv &lt;file&gt;          the same as hatch export --plain
 *   hatch master                     change the master passphrase
 *   hatch keyfile [new|on|off] ...   optional key file (second factor)
 * </pre>
 * Every command that reads entries asks for the master passphrase once, since the entries are
 * encrypted. Options are checked against the command by {@link Commands} before. Contains no
 * cryptography.
 * <p>
 * Wording as in the web app: a <i>saved</i> password is one typed in or imported (kind
 * STORED), previous passwords are numbered from 1, the most recent one.
 */
public final class VaultCli {

    public static final int OK = 0;
    public static final int FAILED = 1;
    /** Wrong usage (unknown command or option); set by Main. */
    public static final int USAGE = 2;
    /** The vault has a newer format than this version reads; nothing was changed (docs/cli.md, "Exit codes"). */
    public static final int TOO_NEW = 3;
    /**
     * A writing command on a vault that is open read-only: a copy under backups/ or .trash/, a read-only
     * medium, a slot only a newer version knows; nothing was changed (docs/cli.md, "Exit codes"). Exit code 5
     * is no longer used (it was the missing recovery code of vaults from before 2.0).
     */
    public static final int READ_ONLY = 4;

    /** An expiry date is shown as near this many days before its last day (as in the web app). */
    static final int EXPIRES_SOON_DAYS = 30;
    /** The limits of the format (concept entry-model-2 3.6): tags per entry, characters per tag. */
    private static final int MAX_TAGS = 20;
    private static final int MAX_TAG = 50;

    /** Commands that write the vault; on a read-only vault they are refused before anything is asked. */
    private static final Set<String> WRITING = Set.of("init", "add", "rotate", "rm", "import", "set-password", "import-csv",
            "master", "keyfile", "recover", "recovery-code", "field", "new", "attach", "detach", "reprompt",
            "tag", "favorite", "expires", "rekey", "rotation", "slots", VaultCli.MERGE_COMMAND);

    /**
     * {@code hatch vaults merge <file> <vault>} runs here as this command on the vault (Main opens it): the
     * merge needs the vault unlocked.
     */
    public static final String MERGE_COMMAND = "vaults-merge";

    /** What the recovery code is for and how to keep it (concept 5.4); shown before every new code. */
    static final List<String> RECOVERY_CODE_EXPLANATION = List.of(
            "If you ever forget your master passphrase, this code is the only way back into this vault. There is no",
            "reset by e-mail: without the code, a forgotten master passphrase means every password in the vault is lost.",
            "Write it on paper by hand and keep it somewhere safe and offline, like a spare house key: with your",
            "important documents, for example, but not next to your computer or in your laptop bag. Not in a photo, a",
            "note app, a cloud document or an e-mail. Anyone with the code and a copy of your vault file can open the",
            "vault. Printing leaves copies in the print queue and the printer; if you print it, use a printer connected",
            "directly to this computer.");

    private static final DateTimeFormatter DATE = DateTimeFormatter.ofPattern("yyyy-MM-dd").withZone(ZoneId.systemDefault());

    /** where prompts and messages go; for {@code hatch init --print-recovery-code} standard error (see {@link #run}) */
    private Terminal terminal;
    private final VaultService vault;
    private final SecureRandom random;
    /** name of the vault (typed to confirm an export) and how to select it, for hints */
    private final VaultHint hint;
    /** the clipboard for --copy, looked up only when needed */
    private final Supplier<Clipboard> clipboard;
    private final Duration clipboardClearAfter;
    /** --keyfile of the current command, null if not given */
    private Path keyFilePath;
    /** whether the current command writes the vault */
    private boolean writing;
    /** --trash-backups of the current command */
    private boolean trashBackups;
    /** scrypt work factor of encrypted exports; lower only in tests */
    private int exportLogN = AgeFile.DEFAULT_LOG_N;
    /** whether standard input and output are a terminal; see {@link #interactive(boolean)} */
    private boolean interactive = true;
    /** the wall clock (today's date for expiry dates); injected in tests */
    private Clock clock = Clock.systemUTC();
    /** the command being run */
    private String command = "";

    /**
     * Whether this run is interactive: standard input and output are a terminal
     * ({@link ConsoleTerminal#isInteractive()}). Without one, {@code hatch init} needs
     * {@code --print-recovery-code}, and the commands that show a new recovery code refuse.
     */
    public VaultCli interactive(boolean value) {
        this.interactive = value;
        return this;
    }

    /** For tests: the clock (today's date for expiry dates). */
    VaultCli clock(Clock value) {
        this.clock = value;
        return this;
    }

    public VaultCli(Terminal terminal, VaultService vault, SecureRandom random) {
        this(terminal, vault, random, VaultDirectory.DEFAULT_NAME);
    }

    public VaultCli(Terminal terminal, VaultService vault, SecureRandom random, String vaultName) {
        this(terminal, vault, random, VaultHint.named(vaultName));
    }

    public VaultCli(Terminal terminal, VaultService vault, SecureRandom random, VaultHint hint) {
        this(terminal, vault, random, hint, SystemClipboard::detect, ClipboardCopy.CLEAR_AFTER);
    }

    VaultCli(Terminal terminal, VaultService vault, SecureRandom random, VaultHint hint,
             Supplier<Clipboard> clipboard, Duration clipboardClearAfter) {
        this.terminal = terminal;
        this.vault = vault;
        this.random = random;
        this.hint = hint;
        this.clipboard = clipboard;
        this.clipboardClearAfter = clipboardClearAfter;
    }

    /** Runs one command and returns the exit code. */
    public int run(Arguments args) {
        Terminal original = terminal;
        if (args.command().equals("init") && args.flag("--print-recovery-code") && !interactive) {
            terminal = terminal.withMessagesOnStandardError(); // standard output carries the recovery code alone
        }
        try {
            return runCommand(args);
        } finally {
            terminal = original;
        }
    }

    /** Wrong usage of a command, found before anything was done (exit code {@link #USAGE}). */
    private static final class UsageException extends RuntimeException {
        UsageException(String message) {
            super(message, null, false, false);
        }
    }

    private int runCommand(Arguments args) {
        keyFilePath = args.value("--keyfile").map(Path::of).orElse(null);
        command = args.command();
        writing = writes(args);
        trashBackups = args.flag("--trash-backups");
        try {
            if (vault.state() == VaultService.State.TOO_NEW) {
                throw new VaultTooNewException(vault.tooNewFormat()); // before any prompt
            }
            if (args.command().equals("init") && !hint.byPath()) {
                VaultDirectory.requireNewName(hint.name()); // not a name that would open as a copy
            }
            if (writes(args)) {
                Optional<ReadOnly> readOnly = vault.readOnly(); // before any prompt (concept 15.3)
                if (readOnly.isPresent()) {
                    throw new VaultReadOnlyException(readOnly.get());
                }
            }
            switch (args.command()) {
                case "init" -> init(args);
                case "recover" -> recover(args);
                case "recovery-code" -> recoveryCode(args);
                case "list" -> list(args);
                case "tags" -> tags();
                case "health" -> health(args);
                case "tag" -> tag(args);
                case "favorite" -> favorite(args);
                case "expires" -> expires(args);
                case "get" -> get(args);
                case "notes" -> notes(args);
                case "fields" -> fields(args);
                case "field" -> field(args);
                case "totp" -> totp(args);
                case "reprompt" -> reprompt(args);
                case "new" -> newEntry(args);
                case "attach" -> attach(args);
                case "attachments" -> attachments(args);
                case "save" -> save(args);
                case "detach" -> detach(args);
                case "add" -> add(args);
                case "rotate" -> rotate(args);
                case "rm" -> remove(args);
                case "import" -> {
                    if (args.positional().size() == 1) {
                        importFile(args); // hatch import <file>
                    } else {
                        importToken(args); // hatch import <site> <token>
                    }
                }
                case "set-password" -> setPassword(args);
                case "import-csv" -> importFile(args);
                case "export" -> export(args, args.flag("--plain"));
                case "export-csv" -> export(args, true);
                case "master" -> changeMaster(args);
                case "keyfile" -> keyFile(args);
                case "rekey" -> rekey(args);
                case "rotation" -> rotation(args);
                case "slots" -> slots(args);
                case MERGE_COMMAND -> mergeCopy(args);
                default -> throw new IllegalArgumentException("Unknown command \"" + args.command() + "\" - see --help");
            }
            return OK;
        } catch (WrongMasterException e) {
            terminal.error("Wrong master passphrase.");
        } catch (WrongKeyFileException e) {
            terminal.error("Wrong key file - it does not belong to this vault.");
        } catch (KeyFileRequiredException e) {
            terminal.error("This vault is protected with a key file. Add --keyfile <file>.");
        } catch (VaultCorruptedException e) {
            terminal.error("The vault data failed its integrity check - it may have been tampered with.");
        } catch (VaultTooNewException e) {
            terminal.error(hint.tooNewMessage(e.format()));
            return TOO_NEW;
        } catch (VaultReadOnlyException e) {
            terminal.error(readOnlyMessage(e.readOnly()));
            return READ_ONLY;
        } catch (UsageException e) {
            terminal.error(e.getMessage());
            return USAGE;
        } catch (WrongRecoveryCodeException e) {
            terminal.error(e.getMessage());
        } catch (NoMasterException | SlotPolicyException e) {
            terminal.error(e.getMessage());
        } catch (RecoveryCodeNotSavedException e) {
            terminal.error(e.getMessage());
        } catch (VaultStorageException e) {
            terminal.error("The vault could not be read or written: " + e.getMessage());
        } catch (InvalidTokenException | IllegalArgumentException | IllegalStateException | NoSuchElementException
                 | AttachmentDamagedException | HeapCheck.Refused e) {
            terminal.error(e.getMessage());
        } catch (AgeException e) {
            terminal.error(e.getMessage());
        } catch (Terminal.EndOfInputException e) {
            terminal.error("Input ended unexpectedly.");
        } finally {
            vault.lockVault();
        }
        return FAILED;
    }

    /** Whether the command writes the vault ({@code keyfile} without on/off and {@code import-csv --dry-run} do not). */
    private static boolean writes(Arguments args) {
        String command = args.command();
        if (!WRITING.contains(command)) {
            return false;
        }
        if (command.equals("keyfile")) {
            return !args.positional().isEmpty() && Set.of("on", "off").contains(args.positional().getFirst());
        }
        if (command.equals("recovery-code")) {
            return !args.positional().isEmpty() && args.positional().getFirst().equals("new");
        }
        if (command.equals("slots")) {
            return !args.positional().isEmpty() && args.positional().getFirst().equals("remove");
        }
        if (command.equals("rotation")) {
            return !args.positional().isEmpty() && Set.of("done", "forget").contains(args.positional().getFirst());
        }
        return !((command.equals("import-csv") || command.equals("import")) && args.flag("--dry-run"));
    }

    /** What a refused writing command prints: why, and how to lift it. */
    private String readOnlyMessage(ReadOnly readOnly) {
        return "The vault is read-only, nothing was changed. " + readOnly.message();
    }

    /**
     * Why a run in what looks like a terminal is not interactive: on Windows, Git Bash and other
     * mintty terminals give Java no console.
     */
    static String noConsoleHint() {
        if (System.console() != null || !System.getProperty("os.name", "").toLowerCase(Locale.ROOT).startsWith("windows")) {
            return "";
        }
        return " No console was detected: in Git Bash or another mintty terminal, run hatch in Windows Terminal,"
                + " PowerShell or cmd, or through winpty (winpty hatch ...).";
    }

    // ---- commands ----

    /**
     * Creates the vault with a master passphrase and a recovery code (concept 5.1, 13.1): with a terminal
     * the code is shown and two of its groups are asked before anything is written; without one it is
     * printed to standard output only with {@code --print-recovery-code}, else nothing is created.
     */
    private void init(Arguments args) throws WrongMasterException, WrongKeyFileException {
        if (vault.state() != VaultService.State.UNINITIALIZED) {
            throw new IllegalStateException("The vault already exists.");
        }
        boolean print = args.flag("--print-recovery-code");
        if (!interactive && !print) {
            throw new UsageException("Without a terminal, hatch init would have to print the vault's recovery code"
                    + " to standard output, where it may end up in a log. Run hatch init in a terminal, or add"
                    + " --print-recovery-code to print it anyway. Nothing was created." + noConsoleHint());
        }
        Prompts.requireHeapFor(vault.kdfParameters());
        try (BreachList breaches = Prompts.breachList(args.value("--breached"))) {
            init(print, breaches);
        }
        terminal.info("Vault created" + (keyFilePath == null ? "." : ", protected with the key file " + keyFilePath + "."));
        terminal.info("Add an entry with: hatch add <site> --user <name>" + hint.option());
    }

    private void init(boolean print, BreachList breaches) throws WrongMasterException, WrongKeyFileException {
        terminal.info("Choose your master passphrase - several random words are best. For a suggestion: hatch passphrase");
        terminal.info("If you ever forget it, the recovery code you get next is the only way back.");
        try (KeyFile keyFile = keyFilePath == null ? null : KeyFile.read(keyFilePath);
             Secret master = Prompts.newMaster(terminal, "Master passphrase:", "Repeat master passphrase:", breaches);
             RecoveryCodeOffer offer = vault.offerRecoveryCode(null)) {
            if (!interactive) {
                create(master, keyFile, new RecoveryConfirmation.Printed());
                printRecoveryCode(offer);
            } else {
                showRecoveryCode(offer);
                confirmRecoveryCode(offer, confirmation -> create(master, keyFile, confirmation));
            }
        }
    }

    private void create(Secret master, KeyFile keyFile, RecoveryConfirmation confirmation) {
        terminal.info("Creating the vault (Argon2id, " + vault.kdfParameters().memoryKiB() / 1024
                + " MiB, for the master passphrase and the recovery code) ...");
        vault.create(master, keyFile, confirmation);
    }

    /** Shows a new recovery code with the explanation of concept 5.4. */
    private void showRecoveryCode(RecoveryCodeOffer offer) {
        terminal.info("");
        terminal.warning("Your recovery code");
        RECOVERY_CODE_EXPLANATION.forEach(terminal::info);
        terminal.info("");
        terminal.secret("Recovery code " + offer.sequence() + " of " + vaultLabel() + ", " + DATE.format(clock.instant())
                + ":", offer.text(), false);
        terminal.info("");
        terminal.info("Write down the whole code with the vault name, the date and the number " + offer.sequence()
                + ", so that you can tell which sheet is current. Letters may be typed in lower case; O counts as 0, I and L as 1.");
    }

    /**
     * {@code hatch init --print-recovery-code} without a terminal: the code alone on standard output, so
     * that a script can take it; what it is for on standard error.
     */
    private void printRecoveryCode(RecoveryCodeOffer offer) {
        terminal.info("The recovery code of " + vaultLabel() + " (number " + offer.sequence() + ") follows on standard output."
                + " It is the only way back into the vault if the master passphrase is forgotten. Print it or write it on"
                + " paper and keep it offline; delete it from wherever this output went. Anyone with the code and a copy"
                + " of the vault file can open the vault.");
        terminal.output(offer.text());
    }

    private String vaultLabel() {
        return "vault \"" + Printable.of(hint.name()) + "\"";
    }

    /** What to do with the two confirmed groups of a recovery code. */
    private interface Commit {
        void with(RecoveryConfirmation confirmation) throws WrongMasterException, WrongKeyFileException;
    }

    /**
     * Asks for the two groups the offer names (without echo; up to three attempts) and commits with
     * them; a mismatch reported by the vault asks again, nothing is written before they match.
     */
    private void confirmRecoveryCode(RecoveryCodeOffer offer, Commit commit) throws WrongMasterException, WrongKeyFileException {
        terminal.info("To confirm that you have it, type two groups of the code (not shown while you type).");
        for (int attempt = 1; ; attempt++) {
            char[] first = terminal.readSecret("Group " + offer.firstGroup() + ":");
            char[] second = null;
            try {
                second = terminal.readSecret("Group " + offer.secondGroup() + ":");
                requireMatchingGroups(offer, first, second); // before anything slow is announced or run
                commit.with(new RecoveryConfirmation.Groups(first, second));
                return;
            } catch (RecoveryConfirmationException e) {
                if (attempt == 3) {
                    throw e;
                }
                terminal.error(e.getMessage());
            } finally {
                Arrays.fill(first, '\0');
                if (second != null) {
                    Arrays.fill(second, '\0');
                }
            }
        }
    }

    /** The groups typed must be those of the offered code (checked again by the vault). */
    private static void requireMatchingGroups(RecoveryCodeOffer offer, char[] first, char[] second) {
        try (RecoveryCode code = RecoveryCode.parse(offer.text())) {
            List<Integer> wrong = new java.util.ArrayList<>();
            if (!code.groupMatches(offer.firstGroup(), first)) {
                wrong.add(offer.firstGroup());
            }
            if (!code.groupMatches(offer.secondGroup(), second)) {
                wrong.add(offer.secondGroup());
            }
            if (!wrong.isEmpty()) {
                throw new RecoveryConfirmationException(wrong);
            }
        }
    }

    /** The recover flow of concept 13.5 ("forgot the master passphrase"): {@code hatch recover}. */
    private void recover(Arguments args) throws WrongRecoveryCodeException, WrongMasterException, WrongKeyFileException {
        try (BreachList breaches = Prompts.breachList(args.value("--breached"))) {
            recover(breaches);
        }
    }

    private void recover(BreachList breaches) throws WrongRecoveryCodeException, WrongMasterException, WrongKeyFileException {
        if (vault.state() == VaultService.State.UNINITIALIZED) {
            throw new IllegalStateException(hint.noVaultMessage());
        }
        requireInteractive("hatch recover");
        if (!vault.slots().recovery()) {
            throw new NoRecoveryCodeException();
        }
        Prompts.requireHeapFor(vault.kdfParameters());
        if (keyFilePath != null) {
            ownKeyFile().close(); // a wrong or unreadable one is refused before the user types anything
        }
        terminal.info("Recover " + vaultLabel() + " with its recovery code: you choose a new master passphrase and get a new"
                + " recovery code. Until both are saved at the end, nothing changes and the current recovery code stays valid.");
        RecoveryCodeOffer offer = null;
        for (int attempt = 1; offer == null; attempt++) {
            char[] code = terminal.readSecret("Recovery code:");
            try {
                RecoveryCode.parse(code).close(); // a typo is reported at once, before anything slow is announced
                terminal.info("Checking the recovery code ...");
                offer = vault.startRecovery(code);
            } catch (InvalidRecoveryCodeException e) {
                if (attempt == 3) {
                    throw e;
                }
                terminal.error(e.getMessage()); // a typo, found before any key derivation
            } finally {
                Arrays.fill(code, '\0');
            }
        }
        try (RecoveryCodeOffer next = offer) {
            terminal.info("The recovery code is right. Choose a new master passphrase - several random words are best."
                    + " For a suggestion: hatch passphrase");
            try (Secret master = Prompts.newMaster(terminal, "New master passphrase:", "Repeat new master passphrase:", breaches);
                 KeyFile keyFile = recoveredKeyFile()) {
                showRecoveryCode(next);
                confirmRecoveryCode(next, confirmation -> {
                    terminal.info("Saving the new master passphrase and recovery code ...");
                    vault.finishRecovery(master, keyFile, confirmation);
                });
            }
            terminal.info("Done: " + vaultLabel() + " has a new master passphrase and recovery code " + next.sequence()
                    + ". No password changed. The old master passphrase and the old recovery code no longer open this file.");
        }
        terminal.warning("Backups and copies of the vault file made before still open with the old master passphrase"
                + " (and, if they were made after the vault had a recovery code, with the old recovery code).");
        offerToTrashOldCopies();
    }

    /** The key file given with --keyfile; on a vault with a key file it must be the vault's own. */
    private KeyFile ownKeyFile() throws WrongKeyFileException {
        KeyFile keyFile = KeyFile.read(keyFilePath);
        try {
            vault.requireOwnKeyFile(keyFile);
            return keyFile;
        } catch (WrongKeyFileException e) {
            keyFile.close();
            throw e;
        }
    }

    /**
     * The key file of the master set by the recover flow: the vault's own (given with --keyfile) if it has
     * one; without --keyfile the user decides explicitly to remove it. Never dropped silently.
     */
    private KeyFile recoveredKeyFile() throws WrongKeyFileException {
        if (!vault.requiresKeyFile()) {
            return keyFilePath == null ? null : KeyFile.read(keyFilePath);
        }
        if (keyFilePath != null) {
            KeyFile keyFile = ownKeyFile(); // again, now against the verified vault and before the new code is shown
            terminal.info("The vault keeps its key file " + Printable.of(keyFilePath.toString()) + ".");
            return keyFile;
        }
        terminal.warning("This vault is protected with a key file, and none was given (--keyfile <file>).");
        String answer;
        try {
            answer = terminal.readLine("Remove the key file from this vault, so that the master passphrase alone opens it? [y/N]:");
        } catch (Terminal.EndOfInputException e) {
            answer = "";
        }
        if (!answer.equalsIgnoreCase("y")) {
            throw new IllegalArgumentException("Nothing was changed. To keep the key file, start again with --keyfile <file>.");
        }
        terminal.warning("The key file is removed: a stolen vault file can then be attacked by guessing the master passphrase.");
        return null;
    }

    /**
     * {@code hatch recovery-code}: whether the vault has a recovery code (its number and date, never the
     * code); {@code hatch recovery-code new}: a new code that replaces it, confirmed with the master.
     */
    private void recoveryCode(Arguments args) throws WrongMasterException, WrongKeyFileException {
        String action = args.positional().isEmpty() ? "" : args.positional().getFirst();
        switch (action) {
            case "" -> {
                unlock();
                vault.recoveryCode().ifPresentOrElse(code -> terminal.info(vaultLabel() + " has recovery code " + code.sequence()
                        + (code.created() == null ? "" : ", created " + DATE.format(code.created())) + "."
                        + " A new one replaces it: hatch recovery-code new" + hint.option()),
                        () -> terminal.info(vaultLabel() + " has no recovery code."
                                + vault.readOnly().map(r -> " It is open read-only: " + r.message()).orElse("")));
            }
            case "new" -> {
                if (args.positional().size() != 1) {
                    throw new IllegalArgumentException("Usage: hatch recovery-code [new]");
                }
                requireInteractive("hatch recovery-code new");
                try (Secret master = unlockWithMaster("Master passphrase:");
                     KeyFile keyFile = vault.requiresKeyFile() ? KeyFile.read(keyFilePath) : null) {
                    terminal.info("The new recovery code replaces the current one once you have confirmed it.");
                    try (RecoveryCodeOffer offer = vault.offerRecoveryCode(new ReEntry.Master(master, keyFile))) {
                        commitNewCode(offer);
                    }
                    terminal.warning("Backups and copies of the vault file made before still open with the old recovery code.");
                    offerToTrashOldCopies();
                }
            }
            default -> throw new IllegalArgumentException("Usage: hatch recovery-code [new]");
        }
    }

    /** Shows an offered code, asks for its groups and commits it. */
    private void commitNewCode(RecoveryCodeOffer offer) throws WrongMasterException, WrongKeyFileException {
        showRecoveryCode(offer);
        confirmRecoveryCode(offer, confirmation -> {
            terminal.info("Saving the recovery code ...");
            vault.commitRecoveryCode(confirmation);
        });
        terminal.info("Recovery code " + offer.sequence() + " is set up and now opens this vault. Hatchlock keeps no copy of"
                + " it: keep the sheet; a code of an earlier number no longer opens this vault file.");
    }

    private void requireInteractive(String what) {
        if (!interactive) {
            throw new IllegalArgumentException(what + " shows a new recovery code and asks you to confirm it, so it needs a"
                    + " terminal. Nothing was changed." + noConsoleHint());
        }
    }

    private void list(Arguments args) throws WrongMasterException, WrongKeyFileException {
        String search = args.rest();
        Optional<String> tag = args.value("--tag").map(t -> Normalizer.normalize(t.strip(), Normalizer.Form.NFC));
        boolean favorites = args.flag("--favorites");
        boolean expiring = args.flag("--expiring");
        Optional<String> sortValue = args.value("--sort");
        Optional<EntryOrder> sort = sortValue.flatMap(EntryOrder::parse);
        if (sortValue.isPresent() && sort.isEmpty()) {
            throw new UsageException("Unknown order \"" + Printable.of(sortValue.get()) + "\" for --sort: use "
                    + EntryOrder.VALUES.replace("|", ", ") + " - see hatch list --help");
        }
        unlock();
        LocalDate today = LocalDate.now(clock.withZone(ZoneId.systemDefault()));
        Map<UUID, EntryDetails> details = allDetails();
        List<Entry> entries = new ArrayList<>(filtered(search, tag, favorites, details).stream()
                .filter(e -> !expiring || expiry(details.get(e.id()), today) != null)
                .toList());
        if (entries.isEmpty()) {
            boolean filtered = tag.isPresent() || favorites || expiring;
            terminal.info(search.isBlank() && !filtered ? "The vault is empty."
                    : search.isBlank() ? "No entry matches these filters."
                    : "No entry matches \"" + search + "\"" + (filtered ? " with these filters." : "."));
            return;
        }
        // --sort: favourites first, each group in that order; else expiring: the earliest first;
        // otherwise favourites first, each group in the vault's order (by name, character by character)
        Comparator<Entry> favoritesFirst = Comparator.comparing(e -> !isFavorite(details.get(e.id())));
        Comparator<Entry> order = sort.isPresent()
                ? favoritesFirst.thenComparing(sort.get().comparator(Locale.getDefault()))
                : expiring
                ? Comparator.comparing(e -> lastDay(details.get(e.id()).expires()))
                : favoritesFirst;
        entries.sort(order);
        List<String> marks = entries.stream().map(e -> marks(details.get(e.id()), today)).toList();
        boolean anyMarks = marks.stream().anyMatch(m -> !m.isEmpty());
        int siteWidth = Math.max(4, entries.stream().mapToInt(e -> e.draft().site().length()).max().orElse(0));
        int userWidth = Math.max(8, entries.stream().mapToInt(e -> e.draft().username().length()).max().orElse(0));
        // data is printed through Printable: a site name must never send escape sequences to the terminal
        String format = "%-" + siteWidth + "s  %-" + userWidth + "s  %-9s  %-22s  %-10s";
        String header = String.format(format, "SITE", "USERNAME", "KIND", "PASSWORD", "UPDATED");
        terminal.info(anyMarks ? header + "  MARKED" : header.stripTrailing());
        for (int i = 0; i < entries.size(); i++) {
            Entry entry = entries.get(i);
            boolean stored = entry.kind() == Entry.Kind.STORED;
            EntryDetails d = details.get(entry.id());
            String kind = d == null ? EntryContent.LOGIN : d.kind();
            boolean login = kind.equals(EntryContent.LOGIN);
            String line = String.format(format, Printable.of(entry.draft().site()), Printable.of(entry.draft().username()),
                    !login ? Printable.of(kind) : stored ? "saved" : "generated",
                    !login || stored ? "-" : summary(entry.token().policy()), DATE.format(entry.updated()));
            terminal.info(anyMarks && !marks.get(i).isEmpty() ? line + "  " + marks.get(i) : line.stripTrailing());
        }
    }

    /** The details of every entry that has them, by id. */
    private Map<UUID, EntryDetails> allDetails() {
        Map<UUID, EntryDetails> details = new HashMap<>();
        for (Entry entry : vault.entries()) {
            detailsOf(entry).ifPresent(d -> details.put(entry.id(), d));
        }
        return details;
    }

    /** The filters of {@code hatch list} and of a selection: every word of the search, a tag, favourites only. */
    private List<Entry> filtered(String search, Optional<String> tag, boolean favorites, Map<UUID, EntryDetails> details) {
        return matching(search).stream()
                .filter(e -> tag.isEmpty() || hasTag(details.get(e.id()), tag.get()))
                .filter(e -> !favorites || isFavorite(details.get(e.id())))
                .toList();
    }

    /** The details of an entry, empty if the vault has none (a vault without kinds). */
    private Optional<EntryDetails> detailsOf(Entry entry) {
        try {
            return Optional.of(vault.details(entry.id()));
        } catch (UnsupportedOperationException | NoSuchElementException e) {
            return Optional.empty();
        }
    }

    private static boolean isFavorite(EntryDetails details) {
        return details != null && details.favorite();
    }

    private static boolean hasTag(EntryDetails details, String tag) {
        return details != null && details.tags().stream().anyMatch(t -> t.equalsIgnoreCase(tag));
    }

    /** The last day an expiry covers: a month means its last day; null if there is none. */
    private static LocalDate lastDay(String expires) {
        if (expires == null) {
            return null;
        }
        try {
            return expires.length() == 7 ? YearMonth.parse(expires).atEndOfMonth() : LocalDate.parse(expires);
        } catch (DateTimeParseException e) {
            return null;
        }
    }

    /** "expired" after the last day, "expires soon" within {@link #EXPIRES_SOON_DAYS} days before; else null. */
    private static String expiry(EntryDetails details, LocalDate today) {
        LocalDate last = details == null ? null : lastDay(details.expires());
        if (last == null) {
            return null;
        }
        if (last.isBefore(today)) {
            return "expired " + details.expires();
        }
        return ChronoUnit.DAYS.between(today, last) <= EXPIRES_SOON_DAYS ? "expires " + details.expires() : null;
    }

    /** What the list shows after an entry: favourite, an expiry that has come or is near, its tags. */
    private static String marks(EntryDetails details, LocalDate today) {
        if (details == null) {
            return "";
        }
        List<String> marks = new ArrayList<>();
        if (details.favorite()) {
            marks.add("favourite");
        }
        String expiry = expiry(details, today);
        if (expiry != null) {
            marks.add(expiry);
        }
        details.tags().stream().map(t -> "#" + Printable.of(t)).forEach(marks::add);
        return String.join("  ", marks);
    }

    /** {@code hatch tags}: every tag with the number of entries that have it, by name. */
    private void tags() throws WrongMasterException, WrongKeyFileException {
        unlock();
        Map<String, String> names = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        Map<String, Integer> counts = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        for (Entry entry : vault.entries()) {
            for (String tag : detailsOf(entry).map(EntryDetails::tags).orElse(List.of())) {
                names.putIfAbsent(tag, tag);
                counts.merge(tag, 1, Integer::sum);
            }
        }
        if (counts.isEmpty()) {
            terminal.info("No entry has a tag. Add one with: hatch tag add <search> --tag <tag>");
            return;
        }
        counts.forEach((key, count) -> terminal.info(String.format(Locale.ROOT, "%5d  %s", count,
                Printable.of(names.get(key)))));
    }

    /**
     * {@code hatch health [--breached <file>]}: weak and reused passwords, and with a Pwned Passwords file the
     * leaked ones, and possible duplicate logins, computed in memory; nothing is written.
     */
    private void health(Arguments args) throws WrongMasterException, WrongKeyFileException {
        Optional<String> file = args.value("--breached");
        // the file is checked before the master passphrase is asked for
        app.hatchlock.health.BreachList breaches = null;
        PasswordHealth health;
        try {
            if (file.isPresent()) {
                breaches = app.hatchlock.health.BreachList.open(app.hatchlock.health.BreachList.localPath(file.get()));
            }
            unlock();
            health = vault.passwordHealth(breaches);
        } catch (java.io.UncheckedIOException e) {
            throw new IllegalArgumentException("Cannot read the Pwned Passwords file " + file.orElseThrow());
        } finally {
            if (breaches != null) {
                breaches.close();
            }
        }
        List<PasswordHealth.Issue> breached = health.issues().stream().filter(i -> i.breached() > 0).toList();
        List<PasswordHealth.Issue> old = health.issues().stream().filter(PasswordHealth.Issue::old)
                .sorted(java.util.Comparator.comparing(PasswordHealth.Issue::setAt)).toList();
        List<PasswordHealth.Issue> weak = health.issues().stream().filter(PasswordHealth.Issue::weak).toList();
        Map<Integer, List<PasswordHealth.Issue>> reused = new TreeMap<>();
        for (PasswordHealth.Issue issue : health.issues()) {
            if (issue.reuseGroup() > 0) {
                reused.computeIfAbsent(issue.reuseGroup(), g -> new ArrayList<>()).add(issue);
            }
        }
        terminal.info("Checked " + health.checked() + (health.checked() == 1 ? " password" : " passwords")
                + (health.breachChecked() ? ", also against the Pwned Passwords file." : "."));
        if (breached.isEmpty() && weak.isEmpty() && reused.isEmpty()) {
            terminal.info(health.breachChecked() ? "No leaked, weak or reused password found."
                    : "No weak or reused password found.");
        }
        if (!breached.isEmpty()) {
            terminal.info("");
            terminal.info("Leaked (" + breached.size() + "), times seen in leaks:");
            for (PasswordHealth.Issue issue : breached) {
                terminal.info(String.format(Locale.ROOT, "%9d  %s", issue.breached(), describe(issue)));
            }
        }
        if (!weak.isEmpty()) {
            terminal.info("");
            terminal.info("Weak (" + weak.size() + "), estimated strength in bits:");
            for (PasswordHealth.Issue issue : weak) {
                terminal.info(String.format(Locale.ROOT, "%5d  %s", issue.bits(), describe(issue)));
            }
        }
        if (!reused.isEmpty()) {
            terminal.info("");
            terminal.info("Reused (" + reused.size() + (reused.size() == 1 ? " password" : " passwords")
                    + " shared by several entries):");
            for (List<PasswordHealth.Issue> group : reused.values()) {
                terminal.info("  " + String.join(", ", group.stream().map(VaultCli::describe).toList()));
            }
        }
        if (!old.isEmpty()) {
            terminal.info("");
            terminal.info("Not changed for over a year (" + old.size() + "), set on:");
            for (PasswordHealth.Issue issue : old) {
                terminal.info("  " + issue.setAt().atZone(java.time.ZoneId.systemDefault()).toLocalDate() + "  " + describe(issue));
            }
        }
        if (!breached.isEmpty() || !weak.isEmpty() || !reused.isEmpty() || !old.isEmpty()) {
            terminal.info("");
            terminal.info("Change them on the website first, then here: hatch rotate <search> (or hatch set-password).");
        }
        if (!health.duplicates().isEmpty()) {
            terminal.info("");
            terminal.info("Possible duplicates (" + health.duplicates().size() + "), the most recently changed first:");
            for (PasswordHealth.Duplicate group : health.duplicates()) {
                PasswordHealth.Member first = group.entries().getFirst();
                terminal.info("  " + Printable.of(first.title()) + " (" + Printable.of(first.username()) + ")"
                        + (group.samePassword() ? ", same password" : ", different passwords"));
                for (PasswordHealth.Member member : group.entries()) {
                    terminal.info("    " + member.updated().atZone(java.time.ZoneId.systemDefault()).toLocalDate()
                            + "  " + (member.kind() == app.hatchlock.vault.Entry.Kind.GENERATED ? "generated" : "saved    ")
                            + "  " + Printable.of(member.title()) + " (" + Printable.of(member.username()) + ")"
                            + (member.url().isEmpty() ? "" : "  " + Printable.of(member.url())));
                }
            }
            terminal.info("Keep one: move the others to the trash in the app (Check passwords), or delete them: hatch rm <search>.");
        }
        if (!health.skipped().isEmpty()) {
            terminal.note("Not checked, the password could not be opened: "
                    + String.join(", ", health.skipped().stream().map(Printable::of).toList()));
        }
    }

    private static String describe(PasswordHealth.Issue issue) {
        return Printable.of(issue.title()) + (issue.username().isEmpty() ? "" : " (" + Printable.of(issue.username()) + ")");
    }

    /** {@code hatch tag add|rm <search> --tag <tags>} and {@code hatch tag rename <old> <new>}. */
    private void tag(Arguments args) throws WrongMasterException, WrongKeyFileException {
        List<String> positional = args.positional();
        String action = positional.isEmpty() ? "" : positional.getFirst();
        if (action.equals("rename")) {
            if (positional.size() != 3 || args.value("--tag").isPresent()) {
                throw new UsageException("Usage: hatch tag rename <old tag> <new tag>");
            }
            renameTag(positional.get(1), positional.get(2));
            return;
        }
        String search = String.join(" ", positional.subList(Math.min(1, positional.size()), positional.size()));
        Optional<String> given = args.value("--tag");
        if (!Set.of("add", "rm").contains(action) || search.isBlank() || given.isEmpty()) {
            throw new UsageException("Usage: hatch tag add|rm <search> --tag <tag>[,<tag>...] - see hatch tag --help");
        }
        List<String> tags = parseTags(given.get());
        unlock();
        Entry entry = select(search);
        EntryDetails details = vault.details(entry.id());
        List<String> result = new ArrayList<>(details.tags());
        List<String> changed = new ArrayList<>();
        for (String tag : tags) {
            boolean present = result.stream().anyMatch(t -> t.equalsIgnoreCase(tag));
            if (action.equals("add") && !present) {
                result.add(tag);
                changed.add(tag);
            } else if (action.equals("rm") && present) {
                result.removeIf(t -> t.equalsIgnoreCase(tag));
                changed.add(tag);
            }
        }
        String name = Printable.of(entry.draft().site());
        if (changed.isEmpty()) {
            terminal.info(name + (action.equals("add") ? " has these tags already." : " has none of these tags."));
            return;
        }
        if (result.size() > MAX_TAGS) {
            throw new IllegalArgumentException("An entry can have at most " + MAX_TAGS + " tags.");
        }
        EntryContent content = EntryContent.of(details);
        vault.editEntry(entry.id(), new EntryContent(content.kind(), content.title(), content.username(), content.urls(),
                content.notes(), result, content.favorite(), content.expires()));
        terminal.info((action.equals("add") ? "Tagged " : "Removed from ") + name + ": "
                + String.join(", ", changed.stream().map(t -> "#" + Printable.of(t)).toList()));
    }

    /** Renames a tag (ignoring case) on every entry that has it, in one transaction; read-only entries keep it. */
    private void renameTag(String from, String to) throws WrongMasterException, WrongKeyFileException {
        String old = Normalizer.normalize(from.strip(), Normalizer.Form.NFC);
        List<String> parsed = parseTags(to);
        if (parsed.size() != 1) {
            throw new IllegalArgumentException("The new name is one tag (no comma).");
        }
        unlock();
        TagRename result = vault.renameTag(old, parsed.getFirst());
        int changed = result.changed();
        int skipped = result.skipped().size();
        if (changed == 0 && skipped == 0) {
            terminal.info("No entry has the tag #" + Printable.of(old) + ".");
            return;
        }
        terminal.info("Renamed #" + Printable.of(old) + " to #" + Printable.of(result.tag()) + " on " + changed
                + (changed == 1 ? " entry." : " entries."));
        if (skipped > 0) {
            terminal.note(skipped + (skipped == 1 ? " entry keeps" : " entries keep") + " the old name: "
                    + String.join(", ", result.skipped().stream().map(Printable::of).toList()) + ".");
        }
    }

    /** Tags as typed, separated by commas: trimmed, NFC, each once (ignoring case); the rules of the format. */
    static List<String> parseTags(String text) {
        List<String> tags = new ArrayList<>();
        for (String raw : text.split(",", -1)) {
            String tag = Normalizer.normalize(raw.strip(), Normalizer.Form.NFC);
            if (tag.isEmpty() || tags.stream().anyMatch(t -> t.equalsIgnoreCase(tag))) {
                continue;
            }
            if (tag.length() > MAX_TAG) {
                throw new IllegalArgumentException("A tag can have at most " + MAX_TAG + " characters.");
            }
            if (tag.codePoints().anyMatch(c -> Character.getType(c) == Character.CONTROL
                    || Character.getType(c) == Character.FORMAT)) {
                throw new IllegalArgumentException("A tag cannot contain control characters.");
            }
            tags.add(tag);
        }
        if (tags.isEmpty()) {
            throw new IllegalArgumentException("Give at least one tag.");
        }
        return tags;
    }

    /** {@code hatch favorite <search> on|off}. */
    private void favorite(Arguments args) throws WrongMasterException, WrongKeyFileException {
        List<String> positional = args.positional();
        String state = positional.isEmpty() ? "" : positional.getLast();
        if (positional.size() < 2 || !Set.of("on", "off").contains(state)) {
            throw new UsageException("Usage: hatch favorite <search> on|off");
        }
        boolean on = state.equals("on");
        unlock();
        Entry entry = select(String.join(" ", positional.subList(0, positional.size() - 1)));
        EntryDetails details = vault.details(entry.id());
        String name = Printable.of(entry.draft().site());
        if (details.favorite() == on) {
            terminal.info(name + (on ? " is a favourite already." : " is not a favourite."));
            return;
        }
        EntryContent content = EntryContent.of(details);
        vault.editEntry(entry.id(), new EntryContent(content.kind(), content.title(), content.username(), content.urls(),
                content.notes(), content.tags(), on, content.expires()));
        terminal.info(on ? name + " is a favourite now: hatch list shows it first." : name + " is no longer a favourite.");
    }

    /** {@code hatch expires <search> <YYYY-MM-DD|YYYY-MM|off>}. */
    private void expires(Arguments args) throws WrongMasterException, WrongKeyFileException {
        List<String> positional = args.positional();
        String date = positional.isEmpty() ? "" : positional.getLast();
        if (positional.size() < 2) {
            throw new UsageException("Usage: hatch expires <search> <YYYY-MM-DD | YYYY-MM | off>");
        }
        String expires = date.equals("off") ? null : date;
        if (expires != null && (!expires.matches("\\d{4}-\\d{2}(-\\d{2})?") || lastDay(expires) == null)) {
            throw new IllegalArgumentException("The date is YYYY-MM-DD or YYYY-MM (a card's month), e.g. 2027-03-31,"
                    + " or off.");
        }
        unlock();
        Entry entry = select(String.join(" ", positional.subList(0, positional.size() - 1)));
        EntryDetails details = vault.details(entry.id());
        String name = Printable.of(entry.draft().site());
        if (Objects.equals(details.expires(), expires)) {
            terminal.info(name + (expires == null ? " has no expiry date." : " expires on " + expires + " already."));
            return;
        }
        EntryContent content = EntryContent.of(details);
        vault.editEntry(entry.id(), new EntryContent(content.kind(), content.title(), content.username(), content.urls(),
                content.notes(), content.tags(), content.favorite(), expires));
        terminal.info(expires == null ? name + " no longer has an expiry date."
                : name + " expires " + (expires.length() == 7 ? "at the end of " : "on ") + expires
                + ". hatch list --expiring shows it from " + EXPIRES_SOON_DAYS + " days before.");
    }

    private void get(Arguments args) throws WrongMasterException, WrongKeyFileException {
        String search = requireSearch(args);
        int previous = previousNumber(args);
        boolean copy = args.flag("--copy");
        if (copy && args.flag("--show")) {
            throw new IllegalArgumentException("Use either --show or --copy.");
        }
        Clipboard target = copy ? clipboard.get() : null; // no clipboard tool: fail before the master is asked for
        unlock();
        Entry entry = select(search);
        if (previous > entry.history().size()) {
            throw new IllegalArgumentException(entry.history().isEmpty() ? "This entry has no previous password."
                    : "This entry has " + entry.history().size() + " previous password(s): --previous 1 to "
                    + entry.history().size() + ".");
        }
        terminal.info(siteAndUser(entry.draft().site(), entry.draft().username()));
        String label = previous == 0 ? "Password" : "Previous password " + previous;
        ClipboardCopy copied = null;
        try (Password password = withReprompt(() -> previous == 0 ? vault.password(entry.id())
                : vault.previousPassword(entry.id(), previous - 1))) {
            if (copy) {
                copied = ClipboardCopy.of(target, password.characters());
            } else {
                terminal.secret(label + ":", password.characters(), !args.flag("--show"));
            }
        }
        if (copied != null) {
            vault.lockVault(); // nothing else is needed while waiting
            terminal.info(label + " copied to the clipboard. It is cleared in " + clipboardClearAfter.toSeconds()
                    + " s if it still holds it - keep this running until then.");
            terminal.info(switch (copied.clearAfter(clipboardClearAfter)) {
                case CLEARED -> "Clipboard cleared.";
                case CHANGED -> "The clipboard has changed meanwhile - left as it is.";
                case CLEARED_UNVERIFIED -> "Clipboard cleared without checking it first: it could not be read back, so"
                        + " something you copied meanwhile is gone as well.";
            });
        }
    }

    /** The notes of an entry. */
    private void notes(Arguments args) throws WrongMasterException, WrongKeyFileException {
        String search = requireSearch(args);
        unlock();
        Entry entry = select(search);
        terminal.info(siteAndUser(entry.draft().site(), entry.draft().username()));
        if (entry.draft().notes().isEmpty()) {
            terminal.info("This entry has no notes.");
            return;
        }
        terminal.info("Notes:");
        terminal.info(Printable.keepingLineBreaks(entry.draft().notes()));
    }

    // ---- kinds and fields (vault format 7) ----

    /**
     * The fields of an entry: text and dates as they are; hidden values and one-time codes stay closed (never
     * opened, so nothing is printed even where the terminal cannot mask) unless --show opens them as
     * {@code get --show} does.
     */
    private void fields(Arguments args) throws WrongMasterException, WrongKeyFileException {
        String search = requireSearch(args);
        boolean show = args.flag("--show");
        unlock();
        Entry entry = select(search);
        EntryDetails details = vault.details(entry.id());
        terminal.info(siteAndUser(entry.draft().site(), entry.draft().username())
                + (details.kind().equals(EntryContent.LOGIN) ? "" : "  (" + Printable.of(details.kind()) + ")"));
        if (details.fields().isEmpty()) {
            terminal.info("This entry has no fields. Add one with: hatch field add " + Printable.of(entry.draft().site())
                    + " --label <label>");
            return;
        }
        boolean closed = false;
        for (int i = 0; i < details.fields().size(); i++) {
            EntryField field = details.fields().get(i);
            String label = String.format("%2d  %s", i + 1, Printable.of(labelOf(field)));
            switch (field.known() ? field.kind() : "") {
                case FieldDraft.TEXT, FieldDraft.DATE -> terminal.info(label + ": " + Printable.keepingLineBreaks(field.value()));
                case FieldDraft.HIDDEN -> {
                    String hint = field.hint() == null || field.hint().isEmpty() ? "" : " " + Printable.of(field.hint());
                    if (!show) {
                        terminal.info(label + ": ••••" + hint);
                        closed = true;
                        continue;
                    }
                    try (Password value = withReprompt(() -> vault.fieldValue(entry.id(), field.id()))) {
                        terminal.secret(label + ":", value.characters(), false);
                    }
                }
                case FieldDraft.TOTP -> {
                    if (!show) {
                        terminal.info(label + ": (one-time code)");
                        closed = true;
                        continue;
                    }
                    try {
                        Totp.Code code = withReprompt(() -> vault.oneTimeCode(entry.id(), field.id()));
                        terminal.info(label + ": " + code.code() + "   (" + code.remaining() + " s left)");
                    } catch (IllegalStateException e) {
                        terminal.warning(label + ": " + e.getMessage());
                    }
                }
                default -> terminal.info(label + ": (a field of a newer Hatchlock, shown there)");
            }
        }
        if (closed) {
            terminal.note("Open hidden values and one-time codes with: hatch fields " + Printable.of(entry.draft().site())
                    + " --show (or hatch totp for a code)");
        }
    }

    /**
     * Runs an operation on an entry; if the entry asks for the master passphrase again (re-prompt, concept
     * entry-model-2 4.2), asks for it once, checks it (one Argon2id run, which opens every such entry for two
     * minutes) and runs the operation again.
     */
    private <T> T withReprompt(RepromptOperation<T> operation) throws WrongMasterException, WrongKeyFileException {
        try {
            return operation.run();
        } catch (ReEntryRequiredException e) {
            terminal.info(e.getMessage());
            try (Secret master = Prompts.master(terminal);
                 KeyFile keyFile = vault.requiresKeyFile() ? KeyFile.read(keyFilePath) : null) {
                vault.verifyReEntry(new ReEntry.Master(master, keyFile));
            }
            return operation.run();
        }
    }

    @FunctionalInterface
    private interface RepromptOperation<T> {
        T run();
    }

    /** {@code hatch reprompt <search> on|off}: sets or clears the re-prompt flag (clearing needs the master again). */
    private void reprompt(Arguments args) throws WrongMasterException, WrongKeyFileException {
        List<String> positional = args.positional();
        String state = positional.isEmpty() ? "" : positional.getLast();
        if (positional.size() < 2 || !Set.of("on", "off").contains(state)) {
            throw new UsageException("Usage: hatch reprompt <search> on|off");
        }
        String search = String.join(" ", positional.subList(0, positional.size() - 1));
        boolean on = state.equals("on");
        unlock();
        Entry entry = select(search);
        EntryDetails details = vault.details(entry.id());
        String name = Printable.of(entry.draft().site());
        if (details.reprompt() == on) {
            terminal.info(name + (on ? " asks for the master passphrase again already." : " has no re-prompt."));
            return;
        }
        EntryContent content = EntryContent.of(details).withReprompt(on);
        withReprompt(() -> vault.editEntry(entry.id(), content));
        terminal.info(on ? name + " now asks for the master passphrase again before its hidden values and one-time codes"
                + " are shown, copied or exported." : name + " no longer asks for the master passphrase again.");
    }

    /** {@code hatch field add|set|rm <search> ...}. */
    private void field(Arguments args) throws WrongMasterException, WrongKeyFileException {
        List<String> positional = args.positional();
        String action = positional.isEmpty() ? "" : positional.getFirst();
        String search = String.join(" ", positional.subList(Math.min(1, positional.size()), positional.size()));
        if (!Set.of("add", "set", "rm").contains(action) || search.isBlank()) {
            throw new UsageException("Usage: hatch field add|set|rm <search> ... - see hatch field --help");
        }
        Optional<String> kind = args.value("--kind");
        if (kind.isPresent() && !FieldDraft.KINDS.contains(kind.get())) {
            throw new IllegalArgumentException("--kind is text, hidden, totp or date.");
        }
        if (kind.map(VaultCli::secretKind).orElse(false) && args.value("--value").isPresent()) {
            throw new IllegalArgumentException(neverOnTheCommandLine(kind.get()));
        }
        switch (action) {
            case "add" -> addField(search, args);
            case "set" -> setField(search, args);
            default -> removeField(search, args);
        }
    }

    private void addField(String search, Arguments args) throws WrongMasterException, WrongKeyFileException {
        String label = args.value("--label").orElseThrow(() -> new IllegalArgumentException(
                "hatch field add needs --label <label>, e.g. --label PIN"));
        if (args.value("--field").isPresent()) {
            throw new IllegalArgumentException("--field selects a field for set and rm; add takes --label.");
        }
        String kind = args.value("--kind").orElse(FieldDraft.TEXT);
        String role = args.value("--role").orElse("");
        unlock();
        Entry entry = select(search);
        char[] secret = null;
        try {
            FieldDraft draft;
            if (secretKind(kind)) {
                secret = readFieldSecret(kind, label);
                draft = FieldDraft.of(kind, label, role, null, secret);
            } else {
                draft = FieldDraft.of(kind, label, role, args.value("--value").orElseGet(() -> terminal.readLine(label + ":")),
                        null);
            }
            vault.addField(entry.id(), draft);
        } finally {
            wipe(secret);
        }
        terminal.info("Added the field " + Printable.of(label) + " to " + Printable.of(entry.draft().site()) + ".");
        if (kind.equals(FieldDraft.TOTP)) {
            oneTimeCodeNotice(entry);
        }
    }

    private void setField(String search, Arguments args) throws WrongMasterException, WrongKeyFileException {
        String which = requireFieldOption(args, "set");
        unlock();
        Entry entry = select(search);
        EntryField field = pickField(vault.details(entry.id()), which);
        if (!field.known()) {
            throw new IllegalArgumentException("The field " + Printable.of(labelOf(field)) + " was written by a newer"
                    + " Hatchlock and cannot be changed here.");
        }
        String kind = args.value("--kind").orElse(field.kind());
        String label = args.value("--label").orElse(field.label());
        String role = args.value("--role").orElse(field.role());
        if (secretKind(kind) && args.value("--value").isPresent()) {
            throw new IllegalArgumentException(neverOnTheCommandLine(kind));
        }
        boolean onlyLabelOrRole = kind.equals(field.kind()) && args.value("--value").isEmpty()
                && (args.value("--label").isPresent() || args.value("--role").isPresent());
        char[] secret = null;
        try {
            FieldDraft draft;
            if (secretKind(kind)) {
                secret = onlyLabelOrRole ? null : readFieldSecret(kind, label);
                draft = FieldDraft.of(kind, label, role, null, secret);
            } else {
                String value = args.value("--value").orElseGet(() -> onlyLabelOrRole ? field.value()
                        : terminal.readLine(label + ":"));
                draft = FieldDraft.of(kind, label, role, value, null);
            }
            FieldDraft change = draft;
            withReprompt(() -> vault.updateField(entry.id(), field.id(), change));
        } finally {
            wipe(secret);
        }
        terminal.info("Changed the field " + Printable.of(label) + " of " + Printable.of(entry.draft().site()) + ".");
        if (kind.equals(FieldDraft.TOTP) && !field.kind().equals(FieldDraft.TOTP)) {
            oneTimeCodeNotice(entry);
        }
    }

    private void removeField(String search, Arguments args) throws WrongMasterException, WrongKeyFileException {
        String which = requireFieldOption(args, "rm");
        unlock();
        Entry entry = select(search);
        EntryField field = pickField(vault.details(entry.id()), which);
        if (!confirmed(args, "Remove the field " + Printable.of(labelOf(field)) + " of " + Printable.of(entry.draft().site())
                + " permanently? [y/N]:")) {
            terminal.info("Nothing changed.");
            return;
        }
        vault.removeField(entry.id(), field.id());
        terminal.info("Removed the field " + Printable.of(labelOf(field)) + ".");
    }

    /** The current one-time code of an entry; --copy puts it on the clipboard and clears it after 20 s. */
    private void totp(Arguments args) throws WrongMasterException, WrongKeyFileException {
        String search = requireSearch(args);
        boolean copy = args.flag("--copy");
        Clipboard target = copy ? clipboard.get() : null; // no clipboard tool: fail before the master is asked for
        unlock();
        Entry entry = select(search);
        EntryDetails details = vault.details(entry.id());
        EntryField field;
        if (args.value("--field").isPresent()) {
            field = pickField(details, args.value("--field").get());
            if (!field.kind().equals(FieldDraft.TOTP)) {
                throw new IllegalArgumentException("The field " + Printable.of(labelOf(field)) + " is not a one-time code.");
            }
        } else {
            List<EntryField> codes = details.fields().stream().filter(f -> f.kind().equals(FieldDraft.TOTP)).toList();
            if (codes.isEmpty()) {
                throw new IllegalArgumentException(Printable.of(entry.draft().site()) + " has no one-time code. Add one"
                        + " with: hatch field add " + Printable.of(entry.draft().site()) + " --label \"One-time code\""
                        + " --kind totp");
            }
            if (codes.size() > 1) {
                throw new IllegalArgumentException(Printable.of(entry.draft().site()) + " has " + codes.size()
                        + " one-time codes; choose one with --field <label or number> (see hatch fields).");
            }
            field = codes.getFirst();
        }
        EntryField chosen = field;
        Totp.Code code = withReprompt(() -> vault.oneTimeCode(entry.id(), chosen.id()));
        terminal.info(siteAndUser(entry.draft().site(), entry.draft().username()));
        if (!copy) {
            terminal.info(Printable.of(labelOf(field)) + ": " + code.code() + "   (" + code.remaining() + " s left)");
            return;
        }
        char[] chars = code.code().toCharArray();
        ClipboardCopy copied;
        try {
            copied = ClipboardCopy.of(target, chars);
        } finally {
            Arrays.fill(chars, '\0');
        }
        vault.lockVault(); // nothing else is needed while waiting
        terminal.info("One-time code copied to the clipboard; it is valid for " + code.remaining() + " s more. It is"
                + " cleared in " + clipboardClearAfter.toSeconds() + " s if it still holds it - keep this running until then.");
        terminal.info(switch (copied.clearAfter(clipboardClearAfter)) {
            case CLEARED -> "Clipboard cleared.";
            case CHANGED -> "The clipboard has changed meanwhile - left as it is.";
            case CLEARED_UNVERIFIED -> "Clipboard cleared without checking it first: it could not be read back, so"
                    + " something you copied meanwhile is gone as well.";
        });
    }

    /** A new entry without a password: a note, a card, an identity or another kind. */
    private void newEntry(Arguments args) throws WrongMasterException, WrongKeyFileException {
        String kind = args.value("--kind").orElseThrow(() -> new IllegalArgumentException(
                "hatch new needs --kind note, card, identity or other."));
        if (kind.equals(EntryContent.LOGIN)) {
            throw new IllegalArgumentException("A login is added with its password: hatch add <site>");
        }
        if (!Set.of(EntryContent.NOTE, EntryContent.CARD, EntryContent.IDENTITY, EntryContent.OTHER).contains(kind)) {
            throw new IllegalArgumentException("--kind is note, card, identity or other.");
        }
        String title = args.positional().isEmpty() ? terminal.readLine("Title:") : args.rest();
        EntryContent content = new EntryContent(kind, title, "", args.value("--url").map(List::of).orElse(List.of()),
                args.value("--notes").orElse(""), List.of(), false, null);
        unlock();
        EntryDetails created = vault.createEntry(content, List.of());
        String name = Printable.of(created.title());
        terminal.info("Added the " + kind + " " + name + ".");
        terminal.info(switch (kind) {
            case EntryContent.CARD -> "Add its fields, e.g.: hatch field add " + name + " --label Number --kind hidden"
                    + " --role card.number (also card.holder, card.expiry --kind date, card.cvv --kind hidden)";
            case EntryContent.IDENTITY -> "Add its fields, e.g.: hatch field add " + name + " --label E-mail --role id.email"
                    + " (also id.name, id.phone, id.address, id.birthdate --kind date, id.document --kind hidden)";
            default -> "Add fields with: hatch field add " + name + " --label <label> [--kind hidden]";
        });
    }

    // ---- attachments (docs/concepts/entry-model-2.md, 7.4)

    /** Most bytes of an attachment (docs/vault-format-7.md, 14.1). */
    static final int MAX_ATTACHMENT_BYTES = 1_048_576;

    /** {@code hatch attach <search> <file>}: adds the file under its own name. */
    private void attach(Arguments args) throws WrongMasterException, WrongKeyFileException {
        List<String> positional = args.positional();
        if (positional.size() < 2) {
            throw new UsageException("Usage: hatch attach <search> <file>");
        }
        String search = String.join(" ", positional.subList(0, positional.size() - 1));
        Path file = Path.of(positional.getLast());
        Path fileName = file.getFileName();
        if (fileName == null) {
            throw new IllegalArgumentException("Give the path of a file: " + Printable.of(file.toString()));
        }
        byte[] content = readAttachment(file); // before the master is asked for: a file too large fails at once
        try {
            unlock();
            Entry entry = select(search);
            AttachmentInfo info = vault.attach(entry.id(), fileName.toString(), content);
            terminal.info("Attached " + Printable.of(info.name()) + " (" + size(info.size()) + ") to "
                    + Printable.of(entry.draft().site()) + ".");
        } finally {
            Arrays.fill(content, (byte) 0);
        }
    }

    /** A regular file of at most 1 MiB, refused by its size before it is read; read into one array. */
    private static byte[] readAttachment(Path file) {
        try {
            if (!Files.isRegularFile(file)) {
                throw new IllegalArgumentException("There is no file " + Printable.of(file.toString()));
            }
            long size = Files.size(file);
            if (size > MAX_ATTACHMENT_BYTES) {
                throw new IllegalArgumentException("The file has " + size(size) + "; an attachment may have at most 1 MiB ("
                        + MAX_ATTACHMENT_BYTES + " bytes).");
            }
            byte[] content = new byte[(int) size];
            try (java.io.InputStream in = Files.newInputStream(file)) {
                int read = in.readNBytes(content, 0, content.length);
                if (read != content.length || in.read() != -1) {
                    Arrays.fill(content, (byte) 0);
                    throw new IllegalArgumentException("The file " + Printable.of(file.toString())
                            + " changed while it was read; try again.");
                }
            }
            return content;
        } catch (IOException e) {
            throw new IllegalArgumentException("Cannot read " + Printable.of(file.toString()) + ": " + e.getMessage(), e);
        }
    }

    /** {@code hatch attachments <search>}: the files of an entry, numbered. */
    private void attachments(Arguments args) throws WrongMasterException, WrongKeyFileException {
        String search = requireSearch(args);
        unlock();
        Entry entry = select(search);
        List<AttachmentInfo> attachments = vault.attachments(entry.id());
        terminal.info(siteAndUser(entry.draft().site(), entry.draft().username()));
        if (attachments.isEmpty()) {
            terminal.info("This entry has no attachments. Add one with: hatch attach " + Printable.of(entry.draft().site())
                    + " <file>");
            return;
        }
        for (int i = 0; i < attachments.size(); i++) {
            AttachmentInfo info = attachments.get(i);
            terminal.info(String.format("%2d  %s   %s, added %s", i + 1, Printable.of(info.name()), size(info.size()),
                    DATE.format(info.created())));
        }
    }

    /**
     * {@code hatch save <search> <name> <path>}: writes the content of an attachment to exactly that path,
     * never over an existing file, readable only by the user.
     */
    private void save(Arguments args) throws WrongMasterException, WrongKeyFileException {
        List<String> positional = args.positional();
        if (positional.size() < 3) {
            throw new UsageException("Usage: hatch save <search> <name or number> <path>");
        }
        String search = String.join(" ", positional.subList(0, positional.size() - 2));
        String which = positional.get(positional.size() - 2);
        Path target = Path.of(positional.getLast());
        if (Files.exists(target, LinkOption.NOFOLLOW_LINKS)) {
            throw new IllegalArgumentException("The file " + Printable.of(target.toString()) + " exists already; hatch save"
                    + " never overwrites a file.");
        }
        unlock();
        Entry entry = select(search);
        AttachmentInfo info = pickAttachment(vault.attachments(entry.id()), which);
        // verified completely before it is returned; an entry with re-prompt asks for the master first
        byte[] content = withReprompt(() -> vault.attachment(entry.id(), info.id()));
        try {
            writeNewPrivateFile(target, content);
        } finally {
            Arrays.fill(content, (byte) 0);
        }
        terminal.info("Saved " + Printable.of(info.name()) + " (" + size(info.size()) + ") to "
                + Printable.of(target.toString()) + " (readable only by you).");
    }

    /** {@code hatch detach <search> <name>}: removes an attachment for good, after a confirmation. */
    private void detach(Arguments args) throws WrongMasterException, WrongKeyFileException {
        List<String> positional = args.positional();
        if (positional.size() < 2) {
            throw new UsageException("Usage: hatch detach <search> <name or number> [--yes]");
        }
        String search = String.join(" ", positional.subList(0, positional.size() - 1));
        String which = positional.getLast();
        unlock();
        Entry entry = select(search);
        AttachmentInfo info = pickAttachment(vault.attachments(entry.id()), which);
        if (!confirmed(args, "Remove the attachment " + Printable.of(info.name()) + " of "
                + Printable.of(entry.draft().site()) + " permanently? [y/N]:")) {
            terminal.info("Nothing changed.");
            return;
        }
        vault.detach(entry.id(), info.id());
        terminal.info("Removed the attachment " + Printable.of(info.name()) + ".");
    }

    /** An attachment by its exact name, or by its number in {@code hatch attachments} (from 1). */
    private static AttachmentInfo pickAttachment(List<AttachmentInfo> attachments, String which) {
        for (AttachmentInfo info : attachments) {
            if (info.name().equals(which)) {
                return info;
            }
        }
        if (which.matches("[0-9]{1,2}")) {
            int number = Integer.parseInt(which);
            if (number >= 1 && number <= attachments.size()) {
                return attachments.get(number - 1);
            }
        }
        throw new NoSuchElementException(attachments.isEmpty() ? "This entry has no attachments."
                : "This entry has no attachment \"" + Printable.of(which) + "\" (see hatch attachments).");
    }

    /** Creates {@code file}, never over an existing one, with mode 600 where the file system is POSIX. */
    private static void writeNewPrivateFile(Path file, byte[] content) {
        boolean posix = file.toAbsolutePath().getFileSystem().supportedFileAttributeViews().contains("posix");
        FileAttribute<?>[] attributes = posix
                ? new FileAttribute<?>[]{PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))}
                : new FileAttribute<?>[0];
        try (FileChannel channel = FileChannel.open(file, Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE),
                attributes)) {
            ByteBuffer buffer = ByteBuffer.wrap(content);
            while (buffer.hasRemaining()) {
                channel.write(buffer);
            }
            channel.force(true);
        } catch (FileAlreadyExistsException e) {
            throw new IllegalArgumentException("The file " + Printable.of(file.toString()) + " exists already; hatch save"
                    + " never overwrites a file.", e);
        } catch (IOException e) {
            throw new IllegalArgumentException("Cannot write " + Printable.of(file.toString()) + ": " + e.getMessage(), e);
        }
    }

    /** A size for people: bytes, KiB or MiB. */
    private static String size(long bytes) {
        if (bytes < 1024) {
            return bytes + (bytes == 1 ? " byte" : " bytes");
        }
        if (bytes < 1024 * 1024) {
            return String.format(Locale.ROOT, "%.1f KiB", bytes / 1024.0);
        }
        return String.format(Locale.ROOT, "%.2f MiB", bytes / (1024.0 * 1024));
    }

    /** What adding a one-time code costs (concept 4.1): said whenever one is added. */
    private void oneTimeCodeNotice(Entry entry) {
        terminal.note("A one-time code in the same vault as the password of " + Printable.of(entry.draft().site())
                + " turns two factors into one for anyone who opens the vault. To keep them apart, put the codes in a"
                + " second vault with its own master passphrase (hatch init --vault codes).");
    }

    private static boolean secretKind(String kind) {
        return kind.equals(FieldDraft.HIDDEN) || kind.equals(FieldDraft.TOTP);
    }

    private static String neverOnTheCommandLine(String kind) {
        return (kind.equals(FieldDraft.TOTP) ? "A one-time code key" : "A hidden value") + " is never taken from the"
                + " command line, where other programs and the shell history can see it: leave out --value, hatch asks"
                + " for it.";
    }

    /** A hidden value (typed twice) or a one-time code key or URI (once), read without echo; the caller wipes it. */
    private char[] readFieldSecret(String kind, String label) {
        if (kind.equals(FieldDraft.TOTP)) {
            return terminal.readSecret("Key or otpauth:// URI of " + Printable.of(label) + " (not shown):");
        }
        char[] first = terminal.readSecret("Value of " + Printable.of(label) + " (not shown):");
        char[] second = null;
        boolean done = false;
        try {
            second = terminal.readSecret("Repeat the value:");
            if (!Prompts.sameChars(first, second)) {
                throw new IllegalArgumentException("The values do not match.");
            }
            done = true;
            return first;
        } finally {
            if (!done) {
                Arrays.fill(first, '\0');
            }
            if (second != null) {
                Arrays.fill(second, '\0');
            }
        }
    }

    private static String requireFieldOption(Arguments args, String action) {
        return args.value("--field").orElseThrow(() -> new IllegalArgumentException("hatch field " + action
                + " needs --field <label or number> (see hatch fields)."));
    }

    /** A field by its number in {@code hatch fields} (from 1) or its label (ignoring case). */
    private static EntryField pickField(EntryDetails details, String which) {
        List<EntryField> fields = details.fields();
        if (which.matches("[0-9]{1,3}")) {
            int number = Integer.parseInt(which);
            if (number < 1 || number > fields.size()) {
                throw new IllegalArgumentException(fields.isEmpty() ? "This entry has no fields."
                        : "This entry has " + fields.size() + " field(s): --field 1 to " + fields.size() + ".");
            }
            return fields.get(number - 1);
        }
        List<EntryField> named = fields.stream().filter(f -> labelOf(f).equalsIgnoreCase(which.strip())).toList();
        if (named.isEmpty()) {
            throw new NoSuchElementException("This entry has no field \"" + Printable.of(which) + "\" (see hatch fields).");
        }
        if (named.size() > 1) {
            throw new IllegalArgumentException("Several fields are called \"" + Printable.of(which) + "\": give its number"
                    + " (see hatch fields).");
        }
        return named.getFirst();
    }

    /** The label of a field, or its role or kind if it has none. */
    private static String labelOf(EntryField field) {
        return !field.label().isEmpty() ? field.label() : !field.role().isEmpty() ? field.role() : field.kind();
    }

    private static void wipe(char[] chars) {
        if (chars != null) {
            Arrays.fill(chars, '\0');
        }
    }

    /** --previous n: 1 = the most recent previous password; 0 if not given (the current password). */
    private static int previousNumber(Arguments args) {
        int previous = args.intValue("--previous", 0);
        if (args.value("--previous").isPresent() && previous < 1) {
            throw new IllegalArgumentException("--previous counts from 1, the most recent previous password.");
        }
        return previous;
    }

    private void add(Arguments args) throws WrongMasterException, WrongKeyFileException {
        String site = args.positional().isEmpty() ? terminal.readLine("Site:") : args.rest();
        EntryDraft draft = new EntryDraft(site, args.value("--url").orElse(""),
                args.value("--user").orElse(""), args.value("--notes").orElse(""));
        if (args.flag("--stored")) {
            addStored(draft, args);
            return;
        }
        PasswordPolicy policy = policy(args, PasswordPolicy.DEFAULT); // invalid options fail before the master
        Prompts.showStrength(terminal, policy);
        unlock();
        if (!noDuplicateOrConfirmed(draft, args)) {
            return;
        }
        Entry entry = vault.add(draft, policy);
        terminal.info("Added " + entry.draft().site() + ".");
        showPassword(entry, args);
    }

    /** An entry with a saved password chosen elsewhere, typed twice. */
    private void addStored(EntryDraft draft, Arguments args) throws WrongMasterException, WrongKeyFileException {
        if (args.value("--length").isPresent() || args.value("--classes").isPresent() || args.flag("--show")) {
            throw new IllegalArgumentException("--length, --classes and --show apply to generated passwords, not to --stored.");
        }
        unlock();
        if (!noDuplicateOrConfirmed(draft, args)) {
            return;
        }
        terminal.info("Enter the existing password of " + draft.site() + ".");
        char[] password = Prompts.newStoredPassword(terminal);
        try {
            vault.addStored(draft, password);
        } finally {
            Arrays.fill(password, '\0');
        }
        terminal.info("Added " + draft.site() + " with a saved password. Show it with: hatch get " + draft.site());
    }

    /**
     * Warns if the vault has an entry for the same account (site and username, ignoring case)
     * already, as the web app does, and asks whether to add another one ({@code --yes}: add).
     */
    private boolean noDuplicateOrConfirmed(EntryDraft draft, Arguments args) {
        List<Entry> existing = vault.duplicatesOf(draft.site(), draft.username());
        if (existing.isEmpty()) {
            return true;
        }
        terminal.warning("The vault already has " + (existing.size() == 1 ? "an entry" : existing.size() + " entries")
                + " for " + accountOf(existing.getFirst().draft()) + ".");
        if (confirmed(args, "Add another entry for the same account? [y/N]:")) {
            return true;
        }
        terminal.info("Nothing changed.");
        return false;
    }

    /** Replaces the password of a STORED entry; the old one goes into the history. */
    private void setPassword(Arguments args) throws WrongMasterException, WrongKeyFileException {
        String search = requireSearch(args);
        unlock();
        Entry entry = select(search);
        if (entry.kind() != Entry.Kind.STORED) {
            throw new IllegalArgumentException(entry.draft().site() + " has a generated password. Replace it with: hatch rotate "
                    + entry.draft().site());
        }
        terminal.info("Enter the new saved password of " + entry.draft().site() + ".");
        char[] password = Prompts.newStoredPassword(terminal);
        try {
            vault.setStoredPassword(entry.id(), password);
        } finally {
            Arrays.fill(password, '\0');
        }
        terminal.info("Saved password of " + entry.draft().site() + " replaced. Show the old one with: hatch get "
                + entry.draft().site() + " --previous 1");
    }

    private void rotate(Arguments args) throws WrongMasterException, WrongKeyFileException {
        String search = requireSearch(args);
        checkPolicyOptions(args); // before the master is asked for
        unlock();
        Entry entry = select(search);
        boolean stored = entry.kind() == Entry.Kind.STORED;
        PasswordPolicy policy = policy(args, stored ? PasswordPolicy.DEFAULT : entry.token().policy());
        String question = stored
                ? "Replace the saved password of " + entry.draft().site() + " by a generated one? It becomes previous password 1. [y/N]:"
                : "Replace the password of " + entry.draft().site() + "? The old one becomes previous password 1. [y/N]:";
        if (!confirmed(args, question)) {
            terminal.info("Nothing changed.");
            return;
        }
        Entry rotated = vault.rotate(entry.id(), policy);
        terminal.info("New password for " + rotated.draft().site() + ". Show the old one with: hatch get "
                + rotated.draft().site() + " --previous 1");
        showPassword(rotated, args);
    }

    private void remove(Arguments args) throws WrongMasterException, WrongKeyFileException {
        String search = requireSearch(args);
        unlock();
        Entry entry = select(search);
        if (!confirmed(args, "Delete " + entry.draft().site() + " permanently? [y/N]:")) {
            terminal.info("Nothing changed.");
            return;
        }
        vault.delete(entry.id());
        terminal.info("Deleted " + entry.draft().site() + ".");
    }

    private void importToken(Arguments args) throws WrongMasterException, WrongKeyFileException, InvalidTokenException {
        if (args.positional().size() != 2) {
            throw new IllegalArgumentException("Usage: hatch import <site> <token>, or hatch import <file>");
        }
        if (args.flag("--dry-run") || args.value("--duplicates").isPresent() || args.flag("--yes")) {
            throw new IllegalArgumentException("--dry-run, --duplicates and --yes are options of hatch import <file>");
        }
        EntryDraft draft = new EntryDraft(args.positional().get(0), args.value("--url").orElse(""),
                args.value("--user").orElse(""), args.value("--notes").orElse(""));
        var token = TokenCodec.decode(args.positional().get(1));
        Entry entry;
        // asked once: unlocks the vault, and derives the token's key if the vault does not have it yet
        try (Secret master = unlockWithMaster("Master passphrase:")) {
            try {
                entry = vault.importToken(draft, token);
            } catch (MasterRequiredException e) {
                // a token created outside the vault: its key is derived once and kept in the vault's keyring
                Prompts.requireHeapFor(token.kdf());
                try (KeyFile keyFile = vault.requiresKeyFile() ? KeyFile.read(keyFilePath) : null) {
                    entry = vault.importToken(draft, token, new ReEntry.Master(master, keyFile));
                }
            }
        }
        terminal.info("Imported " + entry.draft().site() + ".");
    }

    /**
     * Imports an export: a CSV file of another password manager, a Bitwarden JSON export (also a
     * password-protected one, whose password is asked), a Proton Pass export (ZIP, also encrypted with a
     * passphrase), a 1Password export (1PUX, with its attachments), this app's complete export, or an age file
     * with either inside - recognised by the content
     * ({@link ImportFile}). Shows the detected format, the counts
     * and the warnings first; {@code --dry-run} stops there. The file bytes and every password are wiped.
     */
    private void importFile(Arguments args) throws WrongMasterException, WrongKeyFileException, AgeException {
        if (args.positional().size() != 1) {
            throw new IllegalArgumentException("Usage: hatch " + args.command()
                    + " <file> [--dry-run] [--duplicates skip|add] [--yes]");
        }
        if (args.value("--user").isPresent() || args.value("--url").isPresent() || args.value("--notes").isPresent()) {
            throw new IllegalArgumentException("--user, --url and --notes are options of hatch import <site> <token>");
        }
        DuplicateMode mode = DuplicateMode.parse(args.value("--duplicates").orElse("skip"));
        Path path = Path.of(args.positional().getFirst());
        if (Files.isRegularFile(path) && ImportFile.isAgeFile(path)) {
            // decrypted as a stream, twice (entries, then attachments): the file is never whole in memory
            terminal.info("This is an encrypted export (age file).");
            ImportFile.Opened opened;
            try (Secret passphrase = AgeFile.passphrase(terminal.readSecret("Passphrase of the export:"))) {
                terminal.info("Decrypting (scrypt) ...");
                opened = ImportFile.open(path, passphrase);
            }
            try (opened) {
                unlock();
                try (ImportPreview plan = ImportFile.plan(opened, vault.entries(), mode, vault.attachmentRoom(),
                        !args.flag("--dry-run"))) {
                    previewAndImport(args, mode, plan, true);
                }
            }
            return;
        }
        byte[] csv = readImportFile(path);
        ImportFile.Type type;
        try {
            type = ImportFile.typeOf(csv);
        } catch (RuntimeException e) {
            Arrays.fill(csv, (byte) 0);
            throw e;
        }
        boolean encrypted = type.encrypted();
        try {
            if (encrypted) {
                byte[] file = csv;
                terminal.info("This is an " + switch (type) {
                    case AGE -> "encrypted export (age file).";
                    case PROTON_PASS_ENCRYPTED -> "encrypted Proton Pass export (OpenPGP).";
                    default -> "encrypted Bitwarden export (password protected).";
                });
                try (Secret passphrase = AgeFile.passphrase(terminal.readSecret(type == ImportFile.Type.BITWARDEN_ENCRYPTED
                        ? "Password of the export:" : "Passphrase of the export:"))) {
                    terminal.info("Decrypting (" + switch (type) {
                        case AGE -> "scrypt";
                        case PROTON_PASS_ENCRYPTED -> "OpenPGP";
                        default -> "Bitwarden's key derivation";
                    } + ") ...");
                    csv = ImportFile.decrypt(file, passphrase);
                } finally {
                    Arrays.fill(file, (byte) 0);
                }
            }
            unlock();
            try (ImportPreview plan = ImportFile.plan(csv, vault.entries(), mode, vault.attachmentRoom())) {
                Arrays.fill(csv, (byte) 0);
                previewAndImport(args, mode, plan, encrypted);
            }
        } finally {
            Arrays.fill(csv, (byte) 0);
        }
    }


    /**
     * Writes the export through the encryptor: the last chunk is sealed only after the whole content is written;
     * on any failure the stream is aborted, so no shorter but valid file can come of it (the caller deletes it).
     */
    static void sealedExport(BitwardenJsonExport.Streamed export, AgeFile.Encryptor encryptor, java.io.OutputStream out,
                             List<String> skipped) throws IOException {
        AgeFile.Stream age = encryptor.open(out);
        boolean written = false;
        try {
            export.writeTo(age, true, skipped);
            written = true;
        } finally {
            if (!written) {
                age.abort();
            }
        }
        age.close();
    }

    /** Shows the preview of an import (format, counts, warnings) and imports after confirmation; {@code --dry-run} stops. */
    private void previewAndImport(Arguments args, DuplicateMode mode, ImportPreview plan, boolean encrypted) {
        terminal.info("Format: " + plan.format());
        boolean rows = plan instanceof app.hatchlock.importer.ImportPlan; // CSV: logins and rows
        terminal.info(plan.count() + (rows ? " login(s); " : " entr" + (plan.count() == 1 ? "y; " : "ies; "))
                + plan.duplicates() + " already in the vault (same account); " + plan.skipped()
                + (rows ? " row(s) skipped." : " item(s) skipped."));
        if (!plan.notImported().isEmpty()) {
            terminal.info("Not taken over:");
            plan.notImported().forEach(n -> terminal.info("  " + n));
        }
        plan.warnings().forEach(warning -> terminal.warning(warning.message()));
        if (plan instanceof app.hatchlock.importer.EntryImportPlan
                && !plan.format().equals(app.hatchlock.importer.OnePasswordJson.FORMAT)
                && !plan.format().equals(app.hatchlock.importer.BitwardenJson.HATCHLOCK_FORMAT)) {
            terminal.note("Attachments are not part of this export file: only a 1Password export (.1pux) and an"
                    + " encrypted complete export of Hatchlock bring them.");
        }
        int toImport = plan.toImport();
        if (args.flag("--dry-run")) {
            for (int i = 0; i < plan.count(); i++) {
                ImportPreview.Item item = plan.item(i);
                terminal.info("  " + siteAndUser(item.title(), item.username())
                        + (item.kind().equals("login") ? "" : "  [" + item.kind() + "]")
                        + (plan.isDuplicate(i) ? "  (duplicate" + (mode == DuplicateMode.SKIP ? ", skipped)" : ")") : ""));
            }
            terminal.info("Dry run: " + toImport + " entr" + (toImport == 1 ? "y" : "ies") + " would be imported. Nothing changed.");
            return;
        }
        if (toImport == 0) {
            terminal.info("Nothing to import.");
            return;
        }
        if (!confirmed(args, "Import " + toImport + " entr" + (toImport == 1 ? "y" : "ies") + "? [y/N]:")) {
            terminal.info("Nothing changed.");
            return;
        }
        ImportReport report = plan.importInto(vault); // one transaction: all or nothing
        terminal.info("Imported " + report.imported() + " entr" + (report.imported() == 1 ? "y" : "ies")
                + (report.generated() > 0 ? " (" + report.generated() + " restored as generated)" : "")
                + (report.duplicatesSkipped() > 0 ? ", skipped " + report.duplicatesSkipped() + " duplicate(s)" : "") + ".");
        if (!encrypted) {
            terminal.warning("The file contains your passwords in plain text - delete it now.");
        }
    }

    /**
     * A CSV, JSON or ZIP file (Proton Pass, 1PUX) or an encrypted export (age, password-protected Bitwarden, Proton
     * Pass), at most 64 MiB (this app's complete export with attachments), after the heap check for it.
     */
    private static byte[] readImportFile(Path file) {
        try {
            if (!Files.isRegularFile(file)) {
                throw new IllegalArgumentException("There is no file " + file);
            }
            long size = Files.size(file);
            if (size > ImportFile.MAX_FILE_BYTES) {
                throw new IllegalArgumentException("The file is larger than " + app.hatchlock.importer.BitwardenJson.MAX_OWN_EXPORT_FILE_BYTES / (1024 * 1024) + " MiB");
            }
            app.hatchlock.vault.HeapCheck.require(size); // the file, its decrypted content and the attachments in it
            return Files.readAllBytes(file);
        } catch (IOException e) {
            throw new IllegalArgumentException("Cannot read " + file + ": " + e.getMessage(), e);
        }
    }

    /**
     * Writes every entry with its current password to a new file, permissions 600, never overwriting: the
     * complete export as Bitwarden JSON ({@link BitwardenJsonExport}: every kind, field, tag and previous
     * password) or Bitwarden CSV ({@link CsvExport}: logins and notes for other managers), encrypted with a
     * passphrase in the age format (default), or with {@code plain} in plain text after typing the vault name.
     * The format is {@code --format json|csv}; without it, CSV for a file named {@code .csv} or {@code .csv.age}
     * and the complete JSON otherwise.
     * <p>
     * A selection ({@code --select <word> ...}, {@code --tag}, {@code --favorites}, the filters of {@code hatch
     * list}) writes only the entries it names, after showing them: always the complete JSON, always encrypted.
     * Such a file is made to be handed to someone, and a plain file with secrets in it travels through mail,
     * chats and download folders; so there is no {@code --plain} for it (docs/user-guide.md).
     */
    private void export(Arguments args, boolean plain) throws WrongMasterException, WrongKeyFileException {
        String usage = args.command().equals("export-csv") ? "hatch export-csv <file> [--yes]"
                : "hatch export <file> [--format json|csv] [--plain] [--yes]\n"
                + "       hatch export <file> [--select <word> ...] [--tag <tag>] [--favorites] [--yes]";
        Optional<String> tag = args.value("--tag").map(t -> Normalizer.normalize(t.strip(), Normalizer.Form.NFC));
        boolean favorites = args.flag("--favorites");
        boolean selecting = args.flag("--select") || tag.isPresent() || favorites;
        List<String> words = args.positional().isEmpty() ? List.of() : args.positional().subList(1, args.positional().size());
        if (args.positional().isEmpty() || (!words.isEmpty() && !args.flag("--select"))) {
            throw new IllegalArgumentException("Usage: " + usage);
        }
        if (selecting && words.isEmpty() && tag.isEmpty() && !favorites) {
            throw new IllegalArgumentException("--select needs at least one word, e.g. hatch export shared.json.age --select github");
        }
        if (selecting && plain) {
            throw new IllegalArgumentException("A selection is always exported encrypted: it is meant to be handed over,"
                    + " and a plain file would show its passwords to everyone it passes. Leave out --plain.");
        }
        if (selecting && args.value("--format").filter(f -> !f.equals("json")).isPresent()) {
            throw new IllegalArgumentException("A selection is always the complete export (JSON); leave out --format.");
        }
        if (plain && args.value("--breached").isPresent()) {
            throw new IllegalArgumentException("--breached checks the export passphrase, and a --plain export has none."
                    + " Leave out one of them.");
        }
        Optional<String> breached = args.value("--breached");
        try (BreachList checked = Prompts.breachList(breached)) {
            // only opened here, so that a file that cannot be used is named before anything is asked for
        }
        Path file = Path.of(args.positional().getFirst());
        boolean json = selecting || exportsJson(args, file);
        if (Files.exists(file, LinkOption.NOFOLLOW_LINKS)) {
            throw new IllegalArgumentException("The file " + file + " exists already; an export never overwrites a file.");
        }
        if (plain) {
            terminal.warning("The export contains ALL passwords of the vault \"" + hint.name() + "\" in plain text.");
            terminal.warning("Anyone who can read the file can use them. Import it where you need it and delete it right away.");
            terminal.info("An encrypted export is safer: hatch export <file> (without --plain).");
            if (!args.flag("--yes") && !terminal.readLine("Type the vault name (" + hint.name() + ") to export:").equals(hint.name())) {
                terminal.info("Nothing exported.");
                return;
            }
        }
        unlock();
        List<Entry> entries = selecting ? filtered(String.join(" ", words), tag, favorites, allDetails()) : vault.entries();
        if (selecting && !showSelection(args, entries)) {
            return;
        }
        List<String> skipped = new java.util.ArrayList<>();
        List<app.hatchlock.message.Notice> warnings = new java.util.ArrayList<>();
        byte[] content;
        if (plain) {
            content = withReprompt(() -> {
                skipped.clear();
                warnings.clear();
                return json ? BitwardenJsonExport.build(vault, entries, skipped, warnings)
                        : CsvExport.build(vault, entries, skipped, warnings);
            });
        } else {
            terminal.info("Choose a passphrase for the export (at least " + AgeFile.MIN_PASSPHRASE_CHARACTERS
                    + " characters). Several random words are best; for a suggestion: hatch passphrase");
            terminal.info(selecting
                    ? "Not your master passphrase: the other person needs it. Tell it another way than the file, e.g. in person or by phone."
                    : "Better not your master passphrase: you may need to tell it to someone or keep it with the file.");
            try (Secret passphrase = newExportPassphrase(breached)) {
                terminal.info("Encrypting (scrypt, " + (Scrypt.memoryBytes(exportLogN) >> 20) + " MiB) ...");
                if (json) {
                    // streamed into the file: neither the JSON nor the age file is ever whole in memory
                    content = null;
                    withReprompt(() -> {
                        skipped.clear();
                        warnings.clear();
                        try (BitwardenJsonExport.Streamed export = BitwardenJsonExport.stream(vault, entries, skipped,
                                warnings, true);
                             AgeFile.Encryptor encryptor = AgeFile.encryptor(passphrase, exportLogN, random)) {
                            CsvExport.writeNewFile(file, out -> sealedExport(export, encryptor, out, skipped));
                        } catch (IOException e) {
                            throw new IllegalArgumentException("Cannot write " + file + ": " + e.getMessage(), e);
                        }
                        return null;
                    });
                } else {
                    byte[] csv = withReprompt(() -> {
                        skipped.clear();
                        warnings.clear();
                        return CsvExport.build(vault, entries, skipped, warnings);
                    });
                    try {
                        content = AgeFile.encrypt(csv, passphrase, exportLogN, random);
                    } finally {
                        Arrays.fill(csv, (byte) 0);
                    }
                }
            }
        }
        if (content != null) {
            try {
                CsvExport.writeNewFile(file, content);
            } catch (IOException e) {
                throw new IllegalArgumentException("Cannot write " + file + ": " + e.getMessage(), e);
            } finally {
                Arrays.fill(content, (byte) 0);
            }
        }
        String count = entries.size() + " entr" + (entries.size() == 1 ? "y" : "ies");
        String format = (selecting ? "selected entries, " : "") + (json ? "complete Bitwarden JSON" : "Bitwarden CSV");
        String left = json ? (plain ? " Attachments are not in a plain export: the encrypted export (without --plain)"
                + " has them." : " Attachments are included (hatch import brings them back; Bitwarden skips them).")
                : " Previous passwords, tags, cards, identities and attachments are not exported in CSV: use --format json.";
        if (plain) {
            terminal.info("Exported " + count + " to " + file + " (" + format + ", readable only by you)." + left);
        } else {
            terminal.info("Exported " + count + " to " + file + " (" + format + " encrypted with age, readable only by you)."
                    + left);
            if (selecting) {
                terminal.info("The other person imports it into their own vault with: hatch import " + file
                        + "   (or Import / Export > Import file in the Hatchlock app), with the passphrase you chose.");
                terminal.info("This is not a backup of your vault: for that, use hatch vaults backup.");
            } else {
                terminal.info("Import it with: hatch import " + file + "   Or decrypt it with the age tool: age -d -o export."
                        + (json ? "json " : "csv ") + file);
            }
        }
        warnings.forEach(warning -> terminal.warning(warning.message()));
        if (!skipped.isEmpty()) {
            terminal.note("Left out of the export, because the vault could not open them (damaged): "
                    + skipped.stream().map(Printable::of).collect(java.util.stream.Collectors.joining(", ")) + ".");
        }
    }

    /** Lists the entries of a selection and asks to export them (not with --yes); false if there are none or the user declines. */
    private boolean showSelection(Arguments args, List<Entry> entries) {
        if (entries.isEmpty()) {
            terminal.info("No entry matches this selection. Nothing exported. See the entries with: hatch list");
            return false;
        }
        String count = entries.size() + " entr" + (entries.size() == 1 ? "y" : "ies");
        terminal.info(entries.size() == 1 ? "The export holds this entry:" : "The export holds these " + count + ":");
        for (Entry entry : entries) {
            String user = entry.draft().username();
            // through Printable: a site name must never send escape sequences to the terminal
            terminal.info("  " + Printable.of(entry.draft().site()) + (user.isEmpty() ? "" : "  (" + Printable.of(user) + ")"));
        }
        if (!confirmed(args, (entries.size() == 1 ? "Export it" : "Export these " + count) + "? [y/N]")) {
            terminal.info("Nothing exported.");
            return false;
        }
        return true;
    }

    /** {@code --format json|csv}; without it CSV for a file named {@code .csv} or {@code .csv.age}, else JSON. */
    private static boolean exportsJson(Arguments args, Path file) {
        if (args.command().equals("export-csv")) {
            return false;
        }
        Optional<String> format = args.value("--format");
        if (format.isPresent()) {
            return switch (format.get()) {
                case "json" -> true;
                case "csv" -> false;
                default -> throw new IllegalArgumentException("--format is json (complete, the default) or csv");
            };
        }
        String name = file.getFileName() == null ? "" : file.getFileName().toString().toLowerCase(java.util.Locale.ROOT);
        return !(name.endsWith(".csv") || name.endsWith(".csv.age"));
    }

    /**
     * The export passphrase, asked twice, at least {@link AgeFile#MIN_PASSPHRASE_CHARACTERS} characters; not normalised.
     * With {@code --breached} one found in the Pwned Passwords file is refused.
     */
    private Secret newExportPassphrase(Optional<String> breached) {
        char[] first = terminal.readSecret("Export passphrase:");
        char[] second = null;
        try {
            second = terminal.readSecret("Repeat export passphrase:");
            if (!Prompts.sameChars(first, second)) {
                throw new IllegalArgumentException("The passphrases do not match.");
            }
            Secret passphrase = AgeFile.passphrase(first);
            try {
                AgeFile.requireStrongEnough(passphrase);
                try (BreachList breaches = Prompts.breachList(breached)) {
                    Prompts.requireNotLeaked(terminal, breaches, passphrase);
                }
            } catch (IllegalArgumentException e) {
                passphrase.close();
                throw e;
            }
            return passphrase;
        } finally {
            Arrays.fill(first, '\0');
            if (second != null) {
                Arrays.fill(second, '\0');
            }
        }
    }

    /** For tests: encrypted exports with a lower scrypt work factor. */
    VaultCli exportWorkFactor(int logN) {
        this.exportLogN = logN;
        return this;
    }

    /**
     * Changes the master passphrase: the current one (with the key file, if the vault has one)
     * unlocks the vault, then the new one is entered twice. No password changes.
     */
    private void changeMaster(Arguments args) throws WrongMasterException, WrongKeyFileException {
        if (vault.state() == VaultService.State.UNINITIALIZED) {
            throw new IllegalStateException(hint.noVaultMessage());
        }
        try (BreachList breaches = Prompts.breachList(args.value("--breached"))) {
            changeMaster(breaches);
        }
        terminal.info("Master passphrase changed. No password changed" + (vault.requiresKeyFile() ? "; the key file stays the same." : "."));
        terminal.warning("Backups and copies of the vault file made before still open with the old master passphrase.");
        offerToTrashOldCopies();
    }

    private void changeMaster(BreachList breaches) throws WrongMasterException, WrongKeyFileException {
        try (Secret current = unlockWithMaster("Current master passphrase:");
             KeyFile keyFile = vault.requiresKeyFile() ? KeyFile.read(keyFilePath) : null) {
            terminal.info("Choose the new master passphrase - several random words are best; if you forget it, only the"
                    + " recovery code brings you back in. For a suggestion: hatch passphrase");
            try (Secret next = Prompts.newMaster(terminal, "New master passphrase:", "Repeat new master passphrase:", breaches)) {
                if (MasterPassphrase.same(current, next)) {
                    throw new SameMasterException(); // the vault refuses it too; here before the message below
                }
                terminal.info("Changing the master passphrase (Argon2id) ...");
                vault.changeMaster(current, next, keyFile);
            }
        }
    }

    /**
     * {@code hatch rekey} (concept unlock-and-recovery 8, 9): what became known decides whether a re-key is needed;
     * then a new data key, a new master passphrase, a new recovery code (shown and confirmed) and the rotation list,
     * in one transaction. Master vaults only: passkeys cannot be touched from the terminal, so a vault with passkey or
     * device slots is pointed to the web app.
     */
    private void rekey(Arguments args) throws WrongMasterException, WrongKeyFileException {
        if (vault.state() == VaultService.State.UNINITIALIZED) {
            throw new IllegalStateException(hint.noVaultMessage());
        }
        Path newKeyFilePath = args.value("--new-keyfile").map(Path::of).orElse(null);
        boolean noKeyFile = args.flag("--no-keyfile");
        if (newKeyFilePath != null && noKeyFile) {
            throw new UsageException("--new-keyfile and --no-keyfile exclude each other.");
        }
        requireInteractive("hatch rekey");
        SlotSummary slotSet = vault.slots();
        if (slotSet.passkeys() > 0 || slotSet.devices() > 0) {
            throw new IllegalArgumentException("This vault also opens with " + slotSet.passkeys() + " passkey(s) and "
                    + slotSet.devices() + " device(s), which the command line cannot touch. Re-key it in the web app"
                    + " (hatch" + hint.option() + ", Security, \"Something leaked?\"). Nothing was changed.");
        }
        try (BreachList breaches = Prompts.breachList(args.value("--breached"))) {
            rekey(newKeyFilePath, noKeyFile, breaches);
        }
    }

    private void rekey(Path newKeyFilePath, boolean noKeyFile, BreachList breaches) throws WrongMasterException,
            WrongKeyFileException {
        REKEY_EXPLANATION.forEach(terminal::info);
        String answer;
        try {
            answer = terminal.readLine("Could a copy of the vault file be elsewhere, or did malware run while it was"
                    + " unlocked? Re-key now? [y/N]:");
        } catch (Terminal.EndOfInputException e) {
            answer = "";
        }
        if (!answer.equalsIgnoreCase("y")) {
            terminal.info("Nothing was changed. If only the master passphrase or the recovery code was seen and no copy"
                    + " of the file can have left this computer, replacing it is enough: hatch master, hatch"
                    + " recovery-code new.");
            return;
        }
        try (Secret current = unlockWithMaster("Current master passphrase:");
             KeyFile keyFile = vault.requiresKeyFile() ? KeyFile.read(keyFilePath) : null;
             KeyFile newKeyFile = newKeyFilePath != null ? KeyFile.read(newKeyFilePath)
                     : noKeyFile ? null : keyFile == null ? null : KeyFile.read(keyFilePath)) {
            if (noKeyFile && keyFile != null) {
                terminal.warning("The key file is removed: a stolen vault file can then be attacked by guessing the"
                        + " master passphrase.");
            }
            terminal.info("Choose a new master passphrase: the current one may have leaked too. Several random words"
                    + " are best. For a suggestion: hatch passphrase");
            try (Secret next = Prompts.newMaster(terminal, "New master passphrase:", "Repeat new master passphrase:", breaches)) {
                if (MasterPassphrase.same(current, next)) {
                    throw new SameMasterException("A re-key needs a new master passphrase: this is the current one."
                            + " Nothing was changed.");
                }
                ReEntry.Master reEntry = new ReEntry.Master(current, keyFile);
                terminal.info("Checking (Argon2id) ...");
                try (RecoveryCodeOffer offer = vault.offerRekey(reEntry, next, newKeyFile, false)) {
                    showRecoveryCode(offer);
                    RekeyOutcome[] outcome = new RekeyOutcome[1];
                    confirmRecoveryCode(offer, confirmation -> {
                        terminal.info("Re-keying: a new data key, every record sealed anew (Argon2id for the new master"
                                + " passphrase and the recovery code) ...");
                        outcome[0] = vault.rekey(reEntry, next, newKeyFile, false, confirmation);
                    });
                    terminal.info("Done: " + vaultLabel() + " has a new data key, a new master passphrase"
                            + (newKeyFile == null ? "" : newKeyFilePath != null ? ", the key file " + newKeyFilePath : ", its key file")
                            + " and recovery code " + offer.sequence() + ". Every password is still the same.");
                    terminal.warning(outcome[0].open() + " entries were readable with the former key. Their passwords stay"
                            + " valid at the sites until you change them there: hatch rotation" + hint.option());
                }
            }
        }
        terminal.warning("Backups of the vault from before the re-key still open with the old master passphrase and"
                + " recovery code, and give everything they held. Make a new backup now: hatch vaults backup "
                + Printable.of(hint.name()));
        offerToTrashOldCopies();
    }

    /** What a re-key does and does not protect (concept 9.4); shown before {@code hatch rekey} asks anything. */
    static final List<String> REKEY_EXPLANATION = List.of(
            "A re-key gives the vault a new data key, a new master passphrase and a new recovery code. Every password",
            "stays the same, so nothing breaks; the vault puts every entry on a rotation list.",
            "",
            "What it protects: whoever has the former key, the old master passphrase or recovery code, or a copy of the",
            "file from before, cannot open the vault from now on, nor anything you add or change later.",
            "What it does not: a copy from before (backup, sync history, a lost laptop) still opens with the secrets of",
            "its time, and the passwords in it stay valid at the sites until you change them there. The leak is closed",
            "only when every site has a new password: work through the list with hatch rotation.",
            "");

    /**
     * {@code hatch rotation}: the open rotation list after a re-key; {@code hatch rotation done <search>} checks an
     * entry off ("changed at the site"); {@code hatch rotation forget} removes the passwords from before the re-key
     * once the list is empty (concept 9.3).
     */
    private void rotation(Arguments args) throws WrongMasterException, WrongKeyFileException {
        String action = args.positional().isEmpty() ? "" : args.positional().getFirst();
        unlock();
        RotationList list = vault.rotation().orElse(null);
        if (list == null) {
            terminal.info(vaultLabel() + " has no rotation list: it has not been re-keyed, or the list was closed.");
            return;
        }
        switch (action) {
            case "" -> {
                if (list.items().isEmpty()) {
                    terminal.info("Every entry is checked off. Remove the passwords from before the re-key with: hatch"
                            + " rotation forget" + hint.option());
                    return;
                }
                terminal.info(list.items().size() + " entries from before the re-key of " + DATE.format(list.since())
                        + " are open:");
                for (RotationList.Item item : list.items()) {
                    terminal.info("  " + siteAndUser(item.title(), item.username()) + "   " + rotationState(item)
                            + (item.url().isEmpty() ? "" : "   " + Printable.of(item.url())));
                }
                terminal.info("For each: hatch rotate <entry> (new password in the vault), change it at the site, then"
                        + " hatch rotation done <entry>. Other secrets (notes, cards, codes): change them at their source.");
            }
            case "done" -> {
                if (args.positional().size() < 2) {
                    throw new IllegalArgumentException("Usage: hatch rotation done <entry>");
                }
                RotationList.Item item = selectOpen(list, String.join(" ", args.positional().subList(1, args.positional().size())));
                vault.rotationDone(item.id());
                terminal.info("Checked off: " + siteAndUser(item.title(), item.username()) + ". "
                        + (list.items().size() - 1) + " open.");
            }
            case "forget" -> {
                if (!list.items().isEmpty()) {
                    throw new IllegalArgumentException(list.items().size() + " entries are still open: check them off"
                            + " first (hatch rotation" + hint.option() + ").");
                }
                if (!confirmed(args, "Remove every previous password from before the re-key, for good? [y/N]:")) {
                    terminal.info("Nothing changed.");
                    return;
                }
                ForgetOutcome outcome;
                // it removes passwords for good: the master again, like an export
                try (Secret master = Prompts.master(terminal, "Master passphrase (to confirm):");
                     KeyFile keyFile = vault.requiresKeyFile() ? KeyFile.read(keyFilePath) : null) {
                    outcome = vault.forgetBeforeRekey(new ReEntry.Master(master, keyFile));
                }
                terminal.info(outcome.previousRemoved() + " previous passwords removed; the rotation list is closed.");
                if (outcome.stillOld() > 0) {
                    terminal.warning(outcome.stillOld() + " entries still use a password set before the re-key"
                            + (outcome.keysKept() > 0 ? "; the vault keeps the key it needs" : "") + ".");
                }
            }
            default -> throw new IllegalArgumentException("Usage: hatch rotation [done <entry> | forget]");
        }
    }

    /** The confirmation of a device slot's removal (docs/concepts/device-slot.md, section 7). */
    static final String DEVICE_REMOVAL = "This device can no longer unlock the current vault. Copies of the vault made"
            + " before now can still be opened with that device. If the device may be in someone else's hands, also"
            + " re-key the vault.";

    /** The confirmation of a passkey's removal. */
    static final String PASSKEY_REMOVAL = "This passkey can no longer unlock the current vault. Copies of the vault made"
            + " before now can still be opened with it. If the device or security key may be in someone else's hands, also"
            + " re-key the vault.";

    /**
     * {@code hatch slots}: every way to unlock the vault, without secrets (on a vault without a master, which cannot be
     * unlocked here, only their numbers); {@code hatch slots remove <id>}: removes a passkey or a device slot (Touch ID
     * or Face ID of a native app) after a lost or stolen device, with the master typed for it.
     */
    /**
     * Merges a conflict copy into the vault (concept folder-sync 8.4): every version of every entry is kept;
     * where both changed an entry, the later edit is the entry and the other a conflict copy next to it. The
     * copy itself is not changed. Needs a terminal, as every writing command that asks for confirmation.
     */
    private void mergeCopy(Arguments args) throws WrongMasterException, WrongKeyFileException {
        if (args.positional().size() != 1) {
            throw new UsageException("Usage: hatch vaults merge <file> <vault>");
        }
        if (!interactive) {
            throw new IllegalArgumentException("hatch vaults merge writes the vault, so it needs a terminal. Nothing was"
                    + " changed." + noConsoleHint());
        }
        Path copy = Path.of(args.positional().getFirst());
        unlock();
        terminal.info("Merging " + Printable.of(copy.toString()) + " into this vault ...");
        app.hatchlock.vault.MergeOutcome outcome = vault.mergeCopy(copy);
        if (!outcome.changed()) {
            terminal.info("Nothing to merge: the vault already holds everything in the copy. Nothing was changed.");
        } else {
            terminal.info("Merged: " + outcome.added() + " new, " + outcome.updated() + " changed, " + outcome.removed()
                    + " deleted " + (outcome.added() + outcome.updated() + outcome.removed() == 1 ? "entry" : "entries")
                    + ".");
            if (!outcome.copies().isEmpty()) {
                terminal.warning(outcome.copies().size() + (outcome.copies().size() == 1 ? " entry was" : " entries were")
                        + " changed in both. No change was lost: the later edit is the entry, the other one a conflict"
                        + " copy next to it (if one side deleted the entry, the changed version is the copy). Review them"
                        + " in the app (filter Conflicts), keep one version and"
                        + " delete the other.");
            }
        }
        if (!outcome.settings().isEmpty()) {
            terminal.note("Settings taken from the copy: " + String.join(", ", outcome.settings().stream()
                    .map(key -> key.equals("browserAccess") ? "browser access" : "card number hints").toList())
                    + ". Check them in the app.");
        }
        if (outcome.heldSlots() > 0) {
            terminal.note("The copy has other unlock methods (master passphrase, recovery code, passkeys). They were not"
                    + " taken over: this vault opens as before.");
        }
        terminal.info("The copy itself was not changed. Delete it when you no longer need it.");
    }

    private void slots(Arguments args) throws WrongMasterException, WrongKeyFileException {
        String action = args.positional().isEmpty() ? "" : args.positional().getFirst();
        switch (action) {
            case "" -> {
                if (vault.state() == VaultService.State.LOCKED && withoutMaster()) {
                    SlotSummary counts = vault.slots();
                    terminal.info(vaultLabel() + " has no master passphrase. It opens with:");
                    terminal.info("  " + counts.passkeys() + " passkey(s), in the web app");
                    if (counts.devices() > 0) {
                        terminal.info("  " + counts.devices() + " device(s), in their app");
                    }
                    terminal.info("  the recovery code, to set a new master passphrase: hatch recover" + hint.option());
                    return;
                }
                unlock();
                List<SlotInfo> list = vault.slotList();
                terminal.info(vaultLabel() + " opens with:");
                for (SlotInfo slot : list) {
                    terminal.info("  " + slot.shortId() + "  " + describe(slot));
                    if ("passcode".equals(slot.protection())) {
                        terminal.warning("Anyone who knows the login password of " + deviceName(slot)
                                + " and has that Mac can open this vault.");
                    }
                }
                if (list.stream().anyMatch(SlotInfo::removable)) {
                    terminal.info("Remove a passkey or device that is lost or no longer used: hatch slots remove <id>" + hint.option());
                }
            }
            case "remove" -> {
                if (args.positional().size() != 2) {
                    throw new UsageException("Usage: hatch slots remove <id> (the first digits of the id hatch slots shows)");
                }
                String prefix = args.positional().get(1).toLowerCase(Locale.ROOT);
                if (!prefix.matches("[0-9a-f]{" + SlotInfo.SHORT_ID + ",32}")) {
                    throw new UsageException("\"" + Printable.of(args.positional().get(1)) + "\" is not the id of a slot: give"
                            + " at least the " + SlotInfo.SHORT_ID + " hex digits hatch slots shows for it. Nothing was changed.");
                }
                try (Secret master = unlockWithMaster("Master passphrase:");
                     KeyFile keyFile = vault.requiresKeyFile() ? KeyFile.read(keyFilePath) : null) {
                    List<SlotInfo> matches = vault.slotList().stream().filter(s -> s.id().startsWith(prefix)).toList();
                    if (matches.isEmpty()) {
                        throw new IllegalArgumentException("No slot of " + vaultLabel() + " has an id that starts with "
                                + prefix + ". See hatch slots" + hint.option() + ". Nothing was changed.");
                    }
                    if (matches.size() > 1) {
                        throw new IllegalArgumentException(matches.size() + " slots have an id that starts with " + prefix
                                + ": type more digits. Nothing was changed.");
                    }
                    SlotInfo slot = matches.getFirst();
                    ReEntry.Master reEntry = new ReEntry.Master(master, keyFile);
                    if (!slot.removable()) {
                        vault.removeSlot(reEntry, slot.id()); // refused with the reason, before anything is written
                        return;
                    }
                    terminal.info("Remove " + slot.shortId() + "  " + describe(slot) + "?");
                    boolean passkey = slot.kind().equals("passkey");
                    terminal.info(passkey ? PASSKEY_REMOVAL : DEVICE_REMOVAL);
                    String answer;
                    try {
                        answer = args.flag("--yes") ? "y" : terminal.readLine("Remove this "
                                + (passkey ? "passkey" : "device") + "? [y/N]:");
                    } catch (Terminal.EndOfInputException e) {
                        answer = "";
                    }
                    if (!answer.equalsIgnoreCase("y")) {
                        terminal.info("Nothing was changed.");
                        return;
                    }
                    vault.removeSlot(reEntry, slot.id());
                    terminal.info("Removed: " + (passkey ? "the passkey " : "") + deviceName(slot) + " can no longer unlock " + vaultLabel() + ".");
                    SlotSummary left = vault.slots();
                    terminal.info("If the device may be in someone else's hands, re-key the vault: "
                            + (left.passkeys() == 0 && left.devices() == 0 ? "hatch rekey" + hint.option()
                            : "in the web app (hatch" + hint.option() + ", Security, \"Something leaked?\")") + ".");
                }
            }
            default -> throw new UsageException("Usage: hatch slots [remove <id>]");
        }
    }

    /** One line of the slot list; label and meta are written by other apps, so they are made printable. */
    private static String describe(SlotInfo slot) {
        String created = slot.created() == null ? "" : ", added " + DATE.format(slot.created());
        String label = slot.label().isEmpty() ? "" : " \"" + Printable.of(slot.label()) + "\"";
        if (slot.newer()) {
            return "added by a newer Hatchlock (kind " + slot.kindCode() + ")" + label + created + "; kept as it is";
        }
        return switch (slot.kind()) {
            case "master" -> "master passphrase" + created;
            case "recovery" -> "recovery code" + created;
            case "passkey" -> "passkey" + label + created;
            case "device" -> "device" + label + ": " + slot.platform()
                    + (slot.model() != null ? ", " + Printable.of(slot.model()) : slot.modelUnknown() ? ", model unknown" : "")
                    + ", " + (slot.protection() == null ? "protection unknown"
                    : slot.protection().equals("biometry") ? "Touch ID or Face ID" : "device password") + created;
            default -> "kind " + slot.kindCode() + label + created;
        };
    }

    /** The label of a device slot, or its platform and id when it has none. */
    private static String deviceName(SlotInfo slot) {
        String unnamed = slot.kind().equals("passkey") ? slot.shortId() : "the " + slot.platform() + " device " + slot.shortId();
        return slot.label().isEmpty() ? unnamed
                : "\"" + Printable.of(slot.label()) + "\"";
    }

    private static String rotationState(RotationList.Item item) {
        String state = item.readOnly() ? "written by a newer Hatchlock"
                : !item.password() ? "change its secrets at their source"
                : item.rotated() ? "rotated in the vault: change it at the site"
                : "to rotate";
        return item.trashed() ? state + " (in the trash)" : state;
    }

    /** Exactly one open entry of the list: an exact title wins, a single match is taken, else the user chooses. */
    private RotationList.Item selectOpen(RotationList list, String search) {
        List<String> words = Arrays.stream(search.toLowerCase(Locale.ROOT).split("\\s+")).filter(w -> !w.isEmpty()).toList();
        List<RotationList.Item> candidates = list.items().stream().filter(item -> words.stream().allMatch(word ->
                item.title().toLowerCase(Locale.ROOT).contains(word) || item.username().toLowerCase(Locale.ROOT).contains(word)
                        || item.url().toLowerCase(Locale.ROOT).contains(word))).toList();
        List<RotationList.Item> exact = candidates.stream().filter(item -> item.title().equalsIgnoreCase(search)).toList();
        if (exact.size() == 1) {
            return exact.getFirst();
        }
        if (candidates.isEmpty()) {
            throw new NoSuchElementException("No open entry of the rotation list matches \"" + search + "\".");
        }
        if (candidates.size() == 1) {
            return candidates.getFirst();
        }
        for (int i = 0; i < candidates.size(); i++) {
            terminal.info(String.format("%2d  %s", i + 1, siteAndUser(candidates.get(i).title(), candidates.get(i).username())));
        }
        String answer = terminal.readLine("Choose [1-" + candidates.size() + "]:");
        try {
            return candidates.get(Integer.parseInt(answer) - 1);
        } catch (NumberFormatException | IndexOutOfBoundsException e) {
            throw new IllegalArgumentException("Please choose a number between 1 and " + candidates.size() + ".", e);
        }
    }

    /**
     * The optional key file: a second secret in a file. With it, a stolen vault file is
     * useless on its own. Turning it on or off changes no password.
     */
    private void keyFile(Arguments args) throws WrongMasterException, WrongKeyFileException {
        String action = args.positional().isEmpty() ? "" : args.positional().getFirst();
        switch (action) {
            case "" -> {
                if (vault.state() == VaultService.State.UNINITIALIZED) {
                    throw new IllegalStateException(hint.noVaultMessage());
                }
                terminal.info(vault.requiresKeyFile()
                        ? "This vault is protected with a key file. Open it with --keyfile <file>."
                        : "This vault has no key file. Add one with: hatch keyfile new <file>, then hatch keyfile on <file>");
                terminal.info("A key file is a second secret kept in a file, e.g. on a USB stick. Once the vault is protected");
                terminal.info("with it, the vault file alone is useless: nobody can test guesses of your master passphrase");
                terminal.info("without the key file. Copies and backups made before you added it still open with the master");
                terminal.info("passphrase alone, and so does a copy from before the automatic re-key of a vault from an");
                terminal.info("older version.");
                terminal.info("Without the key file you cannot open the vault, so keep a backup. Passwords never change.");
            }
            case "new" -> NewKeyFile.write(terminal, random, args);
            case "on" -> {
                Path file = Path.of(requireFileArgument(args, "hatch keyfile on <file>"));
                try (KeyFile keyFile = KeyFile.read(file)) {
                    // a new master slot with the same master and the new key file (concept 3.1)
                    try (Secret master = unlockWithMaster("Master passphrase:");
                         KeyFile current = vault.requiresKeyFile() ? KeyFile.read(keyFilePath) : null) {
                        vault.setMaster(new ReEntry.Master(master, current), master, keyFile);
                    }
                }
                terminal.info("The vault is now protected with " + file + ". No password changed.");
                terminal.info("From now on open it with --keyfile " + file);
                offerToTrashOldCopies();
            }
            case "off" -> {
                if (vault.state() != VaultService.State.UNINITIALIZED && !vault.requiresKeyFile()) {
                    throw new NoKeyFileException();
                }
                try (Secret master = unlockWithMaster("Master passphrase:");
                     KeyFile current = vault.requiresKeyFile() ? KeyFile.read(keyFilePath) : null) {
                    vault.setMaster(new ReEntry.Master(master, current), master, null);
                }
                terminal.info("Key file protection removed. No password changed; the master passphrase alone opens the vault.");
                offerToTrashOldCopies();
            }
            default -> throw new IllegalArgumentException("Usage: hatch keyfile [new <file> | on <file> | off]");
        }
    }

    private static String requireFileArgument(Arguments args, String usage) {
        if (args.positional().size() != 2) {
            throw new IllegalArgumentException("Usage: " + usage);
        }
        return args.positional().get(1);
    }

    // ---- helpers ----

    private void unlock() throws WrongMasterException, WrongKeyFileException {
        unlock("Master passphrase:");
    }

    /** The vault has no master slot, as far as its file says: this command line cannot unlock it (concept 8). */
    private boolean withoutMaster() {
        SlotSummary slots = vault.slots();
        return !slots.master() && slots.unknown() == 0;
    }

    private void requireMasterSlot() {
        if (vault.state() == VaultService.State.LOCKED && withoutMaster()) {
            throw new NoMasterException(); // before the user types anything
        }
    }

    private void unlock(String prompt) throws WrongMasterException, WrongKeyFileException {
        switch (vault.state()) {
            case UNINITIALIZED -> throw new IllegalStateException(hint.noVaultMessage());
            case UNLOCKED -> {
                return;
            }
            case LOCKED -> {
                requireMasterSlot();
                Prompts.requireHeapFor(vault.kdfParameters());
                if (vault.requiresKeyFile() && keyFilePath == null) {
                    throw new KeyFileRequiredException();
                }
                try (KeyFile keyFile = vault.requiresKeyFile() ? KeyFile.read(keyFilePath) : null;
                     Secret master = Prompts.master(terminal, prompt)) {
                    vault.unlockVault(master, keyFile);
                }
                afterUnlock();
            }
        }
    }

    /** A writing command stops here if the vault is read-only; a reading one notes why. */
    private void afterUnlock() {
        Optional<ReadOnly> readOnly = vault.readOnly();
        if (readOnly.isPresent() && writing) {
            throw new VaultReadOnlyException(readOnly.get()); // before anything else is asked (a new master, a password)
        }
        readOnly.ifPresent(reason -> terminal.note("Note: " + reason.message()));
    }

    /**
     * After a change of the master or the key file: the copies of the vault made before (backups)
     * still open with the old master and key file,
     * and give the same data key. Lists them and moves them to the trash folder if the user wants
     * ({@code --trash-backups}, or a yes). A leak is only closed by a re-key, which a copy of the
     * old data key survives.
     */
    private void offerToTrashOldCopies() {
        if (hint.directory() == null || hint.byPath()) {
            return;
        }
        java.util.Set<Path> copies = new java.util.TreeSet<>(hint.directory().backupsOf(hint.name()));
        if (copies.isEmpty()) {
            return;
        }
        terminal.warning("These copies of the vault still open with the old master passphrase (and key file), and give"
                + " everything in the vault:");
        copies.forEach(copy -> terminal.warning("  " + Printable.of(copy.toString())));
        terminal.info("If you changed it because it may have leaked, moving them away is not enough: other copies"
                + " (sync history, other backups) may exist; only a new vault (a re-key) with new passwords closes that.");
        boolean move = trashBackups;
        if (!move) {
            try {
                move = terminal.readLine("Move them to the trash folder (" + hint.directory().trashFolder() + ")? [y/N]:")
                        .equalsIgnoreCase("y");
            } catch (Terminal.EndOfInputException e) {
                move = false;
            }
        }
        if (!move) {
            terminal.info("They stay where they are.");
            return;
        }
        for (Path copy : copies) {
            terminal.info("Moved to " + Printable.of(hint.directory().moveToTrash(copy).toString()));
        }
    }

    /**
     * Reads the master once, unlocks the vault with it if it is locked, and returns it for an
     * operation that must confirm the master (the caller closes it).
     */
    private Secret unlockWithMaster(String prompt) throws WrongMasterException, WrongKeyFileException {
        if (vault.state() == VaultService.State.UNINITIALIZED) {
            throw new IllegalStateException(hint.noVaultMessage());
        }
        requireMasterSlot();
        if (vault.requiresKeyFile() && keyFilePath == null) {
            throw new KeyFileRequiredException();
        }
        Prompts.requireHeapFor(vault.kdfParameters());
        Secret master = Prompts.master(terminal, prompt);
        try (KeyFile keyFile = vault.requiresKeyFile() ? KeyFile.read(keyFilePath) : null) {
            if (vault.state() == VaultService.State.LOCKED) {
                vault.unlockVault(master, keyFile);
                afterUnlock();
            }
            return master;
        } catch (WrongMasterException | WrongKeyFileException | RuntimeException e) {
            master.close();
            throw e;
        }
    }

    /**
     * Entries that contain every word of the search (in site, username, URL or notes, ignoring
     * case); all entries for an empty search.
     */
    private List<Entry> matching(String search) {
        List<String> words = Arrays.stream(search.toLowerCase(Locale.ROOT).split("\\s+")).filter(w -> !w.isEmpty()).toList();
        return vault.entries().stream().filter(e -> words.stream().allMatch(word -> contains(e, word))).toList();
    }

    private static boolean contains(Entry entry, String word) {
        EntryDraft draft = entry.draft();
        return draft.site().toLowerCase(Locale.ROOT).contains(word)
                || draft.username().toLowerCase(Locale.ROOT).contains(word)
                || draft.url().toLowerCase(Locale.ROOT).contains(word)
                || draft.notes().toLowerCase(Locale.ROOT).contains(word);
    }

    /**
     * Exactly one entry: an exact site match wins, a single match is taken, otherwise the
     * user chooses from a numbered list.
     */
    private Entry select(String search) {
        List<Entry> candidates = matching(search);
        List<Entry> exact = candidates.stream().filter(e -> e.draft().site().equalsIgnoreCase(search)).toList();
        if (exact.size() == 1) {
            return exact.getFirst();
        }
        if (candidates.isEmpty()) {
            throw new NoSuchElementException("No entry matches \"" + search + "\".");
        }
        if (candidates.size() == 1) {
            return candidates.getFirst();
        }
        for (int i = 0; i < candidates.size(); i++) {
            Entry e = candidates.get(i);
            // kind, password and date tell otherwise identical lines apart
            terminal.info(String.format("%2d  %s   %s, updated %s", i + 1, siteAndUser(e.draft().site(), e.draft().username()),
                    e.kind() == Entry.Kind.STORED ? "saved password" : "generated " + summary(e.token().policy()),
                    DATE.format(e.updated())));
        }
        String answer = terminal.readLine("Choose [1-" + candidates.size() + "]:");
        try {
            return candidates.get(Integer.parseInt(answer) - 1);
        } catch (NumberFormatException | IndexOutOfBoundsException e) {
            throw new IllegalArgumentException("Please choose a number between 1 and " + candidates.size() + ".", e);
        }
    }

    /** The kind of an entry ({@code login} for a vault without kinds). */
    private String kindOf(Entry entry) {
        if (entry.token() != null) {
            return EntryContent.LOGIN; // only logins have generated passwords
        }
        try {
            return vault.details(entry.id()).kind();
        } catch (UnsupportedOperationException e) {
            return EntryContent.LOGIN;
        }
    }

    /** "site  ·  username" of data, safe to print (see {@link Printable}). */
    private static String siteAndUser(String site, String username) {
        return Printable.of(site) + (username.isEmpty() ? "" : "  ·  " + Printable.of(username));
    }

    /** The account of an existing entry, as it is stored (it may differ in case from what was typed). */
    private static String accountOf(EntryDraft entry) {
        return entry.username().isEmpty() ? Printable.of(entry.site()) + " without username"
                : siteAndUser(entry.site(), entry.username());
    }

    private static String requireSearch(Arguments args) {
        if (args.positional().isEmpty()) {
            throw new IllegalArgumentException("Which entry? Example: hatch " + args.command() + " github");
        }
        return args.rest();
    }

    /**
     * Checks --length and --classes before the master passphrase is asked for. Their
     * combination with the entry's policy (rotate keeps it) is known only after unlocking.
     */
    private static void checkPolicyOptions(Arguments args) {
        int length = args.intValue("--length", PasswordPolicy.DEFAULT.length());
        if (length < PasswordPolicy.MIN_LENGTH || length > PasswordPolicy.MAX_LENGTH) {
            throw new IllegalArgumentException("--length must be between " + PasswordPolicy.MIN_LENGTH + " and "
                    + PasswordPolicy.MAX_LENGTH + ".");
        }
        var classes = args.value("--classes").map(CharacterClass::parse);
        if (classes.isPresent() && args.value("--length").isPresent()) {
            new PasswordPolicy(length, classes.get()); // e.g. too weak
        }
    }

    private static PasswordPolicy policy(Arguments args, PasswordPolicy defaults) {
        int length = args.intValue("--length", defaults.length());
        return new PasswordPolicy(length, args.value("--classes").map(CharacterClass::parse).orElse(defaults.classes()));
    }

    private boolean confirmed(Arguments args, String question) {
        return args.flag("--yes") || terminal.readLine(question).equalsIgnoreCase("y");
    }

    private void showPassword(Entry entry, Arguments args) throws WrongMasterException, WrongKeyFileException {
        terminal.info("Token:    " + TokenCodec.encode(entry.token()));
        try (Password password = withReprompt(() -> vault.password(entry.id()))) {
            terminal.secret("Password:", password.characters(), !args.flag("--show"));
        }
    }

    private static String summary(PasswordPolicy policy) {
        return String.format("%d · %s · %.0f bits", policy.length(), CharacterClass.shortcuts(policy.classes()), policy.entropyBits());
    }
}
