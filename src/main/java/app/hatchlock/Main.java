package app.hatchlock;

import app.hatchlock.cli.Arguments;
import app.hatchlock.cli.BackgroundCopy;
import app.hatchlock.cli.BrowserCli;
import app.hatchlock.cli.Commands;
import app.hatchlock.cli.ConsoleTerminal;
import app.hatchlock.cli.NewKeyFile;
import app.hatchlock.cli.PassphraseSuggestion;
import app.hatchlock.cli.TokenTool;
import app.hatchlock.cli.SyncCli;
import app.hatchlock.cli.VaultCli;
import app.hatchlock.cli.VaultHint;
import app.hatchlock.cli.VaultsCli;
import app.hatchlock.bridge.host.BrowserHosts;
import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.Randomness;
import app.hatchlock.crypto.Argon2idKdf;
import app.hatchlock.message.Code;
import app.hatchlock.message.Notice;
import app.hatchlock.vault.SqliteVault;
import app.hatchlock.vault.SwitchableVault;
import app.hatchlock.vault.VaultDirectory;
import app.hatchlock.vault.VaultFormat;
import app.hatchlock.vault.VaultInUseException;
import app.hatchlock.vault.VaultService;
import app.hatchlock.web.BridgeEndpoint;
import app.hatchlock.web.BrowserLauncher;
import app.hatchlock.web.ExplanationPage;
import app.hatchlock.web.InstanceFile;
import app.hatchlock.web.WeakenedJvmPage;
import app.hatchlock.web.WebModeRefusedException;
import app.hatchlock.web.WebServer;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.function.BooleanSupplier;
import java.util.function.Function;

public final class Main {

    /** The vault folder in the home folder. */
    static final String FOLDER_NAME = ".hatchlock";
    static final Path DEFAULT_DIRECTORY = Path.of(System.getProperty("user.home")).resolve(FOLDER_NAME);

    static final String USAGE = """
            Usage: hatch [command] [options]        hatch <command> --help shows the details

            Vault in the browser
              hatch                       start the vault in your browser (default); if it runs
                                          already, the browser opens the running app
                --no-browser              only print the address, do not open the browser

            Entries (on the command line, entirely inside the hardened JVM)
              hatch list [<word> ...]     list entries (all words must match)
              hatch get <search>          show a password, masked
                --show                    in plain text
                --copy                    copy it to the clipboard, cleared after 20 s
                --previous <n>            a previous password, 1 = the most recent one
              hatch add <site>            new entry with a generated password
                --user <name> --url <url> --notes <text>
                --length <n> --classes <luds> --show
                --stored                  with a saved password instead (typed in twice)
                --yes                     also if an entry for the same site and username exists
              hatch set-password <search>
                                          replace a saved password (typed in twice)
              hatch rotate <search>       new generated password; the old one becomes previous password 1
                --length <n> --classes <luds> --show --yes
              hatch rm <search> [--yes]   delete an entry
              hatch import <site> <token>
                                          entry for an existing spm1: token
                --user <name> --url <url> --notes <text>

            Import and export
              hatch import-csv <file>     import a CSV export (Bitwarden, 1Password, Chrome/Edge/Brave,
                                          Firefox or a spreadsheet with name/url, username, password)
                --dry-run                 only show what would be imported
                --duplicates skip|add     logins for an account already in the vault (same site and
                                          username, or same username at the same web address;
                                          default: skip)
                --yes                     do not ask for confirmation
                                          also opens an encrypted export (asks for its passphrase)
              hatch export <file>         write ALL entries with their passwords, encrypted with a
                                          passphrase you choose (Bitwarden CSV in the age format,
                                          file mode 600, never overwrites; open it with age -d)
                --plain                   in plain text instead (type the vault name, or --yes)
              hatch export-csv <file>     the same as hatch export <file> --plain

            The vault
              hatch init                  create the vault and its recovery code
                --print-recovery-code     without a terminal: print the code to standard output
              hatch recover               forgot the master passphrase: set a new one with the
                                          recovery code (you get a new recovery code)
              hatch recovery-code [new]   show whether the vault has a recovery code; replace it
              hatch slots                 the ways to unlock the vault (devices with Touch ID or Face ID too)
              hatch slots remove <id>     remove a lost or stolen device
              hatch master                change the master passphrase - no password changes
              hatch keyfile               show whether the vault uses a key file (a second factor)
              hatch keyfile new <file>    write a new key file (keep a backup of it!)
              hatch keyfile on <file>     protect the vault with it - no password changes
              hatch keyfile off           remove the protection - no password changes
              --keyfile <file>            open a protected vault (any vault command, also the browser app)

            Several vaults
              hatch vaults                list the vaults
              hatch vaults rename <from> <to>
              hatch vaults delete <name>  move a vault to the trash folder (type the name or --yes)
              hatch vaults backup <name> [<folder>]
                                          consistent copy, by default into <vault folder>/backups
              hatch vaults restore <file> [<name>]
                                          take a backup or sync conflict copy in as a new vault
              hatch vaults merge <file> <vault>
                                          merge a sync conflict copy into the vault: nothing is lost
              hatch sync                  sync a vault between your computers through a folder
                                          (status, enable, join, now, devices, conflicts, leave;
                                          see hatch sync --help)
              --vault <name>              use another vault, e.g. --vault work (created with hatch init
                                          or in the browser app); default: vault
              --vault <file>.db           a vault file somewhere else

            Without a vault
              hatch passphrase            suggest a master passphrase of random words
                --words <n>               5 to 10 words (default 6, about 77.5 bits)
              hatch token                 generate tokens, show the password of a token (interactive)

            Browser extension
              hatch browser [status]      which browsers may connect to this installation
              hatch browser setup         register the browser connection for your browsers
              hatch browser remove        remove it again

            Only one instance can use a vault at a time. hatch --version shows the version.
            """;

    private Main() {
    }

    public static void main(String[] args) throws Exception {
        Arguments arguments;
        try {
            arguments = Arguments.parse(args);
            if (arguments.command().isEmpty() && arguments.flag("--version")) {
                System.out.println("hatch " + version());
                return;
            }
            Optional<String> help = help(arguments);
            if (help.isPresent()) {
                System.out.print(help.get());
                return;
            }
            Commands.check(arguments);
        } catch (IllegalArgumentException e) {
            System.err.println(e.getMessage());
            if (!e.getMessage().contains("\n")) { // the command's usage is not part of it
                System.err.println("Run hatch --help for all commands.");
            }
            System.exit(VaultCli.USAGE);
            return;
        }
        if (!HardenedJvm.isRequested()) {
            // Before any input is read: restart with the memory-hardening JVM flags
            System.exit(HardenedJvm.relaunch(args));
        }
        // Started hardened (relaunched, or by a packaged launcher): the flags must also be in effect
        if (!HardenedJvm.verify(System.getenv(), System.err)) {
            try {
                if (showsRefusalPage(arguments, System.getProperty("jpackage.app-path"))) {
                    // started from the desktop, where nobody sees standard error: say it in the browser (names only)
                    WeakenedJvmPage.show(HardenedJvm.weakenings(), JvmOptions.appliedVariables(System.getenv()));
                }
            } catch (RuntimeException e) {
                // the page is only a help (an invalid java.io.tmpdir, say); the reason is on standard error
            } finally {
                System.exit(1);
            }
            return;
        }
        // Before any input is read or any key exists: no core dump of this process (a failure stops nothing)
        CoreDumps.Result coreDumps = CoreDumps.prevent();
        if (!coreDumps.ok()) {
            System.err.println(coreDumps.warning());
        }
        System.exit(run(arguments));
    }

    /** The name of the packaged app's own launcher (without {@code .exe}), the one the desktop starts. */
    static final String APP_LAUNCHER = "Hatchlock";

    /**
     * Whether a start that a weakened JVM refuses also shows why in the browser ({@link WeakenedJvmPage}): only the
     * browser app started by the packaged app's own launcher (macOS Finder or Dock, the Windows Start menu, a Linux
     * desktop entry; started without a console, so nobody would see standard error), never {@code hatch} or the jar,
     * whose message on standard error is seen, and not with {@code --no-browser}.
     *
     * @param appPath the launcher that started this JVM ({@code jpackage.app-path}, set by a jpackage launcher), null
     *                if not packaged
     */
    static boolean showsRefusalPage(Arguments arguments, String appPath) {
        if (appPath == null || !arguments.command().isEmpty() || arguments.flag("--no-browser")) {
            return false;
        }
        // the last part of the path, with either separator (Windows takes both)
        String name = appPath.substring(Math.max(appPath.lastIndexOf('/'), appPath.lastIndexOf('\\')) + 1);
        if (name.toLowerCase(java.util.Locale.ROOT).endsWith(".exe")) {
            name = name.substring(0, name.length() - 4);
        }
        return name.equalsIgnoreCase(APP_LAUNCHER);
    }

    /** The version of this build (from the Maven project), "unknown" outside of a build. */
    static String version() {
        return Version.current().orElse("unknown");
    }

    /**
     * The help text for {@code --help}, {@code hatch help} or {@code hatch help <command>}.
     *
     * @throws IllegalArgumentException for help on an unknown command
     */
    static Optional<String> help(Arguments arguments) {
        String topic;
        if (arguments.command().equals("help")) {
            topic = arguments.positional().isEmpty() ? "" : arguments.positional().getFirst();
        } else if (arguments.flag("--help")) {
            topic = arguments.command();
        } else {
            return Optional.empty();
        }
        if (topic.isEmpty() || topic.equals("help")) {
            return Optional.of(USAGE);
        }
        return Optional.of(Commands.find(topic)
                .orElseThrow(() -> new IllegalArgumentException("Unknown command \"" + topic + "\"."))
                .usage() + "\n");
    }

    private static int run(Arguments arguments) throws Exception {
        String command = arguments.command();
        if (command.equals("token")) {
            new TokenTool(ConsoleTerminal.create(), PasswordManager.createDefault(), KdfParameters.DEFAULT).run();
            return 0;
        }
        if (command.equals("passphrase")) {
            return PassphraseSuggestion.run(ConsoleTerminal.create(), Randomness.drbg(), arguments); // no vault needed
        }
        if (command.equals("browser")) {
            return BrowserCli.run(arguments.positional(), arguments.flag("--dev"), BrowserHosts.forCurrentUser(),
                    System.out, System.err);
        }
        if (NewKeyFile.isRequested(arguments)) {
            return NewKeyFile.run(ConsoleTerminal.create(), Randomness.drbg(), arguments); // no vault needed
        }
        VaultDirectory.Location location;
        try {
            location = vaultLocation(arguments.value("--vault").orElse(null));
        } catch (IllegalArgumentException e) {
            System.err.println(e.getMessage());
            return VaultCli.USAGE;
        }
        if (command.equals("vaults") && arguments.positional().size() >= 1
                && arguments.positional().getFirst().equals("merge")) {
            return mergeCopy(arguments, location);
        }
        if (command.equals("vaults")) {
            return new VaultsCli(ConsoleTerminal.create(), location.directory(),
                    VaultHint.of(location, DEFAULT_DIRECTORY).defaultFolder()).run(arguments);
        }
        if (command.equals("sync") && !arguments.positional().isEmpty() && arguments.positional().getFirst().equals("join")) {
            return joinSynced(arguments, location);
        }
        boolean openBrowser = !arguments.flag("--no-browser");
        try {
            if (command.isEmpty()) {
                if (location.explicitFile() != null) {
                    System.err.println("The browser app opens vaults by their name. " + location.explicitFile()
                            + " has no vault name (a backup?): use it with hatch commands (--vault <file>), or take it in"
                            + " as a vault: hatch vaults restore " + location.explicitFile() + " <name>");
                    return VaultCli.USAGE;
                }
                Path keyFile = arguments.value("--keyfile").map(file -> Path.of(file).toAbsolutePath()).orElse(null);
                return startWebApp(location, arguments.value("--vault").isPresent(), keyFile, openBrowser);
            }
            // only an interactive unlock purges the trash (a terminal on standard input and output)
            boolean interactive = ConsoleTerminal.isInteractive();
            try (SqliteVault vault = SqliteVault.open(location.file(), new Argon2idKdf(),
                    Randomness.drbg(), interactive)) {
                return new VaultCli(ConsoleTerminal.create(), vault, Randomness.drbg(),
                        VaultHint.of(location, DEFAULT_DIRECTORY)).interactive(interactive).run(arguments);
            }
        } catch (VaultInUseException e) {
            System.err.println(vaultInUseMessage(location, command.isEmpty()));
            return 1;
        } catch (app.hatchlock.vault.VaultStorageException e) {
            System.err.println(e.getMessage()); // e.g. a vault file of an older format, which is not opened
            return 1;
        } catch (OutOfMemoryError e) {
            System.err.println("Not enough memory for Argon2id.");
            return 1;
        }
    }

    /**
     * {@code hatch vaults merge <file> <vault>}: opens the vault of the folder by name and merges the copy into
     * it (concept folder-sync 8.4); the vault is unlocked from the terminal.
     */
    private static int mergeCopy(Arguments arguments, VaultDirectory.Location location) {
        List<String> words = arguments.positional();
        if (words.size() != 3) {
            System.err.println("Usage: hatch vaults merge <file> <vault>");
            return VaultCli.USAGE;
        }
        VaultDirectory.Location target;
        try {
            VaultDirectory.requireValidName(words.get(2));
            target = new VaultDirectory.Location(location.directory(), words.get(2));
            location.directory().requireExists(words.get(2));
        } catch (IllegalArgumentException | java.util.NoSuchElementException e) {
            System.err.println(e.getMessage());
            return VaultCli.USAGE;
        }
        List<String> argv = new java.util.ArrayList<>(List.of(VaultCli.MERGE_COMMAND, words.get(1)));
        arguments.value("--keyfile").ifPresent(file -> argv.addAll(List.of("--keyfile", file)));
        boolean interactive = ConsoleTerminal.isInteractive();
        try (SqliteVault vault = SqliteVault.open(target.file(), new Argon2idKdf(), Randomness.drbg(), interactive)) {
            return new VaultCli(ConsoleTerminal.create(), vault, Randomness.drbg(), VaultHint.of(target, DEFAULT_DIRECTORY))
                    .interactive(interactive).run(Arguments.parse(argv.toArray(String[]::new)));
        } catch (VaultInUseException e) {
            System.err.println(vaultInUseMessage(target, false));
            return 1;
        } catch (app.hatchlock.vault.VaultStorageException e) {
            System.err.println(e.getMessage());
            return 1;
        } catch (OutOfMemoryError e) {
            System.err.println("Not enough memory for Argon2id.");
            return 1;
        }
    }

    /** {@code hatch sync join <folder>}: makes the vault of {@code --vault} from a synced folder (concept folder-sync 8.2). */
    private static int joinSynced(Arguments arguments, VaultDirectory.Location location) {
        Optional<String> refusal = SyncCli.joinRefusal(arguments, location.explicitFile() != null);
        if (refusal.isPresent()) {
            System.err.println(refusal.get());
            return VaultCli.USAGE;
        }
        VaultHint hint = VaultHint.of(location, DEFAULT_DIRECTORY);
        if (location.directory().exists(location.name())) { // before its lock is taken
            System.err.println(SyncCli.existsMessage(location.name()));
            return 1;
        }
        try (SwitchableVault vault = SwitchableVault.withoutBackgroundSync(location.directory(), location.name(),
                new Argon2idKdf(), Randomness.drbg())) {
            return SyncCli.join(ConsoleTerminal.create(), ConsoleTerminal.isInteractive(), hint, vault, arguments);
        } catch (VaultInUseException e) {
            System.err.println(vaultInUseMessage(location, false));
            return 1;
        } catch (app.hatchlock.vault.VaultStorageException e) {
            System.err.println(e.getMessage());
            return 1;
        } catch (OutOfMemoryError e) {
            System.err.println("Not enough memory for Argon2id.");
            return 1;
        }
    }

    /**
     * Starts the browser app, or hands off to the one that already runs for the folder.
     *
     * @return the exit code
     */
    private static int startWebApp(VaultDirectory.Location location, boolean vaultChosen, Path keyFile,
                                   boolean openBrowser) throws Exception {
        OptionalInt handedOff = handOffToRunningInstance(location, vaultChosen, openBrowser);
        if (handedOff.isPresent()) {
            return handedOff.getAsInt();
        }
        Optional<String> bindRefusal = exclusiveBindRefusal(System.getProperty("os.name"),
                System.getProperty(USE_EXCLUSIVE_BIND));
        if (bindRefusal.isPresent()) { // before the vault is opened or a port is bound
            System.err.println(bindRefusal.get());
            return 1;
        }
        // IPv4-only Java, a Linux IPv6 stack without ::1, a localhost that is not the loopback addresses
        Optional<ExplanationPage> webRefusal = WebServer.startRefusal();
        if (webRefusal.isPresent()) {
            webRefusal.get().show(openBrowser);
            return 1;
        }
        SwitchableVault vault;
        try {
            vault = new SwitchableVault(location.directory(), location.name(), new Argon2idKdf(), Randomness.drbg());
        } catch (VaultInUseException e) {
            return vaultInUseAtStart(location, () -> awaitRunningInstance(location, vaultChosen, openBrowser), System.err);
        }
        OptionalInt ran;
        try (vault) {
            ran = runWeb(vault, keyFile, openBrowser);
        } catch (WebModeRefusedException e) { // no port free on both loopback addresses
            e.page().show(openBrowser);
            return 1;
        }
        if (ran.isPresent()) {
            return ran.getAsInt();
        }
        // Two starts raced and the other one won the folder: use it, as if it had run before.
        OptionalInt other = awaitRunningInstance(location, vaultChosen, openBrowser);
        if (other.isPresent()) {
            return other.getAsInt();
        }
        System.err.println("Hatchlock has just been started a second time for " + location.directory().path()
                + ", but that instance does not answer. Use its window, or quit it and start again.");
        return 1;
    }

    /** Waits for a running instance to show up and hands off to it. */
    @FunctionalInterface
    interface HandOff {
        /** @return the exit code if this start is done (handed off, or told the user why not) */
        OptionalInt await() throws InterruptedException;
    }

    /**
     * A browser start that found its vault open already. Two starts for the same vault may
     * have raced: the other one opened it first and publishes its instance file right after,
     * so this one hands off to it, as if it had run before. Otherwise a hatch command (or an
     * instance that does not answer) holds the vault.
     *
     * @return the exit code
     */
    static int vaultInUseAtStart(VaultDirectory.Location location, HandOff handOff, PrintStream err)
            throws InterruptedException {
        OptionalInt handedOff = handOff.await();
        if (handedOff.isPresent()) {
            return handedOff.getAsInt();
        }
        err.println(vaultInUseMessage(location, true));
        return 1;
    }

    static String vaultInUseMessage(VaultDirectory.Location location, boolean browserStart) {
        return "The vault \"" + location.name() + "\" is open in another instance (the browser app or a hatch command). "
                + "Quit it first" + (browserStart ? "." : ", or use the browser app.");
    }

    /**
     * {@code --vault work} means the vault "work" in the default folder; a path such as
     * {@code --vault ~/backup/work.db} selects that file (and its folder for switching).
     */
    static VaultDirectory.Location vaultLocation(String option) {
        if (option == null) {
            return new VaultDirectory.Location(new VaultDirectory(DEFAULT_DIRECTORY), VaultDirectory.DEFAULT_NAME);
        }
        if (!option.contains("/") && !option.contains("\\") && !option.endsWith(".db")) {
            return new VaultDirectory.Location(new VaultDirectory(DEFAULT_DIRECTORY), VaultDirectory.requireValidName(option));
        }
        return VaultDirectory.locate(Path.of(option));
    }

    /**
     * If the browser app already runs for this vault folder, opens the browser there instead of
     * starting a second one (docs/API.md, "One instance per vault directory").
     *
     * @return the exit code if this start is done: it handed off, or a running instance cannot
     *         be used (newer, or its instance file is not trustworthy); empty to go on
     */
    private static OptionalInt handOffToRunningInstance(VaultDirectory.Location location, boolean vaultChosen,
                                                        boolean openBrowser) {
        InstanceFile.Lookup found = InstanceFile.find(location.directory().path());
        Optional<ExplanationPage> refusal = ExplanationPage.forStatus(found.status());
        if (refusal.isPresent()) {
            refusal.get().show(openBrowser); // printed, and opened as a page: a start from the Dock has no terminal
            return OptionalInt.of(1);
        }
        if (found.status() != InstanceFile.Status.RUNNING) {
            return OptionalInt.empty();
        }
        InstanceFile.Running running = found.running();
        System.out.println("Hatchlock is already running for " + location.directory().path() + ".");
        if (running.version() != null) { // named in its answer after the proof verified: information only
            System.out.println("It is version " + running.version() + ".");
        }
        if (running.older()) {
            System.out.println("An older Hatchlock is running; quit it to use this version.");
        }
        handOffNote(running.vaultName(), location, vaultChosen).ifPresent(System.out::println);
        openOrPrintAddress(openBrowser, BrowserLauncher::openAndWait, running.url(), "Opened it in your browser.",
                ConsoleTerminal::isInteractive, System.out);
        return OptionalInt.of(0);
    }

    /** Why a running instance is not used, for the statuses that end this start without a hand-off. */
    static Optional<String> handOffRefusal(InstanceFile.Status status) {
        return ExplanationPage.forStatus(status).map(ExplanationPage::text);
    }

    /** The JDK's switch for exclusive port binding on Windows ({@code SO_EXCLUSIVEADDRUSE}). */
    static final String USE_EXCLUSIVE_BIND = "sun.net.useExclusiveBind";

    /**
     * Why the browser app does not start on this JVM: on Windows, only the JDK's exclusive
     * binding ({@code SO_EXCLUSIVEADDRUSE}, on by default) keeps another process from binding
     * the app's loopback port as well and receiving its requests. A value of
     * {@code sun.net.useExclusiveBind} that the JDK reads as off turns it off: it reads the
     * property as on when it is absent or empty, otherwise as {@link Boolean#parseBoolean}
     * (so {@code false} in any case, but also any other word). {@code HardenedJvm} pins it to
     * {@code true} on the command line; this check catches what still overrides that, such as
     * {@code _JAVA_OPTIONS}, which the JVM applies after the command line. A second line: {@link HardenedJvm#verify}
     * refuses such a JVM before. No effect on other systems.
     *
     * @param osName    the value of {@code os.name}
     * @param property  the value of {@code sun.net.useExclusiveBind}, null if not set
     */
    static Optional<String> exclusiveBindRefusal(String osName, String property) {
        boolean windows = osName != null && osName.toLowerCase(java.util.Locale.ROOT).startsWith("windows");
        if (!windows || property == null || property.isEmpty() || Boolean.parseBoolean(property)) {
            return Optional.empty();
        }
        return Optional.of("Hatchlock does not start the browser app: the Java option " + USE_EXCLUSIVE_BIND + "="
                + property + " (for example from _JAVA_OPTIONS) turns off exclusive port binding, so another"
                + " program could listen on the app's address as well. Remove the option and start again.");
    }

    /**
     * What the user must do in the running app if it has another vault open than the one asked
     * for. {@code runningVault} is a valid vault name or null (unknown).
     */
    static Optional<String> handOffNote(String runningVault, VaultDirectory.Location wanted, boolean vaultChosen) {
        if (!vaultChosen || wanted.name().equals(runningVault)) {
            return Optional.empty();
        }
        String open = runningVault == null ? "It may have another vault open." : "It has the vault \"" + runningVault + "\" open.";
        if (wanted.directory().exists(wanted.name())) {
            return Optional.of(open + " To use \"" + wanted.name() + "\", choose it in the vault menu at the top of the app.");
        }
        return Optional.of(open + " There is no vault \"" + wanted.name() + "\" yet; to create it, choose \"New vault\""
                + " in the vault menu at the top of the app.");
    }

    /**
     * The second start of a race that lost the vault or the folder to the other one: waits
     * briefly for it to publish its instance file, then hands off to it.
     *
     * @return the exit code if this start is done; empty if it never showed up
     */
    private static OptionalInt awaitRunningInstance(VaultDirectory.Location location, boolean vaultChosen,
                                                    boolean openBrowser) throws InterruptedException {
        for (int attempt = 0; attempt < 10; attempt++) {
            OptionalInt handedOff = handOffToRunningInstance(location, vaultChosen, openBrowser);
            if (handedOff.isPresent()) {
                return handedOff;
            }
            Thread.sleep(200);
        }
        return OptionalInt.empty();
    }

    /**
     * Runs the web app until it stops.
     *
     * @return the exit code; empty if another start for the same vault folder won the race:
     *         nothing ran, the server has been stopped again and the caller hands off to the other one
     */
    private static OptionalInt runWeb(SwitchableVault vault, Path keyFile, boolean openBrowser) throws Exception {
        try (WebServer server = WebServer.start(vault, Randomness.drbg(), WebServer.DEFAULT_IDLE_LOCK_SECONDS, keyFile)) {
            InstanceFile published;
            try {
                published = publish(vault.directory().path(), server);
            } catch (InstanceFile.AlreadyRunningException e) {
                return OptionalInt.empty();
            } catch (InstanceFile.NotPrivateException e) {
                System.err.println(e.getMessage());
                return OptionalInt.of(1);
            }
            server.clipboard(BackgroundCopy::copy, BackgroundCopy::clearAll);
            // the browser registrations are checked at every start: one that others could now change is removed
            BrowserHosts hosts = BrowserHosts.forCurrentUser();
            hosts.recheck().ifPresent(System.err::println);
            server.browserHosts(hosts);
            // the bridge socket only while this instance holds the folder's instance lock (stale sockets are
            // deleted under it); closed before the instance file, so its files go while the lock is held
            BridgeEndpoint bridge = published != null && published.failure().isEmpty()
                    ? BridgeEndpoint.start(vault.directory().path(), server.bridge()) : null;
            if (bridge == null && (published == null || published.failure().isPresent())) {
                server.bridge().unavailable(Notice.of(Code.BRIDGE_INSTANCE_FOLDER,
                        "The browser connection is off: the instance folder cannot be used.", Map.of()));
            }
            try (InstanceFile instance = published; BridgeEndpoint ignored = bridge) {
                Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                    server.close();
                    if (bridge != null) {
                        bridge.close();
                    }
                    if (instance != null) {
                        instance.close();
                    }
                }, "shutdown"));
                System.out.println("Hatchlock - vault \"" + vault.currentName() + "\" in " + vault.directory().path()
                        + (keyFile == null ? "" : ", key file " + keyFile));
                if (vault.state() == VaultService.State.TOO_NEW) {
                    System.err.println(VaultFormat.tooNewMessage(vault.tooNewFormat()) // the page says the same
                            + " Your other vaults can be opened in the app.");
                }
                System.out.println("Running on " + server.origin() + " (only reachable from this computer).");
                openOrPrintAddress(openBrowser, BrowserLauncher::open, server.launchUrl(), null,
                        ConsoleTerminal::isInteractive, System.out);
                System.out.println("Quit in the app or press Ctrl+C to stop.");
                server.awaitStop();
            }
        }
        return OptionalInt.of(0);
    }

    /**
     * The instance file for a second start; null if the local instance folder cannot be used or
     * its lock cannot be taken (the app works without it). If only the file cannot be written,
     * the instance keeps the folder's instance lock, so that no second instance starts for the
     * folder, and says so.
     *
     * @throws InstanceFile.AlreadyRunningException if another instance runs for the folder: this
     *         one must not run as well
     * @throws InstanceFile.NotPrivateException if the local instance folder is a link or someone
     *         else's: web mode does not start
     */
    static InstanceFile publish(Path directory, WebServer server)
            throws InstanceFile.AlreadyRunningException, InstanceFile.NotPrivateException {
        try {
            InstanceFile instance = InstanceFile.publish(directory, server);
            instance.failure().ifPresent(e -> cannotWrite(directory, e));
            return instance;
        } catch (InstanceFile.AlreadyRunningException | InstanceFile.NotPrivateException e) {
            throw e;
        } catch (IOException e) {
            cannotWrite(directory, e);
            return null;
        }
    }

    private static void cannotWrite(Path directory, IOException e) {
        System.err.println("Note: cannot write the instance file for " + directory + " (" + e.getClass().getSimpleName()
                + "). Starting the app again will not find this one; use this window instead.");
    }

    /**
     * Opens the address in the browser, if asked to. If that failed or was not asked for, prints the address, for
     * the user to open by hand. It holds the session token: while it is unknown whether the browser opened it, it
     * is printed only on a terminal, where a person sees it, and never into the log of a start from the desktop
     * (which gets a line without the address).
     *
     * @param opened   what to print once the browser opened it, null for nothing
     * @param terminal whether a person sees what is printed
     */
    static void openOrPrintAddress(boolean openBrowser, Function<String, BrowserLauncher.Outcome> browser, String url,
                                   String opened, BooleanSupplier terminal, PrintStream out) {
        BrowserLauncher.Outcome outcome = openBrowser ? browser.apply(url) : BrowserLauncher.Outcome.FAILED;
        if (outcome == BrowserLauncher.Outcome.OPENED) {
            if (opened != null) {
                out.println(opened);
            }
            return;
        }
        if (outcome == BrowserLauncher.Outcome.UNKNOWN && !terminal.getAsBoolean()) {
            out.println("If no browser window opened, start with --no-browser to see the address.");
            return;
        }
        out.println("Open this address in your browser (it contains your session key, keep it private):");
        out.println("  " + url);
    }
}
