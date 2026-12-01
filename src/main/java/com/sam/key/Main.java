package com.sam.key;

import com.sam.key.cli.Arguments;
import com.sam.key.cli.ConsoleTerminal;
import com.sam.key.cli.TokenTool;
import com.sam.key.cli.VaultCli;
import com.sam.key.cli.VaultsCli;
import com.sam.key.crypto.KdfParameters;
import com.sam.key.crypto.Randomness;
import com.sam.key.legacy.LegacyTokenReader;
import com.sam.key.crypto.Argon2idKdf;
import com.sam.key.vault.SqliteVault;
import com.sam.key.vault.SwitchableVault;
import com.sam.key.vault.VaultDirectory;
import com.sam.key.vault.VaultInUseException;
import com.sam.key.web.BrowserLauncher;
import com.sam.key.web.WebServer;

import java.nio.file.Path;
import java.util.Set;

public final class Main {

    static final Path DEFAULT_DIRECTORY = Path.of(System.getProperty("user.home"), ".seed-perm-pw-mgr");

    private static final Set<String> VAULT_COMMANDS = Set.of("init", "list", "get", "add", "rotate", "rm", "import",
            "keyfile", "set-password", "import-csv", "export-csv", "master");

    static final String USAGE = """
            Usage: spm [command] [options]

            Vault in the browser
              spm                         start the vault in your browser (default)
                --no-browser              only print the address, do not open the browser

            Entries (on the command line, entirely inside the hardened JVM)
              spm list [search]           list entries (generated or stored password)
              spm get <search>            show a password (masked; --show for plain text,
                                          --previous <n> for an older one)
              spm add <site>              new entry with a generated password
                --user <name> --url <url> --notes <text> --length <n> --classes <luds>
              spm add <site> --stored     new entry with an existing password (asked twice)
              spm set-password <search>   replace a stored password (asked twice)
              spm rotate <search>         new generated password; the old one stays in the history
                --length <n> --classes <luds> --yes
              spm rm <search> [--yes]     delete an entry
              spm import <site> <token>   entry for an existing spm1: token (--user, --url)

            Import and export
              spm import-csv <file>       import a CSV export (Bitwarden, 1Password, Chrome/Edge/Brave,
                                          Firefox or a spreadsheet with name/url, username, password)
                --dry-run                 only show what would be imported
                --duplicates skip|add     same site and username as an existing entry (default: skip)
                --yes                     do not ask for confirmation
              spm export-csv <file>       write ALL entries with their passwords in plain text
                                          (Bitwarden CSV, file mode 600, never overwrites;
                                          asks you to type the vault name unless --yes)

            The vault
              spm init                    create the vault
              spm master                  change the master passphrase - no password changes
              spm keyfile                 show whether the vault uses a key file (a second factor;
                                          a stolen vault file is useless without it)
              spm keyfile new <file>      write a new key file (keep a backup of it!)
              spm keyfile on <file>       protect the vault with it - no password changes
              spm keyfile off             remove the protection - no password changes
              --keyfile <file>            open a protected vault (any command, also the browser app)

            Several vaults
              spm vaults                  list the vaults
              spm vaults rename <from> <to>
              spm vaults delete <name>    move a vault to the trash folder (type the name or --yes)
              spm vaults backup <name> [<folder>]
                                          consistent copy, by default into <vault folder>/backups
              --vault <name>              use another vault, e.g. --vault work (created with spm init
                                          or in the browser app); default: vault
              --vault <file>.db           a vault file somewhere else

            Without a vault
              spm token                   generate tokens, show the password of a token,
                                          read legacy tokens (interactive)

            Options for all commands
              --help                      this text

            Only one instance can use a vault at a time.
            """;

    private Main() {
    }

    public static void main(String[] args) throws Exception {
        Arguments arguments;
        try {
            arguments = Arguments.parse(args);
        } catch (IllegalArgumentException e) {
            System.err.println(e.getMessage());
            System.err.print(USAGE);
            System.exit(2);
            return;
        }
        if (arguments.flag("--help") || arguments.command().equals("help")) {
            System.out.print(USAGE);
            return;
        }
        if (!HardenedJvm.isActive()) {
            // Before any input is read: restart with the memory-hardening JVM flags
            System.exit(HardenedJvm.relaunch(args));
        }
        System.exit(run(arguments));
    }

    private static int run(Arguments arguments) throws Exception {
        String command = arguments.command();
        if (command.equals("token")) {
            new TokenTool(ConsoleTerminal.create(), PasswordManager.createDefault(), new LegacyTokenReader(),
                    KdfParameters.DEFAULT).run();
            return 0;
        }
        if (!command.isEmpty() && !command.equals("vaults") && !VAULT_COMMANDS.contains(command)) {
            System.err.println("Unknown command \"" + command + "\"");
            System.err.print(USAGE);
            return 2;
        }
        VaultDirectory.Location location;
        try {
            location = vaultLocation(arguments.value("--vault").orElse(null));
        } catch (IllegalArgumentException e) {
            System.err.println(e.getMessage());
            return 2;
        }
        if (command.equals("vaults")) {
            boolean defaultFolder = location.directory().path().equals(DEFAULT_DIRECTORY.toAbsolutePath().normalize());
            return new VaultsCli(ConsoleTerminal.create(), location.directory(), defaultFolder).run(arguments);
        }
        try {
            if (command.isEmpty()) {
                Path keyFile = arguments.value("--keyfile").map(file -> Path.of(file).toAbsolutePath()).orElse(null);
                try (SwitchableVault vault = new SwitchableVault(location.directory(), location.name(),
                        new Argon2idKdf(), Randomness.drbg())) {
                    runWeb(vault, keyFile, !arguments.flag("--no-browser"));
                }
                return 0;
            }
            try (SqliteVault vault = SqliteVault.open(location.directory().fileOf(location.name()))) {
                return new VaultCli(ConsoleTerminal.create(), vault, Randomness.drbg(), location.name()).run(arguments);
            }
        } catch (VaultInUseException e) {
            System.err.println(e.getMessage());
            return 1;
        } catch (OutOfMemoryError e) {
            System.err.println("Not enough memory for Argon2id.");
            return 1;
        }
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

    private static void runWeb(SwitchableVault vault, Path keyFile, boolean openBrowser) throws Exception {
        try (WebServer server = WebServer.start(vault, Randomness.drbg(), WebServer.DEFAULT_IDLE_LOCK_SECONDS, keyFile)) {
            Runtime.getRuntime().addShutdownHook(new Thread(server::close, "shutdown"));
            System.out.println("Seed Perm PW Mgr - vault \"" + vault.currentName() + "\" in " + vault.directory().path()
                    + (keyFile == null ? "" : ", key file " + keyFile));
            System.out.println("Running on http://127.0.0.1:" + server.port() + " (only reachable from this computer).");
            if (!openBrowser || !BrowserLauncher.open(server.launchUrl())) {
                System.out.println("Open this address in your browser (it contains your session key, keep it private):");
                System.out.println("  " + server.launchUrl());
            }
            System.out.println("Quit in the app or press Ctrl+C to stop.");
            server.awaitStop();
        }
    }
}
