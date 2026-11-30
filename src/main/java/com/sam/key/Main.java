package com.sam.key;

import com.sam.key.cli.Arguments;
import com.sam.key.cli.ConsoleTerminal;
import com.sam.key.cli.TokenTool;
import com.sam.key.cli.VaultCli;
import com.sam.key.crypto.KdfParameters;
import com.sam.key.crypto.Randomness;
import com.sam.key.legacy.LegacyTokenReader;
import com.sam.key.vault.SqliteVault;
import com.sam.key.vault.VaultLock;
import com.sam.key.web.BrowserLauncher;
import com.sam.key.web.WebServer;

import java.nio.file.Path;
import java.util.Set;

public final class Main {

    static final Path DEFAULT_VAULT = Path.of(System.getProperty("user.home"), ".seed-perm-pw-mgr", "vault.db");

    private static final Set<String> VAULT_COMMANDS = Set.of("init", "list", "get", "add", "rotate", "rm", "import", "keyfile");

    static final String USAGE = """
            Usage: spm [command] [options]

            Vault in the browser
              spm                         start the vault in your browser (default)
                --no-browser              only print the address, do not open the browser

            Vault on the command line (entirely inside the hardened JVM)
              spm init                    create the vault
              spm list [search]           list entries
              spm get <search>            show a password (masked; --show for plain text,
                                          --previous <n> for an older one)
              spm add <site>              new entry with a generated password
                --user <name> --url <url> --notes <text> --length <n> --classes <luds>
              spm rotate <search>         new password; the old one stays in the history
                --length <n> --classes <luds> --yes
              spm rm <search> [--yes]     delete an entry
              spm import <site> <token>   entry for an existing spm1: token (--user, --url)

            Optional key file (second factor; a stolen vault file is useless without it)
              spm keyfile                 show whether the vault uses a key file
              spm keyfile new <file>      write a new key file (keep a backup of it!)
              spm keyfile on <file>       protect the vault with it - no password changes
              spm keyfile off             remove the protection - no password changes
              --keyfile <file>            open a protected vault (any command, also the browser app)

            Without a vault
              spm token                   generate tokens, show the password of a token,
                                          read legacy tokens (interactive)

            Options for all commands
              --vault <file>              vault file (default: ~/.seed-perm-pw-mgr/vault.db)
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
        Path vaultFile = arguments.value("--vault").map(file -> Path.of(file).toAbsolutePath()).orElse(DEFAULT_VAULT);
        if (command.equals("token")) {
            new TokenTool(ConsoleTerminal.create(), PasswordManager.createDefault(), new LegacyTokenReader(),
                    KdfParameters.DEFAULT).run();
            return 0;
        }
        if (!command.isEmpty() && !VAULT_COMMANDS.contains(command)) {
            System.err.println("Unknown command \"" + command + "\"");
            System.err.print(USAGE);
            return 2;
        }
        try (SqliteVault vault = SqliteVault.open(vaultFile)) {
            if (command.isEmpty()) {
                Path keyFile = arguments.value("--keyfile").map(file -> Path.of(file).toAbsolutePath()).orElse(null);
                runWeb(vault, vaultFile, keyFile, !arguments.flag("--no-browser"));
                return 0;
            }
            return new VaultCli(ConsoleTerminal.create(), vault, Randomness.drbg()).run(arguments);
        } catch (VaultLock.VaultInUseException e) {
            System.err.println(e.getMessage());
            return 1;
        } catch (OutOfMemoryError e) {
            System.err.println("Not enough memory for Argon2id.");
            return 1;
        }
    }

    private static void runWeb(SqliteVault vault, Path vaultFile, Path keyFile, boolean openBrowser) throws Exception {
        try (WebServer server = WebServer.start(vault, Randomness.drbg(), WebServer.DEFAULT_IDLE_LOCK_SECONDS, keyFile)) {
            Runtime.getRuntime().addShutdownHook(new Thread(server::close, "shutdown"));
            System.out.println("Seed Perm PW Mgr - vault " + vaultFile + (keyFile == null ? "" : ", key file " + keyFile));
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
