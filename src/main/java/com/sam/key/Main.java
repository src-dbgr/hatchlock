package com.sam.key;

import com.sam.key.cli.Cli;
import com.sam.key.cli.ConsoleTerminal;
import com.sam.key.crypto.KdfParameters;
import com.sam.key.crypto.Randomness;
import com.sam.key.legacy.LegacyTokenReader;
import com.sam.key.vault.SqliteVault;
import com.sam.key.vault.VaultService;
import com.sam.key.web.BrowserLauncher;
import com.sam.key.web.WebServer;

import java.nio.file.Path;
import java.util.List;

public final class Main {

    static final Path DEFAULT_VAULT = Path.of(System.getProperty("user.home"), ".seed-perm-pw-mgr", "vault.db");

    private static final String USAGE = """
            Usage: java -jar seed-perm-pw-mgr.jar [options]

              (no option)       start the password vault in your browser
              --vault <file>    vault database (default: ~/.seed-perm-pw-mgr/vault.db)
              --no-browser      do not open the browser, only print the address
              --cli             the interactive command line tool instead of the vault
              --help            this text
            """;

    private Main() {
    }

    public static void main(String[] args) throws Exception {
        List<String> options = List.of(args);
        if (options.contains("--help")) {
            System.out.print(USAGE);
            return;
        }
        if (!HardenedJvm.isActive()) {
            // Before any input is read: restart with the memory-hardening JVM flags
            System.exit(HardenedJvm.relaunch(args));
        }
        if (options.contains("--cli")) {
            runCli();
        } else {
            runWeb(vaultPath(options), !options.contains("--no-browser"));
        }
    }

    private static void runCli() {
        ConsoleTerminal terminal = ConsoleTerminal.create();
        try {
            new Cli(terminal, PasswordManager.createDefault(), new LegacyTokenReader(), KdfParameters.DEFAULT).run();
        } catch (OutOfMemoryError e) {
            terminal.error("Not enough memory for Argon2id.");
        }
    }

    private static void runWeb(Path vaultFile, boolean openBrowser) throws Exception {
        VaultService vault = SqliteVault.open(vaultFile);
        try (WebServer server = WebServer.start(vault, Randomness.drbg(), WebServer.DEFAULT_IDLE_LOCK_SECONDS)) {
            Runtime.getRuntime().addShutdownHook(new Thread(server::close, "shutdown"));
            System.out.println("Seed Perm PW Mgr - vault " + vaultFile);
            System.out.println("Running on http://127.0.0.1:" + server.port() + " (only reachable from this computer).");
            if (!openBrowser || !BrowserLauncher.open(server.launchUrl())) {
                System.out.println("Open this address in your browser (it contains your session key, keep it private):");
                System.out.println("  " + server.launchUrl());
            }
            System.out.println("Quit in the app or press Ctrl+C to stop.");
            server.awaitStop();
        }
    }

    private static Path vaultPath(List<String> options) {
        int index = options.indexOf("--vault");
        if (index < 0) {
            return DEFAULT_VAULT;
        }
        if (index + 1 >= options.size()) {
            throw new IllegalArgumentException("--vault needs a file name");
        }
        return Path.of(options.get(index + 1)).toAbsolutePath();
    }
}
