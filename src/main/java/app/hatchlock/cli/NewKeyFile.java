package app.hatchlock.cli;

import app.hatchlock.crypto.KeyFile;

import java.nio.file.Path;
import java.security.SecureRandom;

/**
 * {@code hatch keyfile new <file>}: writes a new random key file. Needs no vault, so it also
 * works before the first vault exists and while the browser app has the vault open.
 */
public final class NewKeyFile {

    private NewKeyFile() {
    }

    /** True for {@code hatch keyfile new ...}. */
    public static boolean isRequested(Arguments args) {
        return args.command().equals("keyfile") && !args.positional().isEmpty() && args.positional().getFirst().equals("new");
    }

    /** Runs the command and returns the exit code. */
    public static int run(Terminal terminal, SecureRandom random, Arguments args) {
        try {
            write(terminal, random, args);
            return VaultCli.OK;
        } catch (IllegalArgumentException | IllegalStateException e) {
            terminal.error(e.getMessage());
            return VaultCli.FAILED;
        }
    }

    static void write(Terminal terminal, SecureRandom random, Arguments args) {
        if (args.positional().size() != 2) {
            throw new IllegalArgumentException("Usage: hatch keyfile new <file>");
        }
        Path file = Path.of(args.positional().get(1));
        try (KeyFile created = KeyFile.generate(random)) {
            created.write(file);
        }
        terminal.info("Key file written to " + file + " (readable only by you).");
        terminal.warning("Keep a backup of it (second USB stick or a printout). Without it a protected vault cannot be opened.");
        terminal.info("Protect a vault with it: hatch keyfile on " + file + "   (or create one: hatch init --keyfile " + file + ")");
    }
}
