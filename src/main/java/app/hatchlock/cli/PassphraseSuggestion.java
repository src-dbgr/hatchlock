package app.hatchlock.cli;

import app.hatchlock.crypto.PassphraseGenerator;

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Locale;

/**
 * {@code hatch passphrase [--words <n>]}: prints a suggested master passphrase of random
 * words and its exact strength. Needs no vault, so it also helps before {@code hatch init}.
 */
public final class PassphraseSuggestion {

    private PassphraseSuggestion() {
    }

    /** Runs the command and returns the exit code. */
    public static int run(Terminal terminal, SecureRandom random, Arguments args) {
        try {
            suggest(terminal, random, args);
            return VaultCli.OK;
        } catch (IllegalArgumentException | IllegalStateException e) { // a wrong count; a damaged word list
            terminal.error(e.getMessage());
            return VaultCli.FAILED;
        }
    }

    static void suggest(Terminal terminal, SecureRandom random, Arguments args) {
        if (!args.positional().isEmpty()) {
            throw new IllegalArgumentException("Usage: hatch passphrase [--words <n>]");
        }
        int words = wordCount(args);
        char[] passphrase = new PassphraseGenerator(random).generate(words);
        try {
            terminal.secret("Suggested master passphrase:", passphrase, false);
        } finally {
            Arrays.fill(passphrase, '\0');
        }
        double bits = PassphraseGenerator.entropyBits(words);
        terminal.info(String.format(Locale.ROOT,
                "%d random words from the EFF word list: %.1f bits (%.1f bits against a quantum computer using Grover search).",
                words, bits, bits / 2));
        terminal.info("Write it down and keep it somewhere safe: nobody can recover it for you. Run again for another one.");
        terminal.info("It stays in this terminal's scrollback until you clear it or close the window.");
    }

    private static int wordCount(Arguments args) {
        String value = args.value("--words").orElse(null);
        if (value == null) {
            return PassphraseGenerator.DEFAULT_WORDS;
        }
        int words = value.matches("[1-9]\\d?") ? Integer.parseInt(value) : -1;
        PassphraseGenerator.requireWordCount(words);
        return words;
    }
}
