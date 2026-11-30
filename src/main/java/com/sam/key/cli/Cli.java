package com.sam.key.cli;

import com.sam.key.PasswordManager;
import com.sam.key.PasswordManager.GeneratedPassword;
import com.sam.key.crypto.KdfParameters;
import com.sam.key.crypto.Secret;
import com.sam.key.legacy.LegacyTokenReader;
import com.sam.key.password.CharacterClass;
import com.sam.key.password.Password;
import com.sam.key.password.PasswordPolicy;
import com.sam.key.token.InvalidTokenException;
import com.sam.key.token.Token;
import com.sam.key.token.TokenCodec;

import java.nio.CharBuffer;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

/**
 * Interactive dialogs. Contains no cryptography - it only collects input, calls
 * {@link PasswordManager} and presents the result.
 */
public final class Cli {

    static final int MIN_MASTER_LENGTH = 12;
    static final int MAX_PASSWORDS_PER_RUN = 100;

    private static final String BANNER = """

             _____ _____ _____ ____     _____ _____ _____ _____    _____ _ _ _    _____ _____ _____
            |   __|   __|   __|    \\   |  _  |   __| __  |     |  |  _  | | | |  |     |   __| __  |
            |__   |   __|   __|  |  |  |   __|   __|    -| | | |  |   __| | | |  | | | |  |  |    -|
            |_____|_____|_____|____/   |__|  |_____|__|__|_|_|_|  |__|  |_____|  |_|_|_|_____|__|__|
            """;

    private final Terminal terminal;
    private final PasswordManager manager;
    private final LegacyTokenReader legacyReader;
    private final KdfParameters kdfParameters;

    public Cli(Terminal terminal, PasswordManager manager, LegacyTokenReader legacyReader, KdfParameters kdfParameters) {
        this.terminal = terminal;
        this.manager = manager;
        this.legacyReader = legacyReader;
        this.kdfParameters = kdfParameters;
    }

    public void run() {
        terminal.info(BANNER);
        terminal.info("1  Generate new passwords");
        terminal.info("2  Show the password of a token");
        terminal.info("3  Show the password of a legacy token (old format, for migration)");
        try {
            switch (terminal.readLine("Choose an option:")) {
                case "1" -> generate();
                case "2" -> retrieve();
                case "3" -> retrieveLegacy();
                default -> terminal.error("Unknown option.");
            }
        } catch (Terminal.EndOfInputException e) {
            terminal.error("Input ended unexpectedly.");
        } catch (IllegalArgumentException e) {
            terminal.error(e.getMessage());
        }
    }

    void generate() {
        PasswordPolicy policy = readPolicy();
        int count = readInt("Number of passwords [1]:", 1, 1, MAX_PASSWORDS_PER_RUN);
        boolean masked = readMasked();
        showStrength(policy);

        requireHeapFor(kdfParameters);
        List<GeneratedPassword> passwords;
        try (Secret master = readNewMaster()) {
            terminal.info("Deriving key with Argon2id (" + kdfParameters.memoryKiB() / 1024 + " MiB) ...");
            passwords = manager.generate(master, policy, kdfParameters, count);
        }
        try {
            for (int i = 0; i < passwords.size(); i++) {
                GeneratedPassword generated = passwords.get(i);
                terminal.info("");
                terminal.info("--- Password " + (i + 1) + " of " + passwords.size() + " ---");
                terminal.info("Token:    " + TokenCodec.encode(generated.token()));
                terminal.secret("Password:", generated.password().characters(), masked);
            }
        } finally {
            passwords.forEach(GeneratedPassword::close);
        }
        terminal.info("");
        terminal.info("Keep the tokens - they are not secret. Master passphrase + token restore the password.");
    }

    void retrieve() {
        Token token;
        try {
            token = TokenCodec.decode(terminal.readLine("Token:"));
        } catch (InvalidTokenException e) {
            terminal.error(e.getMessage());
            return;
        }
        requireHeapFor(token.kdf());
        if (token.kdf().costRelativeToDefault() > 1) {
            String answer = terminal.readLine(String.format(
                    "This token needs %.1f times the usual Argon2id work. Continue? [y/N]:", token.kdf().costRelativeToDefault()));
            if (!answer.equalsIgnoreCase("y")) {
                return;
            }
        }
        boolean masked = readMasked();
        Password password;
        try (Secret master = Secret.fromPassphrase(terminal.readSecret("Master passphrase:"))) {
            terminal.info("Deriving key with Argon2id (" + token.kdf().memoryKiB() / 1024 + " MiB) ...");
            password = manager.derive(master, token);
        }
        try (password) {
            terminal.secret("Password:", password.characters(), masked);
        }
        terminal.info("Note: a mistyped master passphrase yields a different password, not an error.");
    }

    void retrieveLegacy() {
        String token = terminal.readLine("Legacy token:");
        boolean masked = readMasked();
        char[] password = terminal.readSecret("Legacy password:");
        char[] pin = terminal.readSecret("Legacy PIN:");
        try (Password result = legacyReader.read(password, parsePin(pin), token)) {
            terminal.secret("Password:", result.characters(), masked);
            terminal.warning("Legacy tokens are weak. Replace this password with a newly generated one (option 1).");
        } catch (NumberFormatException e) {
            terminal.error("The legacy PIN must be a whole number.");
        } finally {
            Arrays.fill(password, '\0');
            Arrays.fill(pin, '\0');
        }
    }

    private PasswordPolicy readPolicy() {
        PasswordPolicy defaults = PasswordPolicy.DEFAULT;
        int length = readInt("Password length [" + defaults.length() + "]:", defaults.length(),
                PasswordPolicy.MIN_LENGTH, PasswordPolicy.MAX_LENGTH);
        String input = terminal.readLine("Character classes - l=lower, u=upper, d=digits, s=symbols [luds]:");
        Set<CharacterClass> classes = input.isEmpty() ? defaults.classes() : parseClasses(input);
        return new PasswordPolicy(length, classes);
    }

    /** Parses the PIN without creating a String from it. */
    static long parsePin(char[] pin) {
        int start = 0;
        int end = pin.length;
        while (start < end && Character.isWhitespace(pin[start])) {
            start++;
        }
        while (end > start && Character.isWhitespace(pin[end - 1])) {
            end--;
        }
        return Long.parseLong(CharBuffer.wrap(pin), start, end, 10);
    }

    static Set<CharacterClass> parseClasses(String input) {
        Set<CharacterClass> classes = EnumSet.noneOf(CharacterClass.class);
        for (char c : input.toLowerCase().toCharArray()) {
            CharacterClass match = Arrays.stream(CharacterClass.values())
                    .filter(cc -> cc.shortcut() == c)
                    .findFirst()
                    .orElseThrow(() -> new IllegalArgumentException("Unknown character class '" + c + "'"));
            classes.add(match);
        }
        return classes;
    }

    private void showStrength(PasswordPolicy policy) {
        double bits = policy.entropyBits();
        terminal.info(String.format("Password strength: %.0f bits (%.0f bits against a quantum computer using Grover search)",
                bits, bits / 2));
        if (bits < PasswordPolicy.RECOMMENDED_ENTROPY_BITS) {
            terminal.warning("Below the recommended " + (int) PasswordPolicy.RECOMMENDED_ENTROPY_BITS
                    + " bits - use a longer password if the website allows it.");
        }
    }

    private Secret readNewMaster() {
        char[] first = terminal.readSecret("Master passphrase:");
        char[] second = terminal.readSecret("Repeat master passphrase:");
        try {
            if (!Arrays.equals(first, second)) {
                throw new IllegalArgumentException("The passphrases do not match.");
            }
            Secret master = Secret.fromPassphrase(first);
            if (countCharacters(master.bytes()) < MIN_MASTER_LENGTH) {
                master.close();
                throw new IllegalArgumentException("The master passphrase needs at least " + MIN_MASTER_LENGTH
                        + " characters - better several random words.");
            }
            return master;
        } finally {
            Arrays.fill(first, '\0');
            Arrays.fill(second, '\0');
        }
    }

    /**
     * Characters as a user sees them: Unicode code points of the NFC-normalised
     * passphrase (not UTF-16 units). Counted on the UTF-8 bytes, so no further copy
     * of the passphrase is needed: every byte except continuation bytes 10xxxxxx
     * starts a code point.
     */
    static int countCharacters(byte[] utf8) {
        int count = 0;
        for (byte b : utf8) {
            if ((b & 0xC0) != 0x80) {
                count++;
            }
        }
        return count;
    }

    /** Fails early with a clear message instead of an OutOfMemoryError in the middle of Argon2id. */
    private void requireHeapFor(KdfParameters parameters) {
        long required = parameters.requiredHeapBytes();
        if (Runtime.getRuntime().maxMemory() < required) {
            long mib = (required + (1 << 20) - 1) >> 20;
            throw new IllegalArgumentException("Argon2id needs about " + mib + " MiB of Java heap. "
                    + "Start with e.g. java -Xmx" + ((mib + 1023) / 1024) + "g -jar ...");
        }
    }

    private boolean readMasked() {
        String answer = terminal.readLine("Show password in plain text? [y/N]:");
        return !answer.equalsIgnoreCase("y");
    }

    private int readInt(String prompt, int defaultValue, int min, int max) {
        String input = terminal.readLine(prompt);
        if (input.isEmpty()) {
            return defaultValue;
        }
        try {
            int value = Integer.parseInt(input);
            if (value < min || value > max) {
                throw new IllegalArgumentException("Please enter a number between " + min + " and " + max + ".");
            }
            return value;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Please enter a whole number.", e);
        }
    }
}
