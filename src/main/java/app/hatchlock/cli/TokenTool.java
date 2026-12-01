package app.hatchlock.cli;

import app.hatchlock.PasswordManager;
import app.hatchlock.PasswordManager.GeneratedPassword;
import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.Secret;
import app.hatchlock.legacy.LegacyTokenReader;
import app.hatchlock.password.CharacterClass;
import app.hatchlock.password.Password;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.token.InvalidTokenException;
import app.hatchlock.token.Token;
import app.hatchlock.token.TokenCodec;

import java.nio.CharBuffer;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

/**
 * Interactive dialogs for tokens without a vault ({@code hatch token}): generate tokens,
 * show the password of a token, read legacy tokens. Contains no cryptography - it only
 * collects input, calls {@link PasswordManager} and presents the result.
 */
public final class TokenTool {

    static final int MAX_PASSWORDS_PER_RUN = 100;

    private final Terminal terminal;
    private final PasswordManager manager;
    private final LegacyTokenReader legacyReader;
    private final KdfParameters kdfParameters;

    public TokenTool(Terminal terminal, PasswordManager manager, LegacyTokenReader legacyReader, KdfParameters kdfParameters) {
        this.terminal = terminal;
        this.manager = manager;
        this.legacyReader = legacyReader;
        this.kdfParameters = kdfParameters;
    }

    public void run() {
        terminal.info("Tokens without a vault");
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
        Prompts.showStrength(terminal, policy);

        Prompts.requireHeapFor(kdfParameters);
        List<GeneratedPassword> passwords;
        try (Secret master = Prompts.newMaster(terminal)) {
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
        Prompts.requireHeapFor(token.kdf());
        if (token.kdf().costRelativeToDefault() > 1) {
            String answer = terminal.readLine(String.format(
                    "This token needs %.1f times the usual Argon2id work. Continue? [y/N]:", token.kdf().costRelativeToDefault()));
            if (!answer.equalsIgnoreCase("y")) {
                return;
            }
        }
        boolean masked = readMasked();
        Password password;
        try (Secret master = Prompts.master(terminal)) {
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
        return CharacterClass.parse(input);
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
