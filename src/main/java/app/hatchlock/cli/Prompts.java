package app.hatchlock.cli;

import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.MasterPassphrase;
import app.hatchlock.crypto.Secret;
import app.hatchlock.health.BreachList;
import app.hatchlock.health.PassphraseLeaks;
import app.hatchlock.password.PasswordPolicy;

import java.util.Arrays;

/**
 * Dialog building blocks shared by the command line tools.
 */
final class Prompts {

    private Prompts() {
    }

    /** Asks twice, compares, checks the minimum length. Both inputs are wiped. */
    static Secret newMaster(Terminal terminal) {
        return newMaster(terminal, "Master passphrase:", "Repeat master passphrase:");
    }

    /** Like {@link #newMaster(Terminal)} with other prompts (e.g. for changing the master). */
    static Secret newMaster(Terminal terminal, String prompt, String repeatPrompt) {
        return newMaster(terminal, prompt, repeatPrompt, null);
    }

    /**
     * Like {@link #newMaster(Terminal, String, String)}, and with a Pwned Passwords file ({@code --breached}, null
     * for none) a passphrase found there is refused (DESIGN.md 6.2).
     */
    static Secret newMaster(Terminal terminal, String prompt, String repeatPrompt, BreachList breaches) {
        char[] first = terminal.readSecret(prompt);
        char[] second = null;
        try {
            second = terminal.readSecret(repeatPrompt);
            if (!sameChars(first, second)) {
                throw new IllegalArgumentException("The passphrases do not match.");
            }
            Secret master = Secret.fromPassphrase(first);
            try {
                MasterPassphrase.requireStrongEnough(master);
                requireNotLeaked(terminal, breaches, master);
            } catch (IllegalArgumentException e) {
                master.close();
                throw e;
            }
            return master;
        } finally {
            Arrays.fill(first, '\0');
            if (second != null) {
                Arrays.fill(second, '\0');
            }
        }
    }

    /**
     * With a Pwned Passwords file, refuses a new passphrase found there ({@code PASSPHRASE_BREACHED}) and says that
     * it was checked; without one does nothing.
     */
    static void requireNotLeaked(Terminal terminal, BreachList breaches, Secret passphrase) {
        if (breaches == null) {
            return;
        }
        try {
            PassphraseLeaks.requireNotLeaked(breaches, passphrase.bytes());
        } catch (java.io.UncheckedIOException e) {
            throw new IllegalArgumentException("Cannot read the Pwned Passwords file. Nothing was changed.", e);
        }
        terminal.info("Checked against the Pwned Passwords file: not found.");
    }

    /**
     * The Pwned Passwords file of {@code --breached}, opened and checked before any passphrase is asked for; null
     * without the option. The caller closes it.
     */
    static BreachList breachList(java.util.Optional<String> file) {
        if (file.isEmpty()) {
            return null;
        }
        try {
            return BreachList.open(java.nio.file.Path.of(file.get()));
        } catch (java.io.UncheckedIOException | java.nio.file.InvalidPathException e) {
            throw new IllegalArgumentException("Cannot read the Pwned Passwords file " + file.get());
        }
    }

    static Secret master(Terminal terminal) {
        return master(terminal, "Master passphrase:");
    }

    static Secret master(Terminal terminal, String prompt) {
        return Secret.fromPassphrase(terminal.readSecret(prompt));
    }

    /**
     * Asks twice for a password chosen elsewhere (a stored password), exactly as typed.
     * The caller wipes the returned array; the second input is wiped here.
     */
    static char[] newStoredPassword(Terminal terminal) {
        char[] first = terminal.readSecret("Password:");
        char[] second = null;
        boolean done = false;
        try {
            second = terminal.readSecret("Repeat password:");
            if (!sameChars(first, second)) {
                throw new IllegalArgumentException("The passwords do not match.");
            }
            if (first.length == 0) {
                throw new IllegalArgumentException("The password must not be empty.");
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

    /** Compares two secrets in a time that depends only on their lengths. */
    static boolean sameChars(char[] a, char[] b) {
        int difference = a.length ^ b.length;
        int length = Math.max(a.length, b.length);
        for (int i = 0; i < length; i++) {
            int x = i < a.length ? a[i] : 0;
            int y = i < b.length ? b[i] : 0;
            difference |= x ^ y;
        }
        return difference == 0;
    }

    static void showStrength(Terminal terminal, PasswordPolicy policy) {
        double bits = policy.entropyBits();
        terminal.info(String.format("Password strength: %.0f bits (%.0f bits against a quantum computer using Grover search)",
                bits, bits / 2));
        if (bits < PasswordPolicy.RECOMMENDED_ENTROPY_BITS) {
            terminal.warning("Below the recommended " + (int) PasswordPolicy.RECOMMENDED_ENTROPY_BITS
                    + " bits - use a longer password if the website allows it.");
        }
    }

    /** Fails early with a clear message instead of an OutOfMemoryError in the middle of Argon2id. */
    static void requireHeapFor(KdfParameters parameters) {
        long required = parameters.requiredHeapBytes();
        if (Runtime.getRuntime().maxMemory() < required) {
            long mib = (required + (1 << 20) - 1) >> 20;
            throw new IllegalArgumentException("Argon2id needs about " + mib + " MiB of Java heap. "
                    + "Start with e.g. java -Xmx" + ((mib + 1023) / 1024) + "g -jar ...");
        }
    }
}
