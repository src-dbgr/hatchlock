package app.hatchlock.cli;

import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.MasterPassphrase;
import app.hatchlock.crypto.Secret;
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
