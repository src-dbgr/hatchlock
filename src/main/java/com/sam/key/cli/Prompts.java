package com.sam.key.cli;

import com.sam.key.crypto.KdfParameters;
import com.sam.key.crypto.MasterPassphrase;
import com.sam.key.crypto.Secret;
import com.sam.key.password.PasswordPolicy;

import java.util.Arrays;

/**
 * Dialog building blocks shared by the command line tools.
 */
final class Prompts {

    private Prompts() {
    }

    /** Asks twice, compares, checks the minimum length. Both inputs are wiped. */
    static Secret newMaster(Terminal terminal) {
        char[] first = terminal.readSecret("Master passphrase:");
        char[] second = terminal.readSecret("Repeat master passphrase:");
        try {
            if (!Arrays.equals(first, second)) {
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
            Arrays.fill(second, '\0');
        }
    }

    static Secret master(Terminal terminal) {
        return Secret.fromPassphrase(terminal.readSecret("Master passphrase:"));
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
