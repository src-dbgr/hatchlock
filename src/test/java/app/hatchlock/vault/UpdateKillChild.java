package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.function.Consumer;

/**
 * A separate process for {@link Format7UpdateKillTest}: {@code UpdateKillChild <vault file> <step>
 * <block|go>} opens the format 6 vault interactively (fast KDF) and unlocks it with {@link #MASTER}, which updates it
 * to format 7. When the update reaches {@code step} it prints {@code AT <step>}; with {@code block} it
 * then waits there until it is killed, with {@code go} it goes on (the test kills it at some moment of
 * what follows). The steps are {@code backup copied} (the copy written, not yet verified),
 * {@code before transaction} (the backup verified) and {@link VaultRepository#UPDATE_STEPS}. If the
 * unlock ends, it prints {@code DONE <format>}.
 */
public final class UpdateKillChild {

    /** The master passphrase of the test vaults (a throwaway value of the tests). */
    static final String MASTER = "a long master passphrase";

    private UpdateKillChild() {
    }

    public static void main(String[] args) throws Exception {
        Path file = Path.of(args[0]);
        String step = args[1];
        boolean block = args[2].equals("block");
        Runnable reached = () -> {
            System.out.println("AT " + step);
            System.out.flush();
            if (block) {
                while (true) { // until the test kills this process
                    try {
                        Thread.sleep(60_000);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                }
            }
        };
        try (SqliteVault vault = SqliteVault.open(file, new FastTestKdf(), new SecureRandom(), true)) {
            switch (step) {
                case "backup copied" -> PreUpdateBackup.afterCopyForTest = copy -> reached.run();
                case "before transaction" -> vault.beforeUpdateTransactionForTest(reached);
                default -> {
                    if (!VaultRepository.UPDATE_STEPS.contains(step)) {
                        throw new IllegalArgumentException("No such step: " + step);
                    }
                    Consumer<String> hook = name -> {
                        if (name.equals(step)) {
                            reached.run();
                        }
                    };
                    vault.updateStepsForTest(hook);
                }
            }
            try (Secret secret = Secret.fromPassphrase(MASTER.toCharArray())) {
                vault.unlockVault(secret);
            }
            System.out.println("DONE " + vault.format());
            System.out.flush();
        }
    }
}
