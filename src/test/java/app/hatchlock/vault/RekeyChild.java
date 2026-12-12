package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;

import java.nio.file.Path;
import java.security.SecureRandom;

/**
 * A separate process for {@link RekeyCrashTest}: {@code RekeyChild <vault file> midway} re-keys the vault (master
 * {@link RekeyTest#OLD} to {@link RekeyTest#NEW}) and stops after 200 re-sealed chunks, inside the transaction,
 * printing {@code MIDWAY}; {@code RekeyChild <vault file> done} prints {@code DONE} after the commit. Either way it
 * then waits to be killed.
 */
public final class RekeyChild {

    private RekeyChild() {
    }

    public static void main(String[] args) throws Exception {
        Path file = Path.of(args[0]);
        boolean midway = args[1].equals("midway");
        SqliteVault vault = new SqliteVault(file, new FastTestKdf(), new SecureRandom());
        try (Secret master = RekeyTest.master(RekeyTest.OLD)) {
            vault.unlockVault(master);
        }
        if (midway) {
            vault.rekeyChunkHookForTest(n -> {
                if (n == 200) { // about 3 MiB re-sealed
                    System.out.println("MIDWAY");
                    System.out.flush();
                    waitForKill();
                }
            });
        }
        RekeyTest.rekey(vault, RekeyTest.OLD, RekeyTest.NEW, null, null, false);
        System.out.println("DONE");
        System.out.flush();
        waitForKill();
    }

    private static void waitForKill() {
        while (true) {
            try {
                Thread.sleep(60_000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }
}
