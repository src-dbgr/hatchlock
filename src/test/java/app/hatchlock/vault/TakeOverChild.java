package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;

import java.nio.file.Path;
import java.security.SecureRandom;

/**
 * A separate process for {@link TakeOverCrashTest}: {@code TakeOverChild <vault file> <step>} takes the later epoch in the exchange
 * folder over, prints the step when it gets there ({@code rows}: 200 rows are written; else as in
 * {@link SqliteVault#takeOverHooksForTest}) and waits to be killed.
 */
public final class TakeOverChild {

    private TakeOverChild() {
    }

    public static void main(String[] args) throws Exception {
        String stop = args[1];
        SqliteVault vault = SqliteVault.open(Path.of(args[0]), new FastTestKdf(), new SecureRandom());
        try (Secret master = SyncedDevices.master(); Secret fresh = RekeyTest.master(RekeyTest.NEW)) {
            vault.unlockVault(master);
            vault.takeOverHooksForTest(n -> {
                if (stop.equals("rows") && n == 200) {
                    stop(stop);
                }
            }, step -> {
                if (step.equals(stop)) {
                    stop(stop);
                }
            });
            SyncCatchUp.take(vault, SyncCatchUp.preview(vault, null, fresh, null, null).shown(), fresh, null, null);
        }
        System.out.println("never stopped");
    }

    private static void stop(String step) {
        System.out.println(step);
        System.out.flush();
        while (true) {
            try {
                Thread.sleep(60_000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }
}
