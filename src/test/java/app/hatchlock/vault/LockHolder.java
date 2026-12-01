package app.hatchlock.vault;

import java.io.IOException;
import java.nio.file.Path;

/**
 * A separate process for {@link VaultLockTest}: {@code LockHolder hold <vault file>} takes the
 * lock, prints {@code LOCKED} and keeps it until its input ends; {@code LockHolder try <vault file>}
 * prints {@code ACQUIRED} or {@code IN_USE}.
 */
public final class LockHolder {

    private LockHolder() {
    }

    public static void main(String[] args) throws IOException {
        Path vaultFile = Path.of(args[1]);
        if (args[0].equals("hold")) {
            VaultLock lock = VaultLock.acquire(vaultFile);
            System.out.println("LOCKED");
            System.out.flush();
            while (System.in.read() != -1) {
                // wait until the test closes our input or kills us
            }
            lock.close();
            return;
        }
        try (VaultLock lock = VaultLock.acquire(vaultFile)) {
            System.out.println("ACQUIRED");
        } catch (VaultInUseException e) {
            System.out.println("IN_USE");
        }
    }
}
