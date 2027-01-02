package app.hatchlock.vault;

import java.time.Duration;

/** For tests of other packages: how long a request waits for a sync folder. */
public final class SyncWaits {

    private SyncWaits() {
    }

    public static Duration folder() {
        return SwitchableVault.FOLDER_ANSWERS;
    }
}
