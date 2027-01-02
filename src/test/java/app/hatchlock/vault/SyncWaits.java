package app.hatchlock.vault;

import java.time.Duration;

/** For tests of other packages: how long a request waits for a sync folder. */
public final class SyncWaits {

    private SyncWaits() {
    }

    public static boolean isTimeForOneMore(long sinceStartMillis, long oneMillis) {
        return SqliteVault.isTimeForOneMore(sinceStartMillis * 1_000_000, oneMillis * 1_000_000);
    }

    public static Duration folder() {
        return SwitchableVault.FOLDER_ANSWERS;
    }
}
