package app.hatchlock.vault;

import java.time.Instant;

/**
 * What the app shows of the folder sync of the open vault (concept folder-sync 9.1).
 *
 * @param problem  the name of the reason why it is paused; null otherwise. Never a path or a message: those are for the log
 * @param complete when a cycle last did everything, in this unlock; null if none did
 * @param waiting  whether an edit has not reached the folder yet, or may not have
 */
public record SyncOverview(State state, String problem, Instant complete, boolean waiting) {

    public enum State {
        SYNCING, SYNCED, PAUSED
    }
}
