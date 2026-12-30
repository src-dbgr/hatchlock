package app.hatchlock.vault;

import java.time.Instant;
import java.util.List;

/**
 * How far the folder sync of the open vault is, for the user (concept folder-sync 9.1).
 *
 * @param problem  why it is paused; null otherwise
 * @param detail   for the log; null without a problem
 * @param complete when a cycle last did everything, in this unlock; null if none did
 * @param waiting  whether an edit has not reached the folder yet, or may not have: until the first cycle after an unlock
 * @param refused  the latest files of this unlock that were not merged
 * @param last     what the last cycle reported; null if it reported nothing
 */
record SyncStatus(State state, SyncCycle.Problem problem, String detail, Instant complete, boolean waiting,
                  List<SyncCycle.Refused> refused, SyncCycle.Report last) {

    enum State {
        /** The vault is locked, or does not sync on this computer. */
        OFF,
        /** A cycle runs. */
        SYNCING,
        /** The last cycle did everything it could. An edit made since may wait. */
        SYNCED,
        /** Not everything is synced, and {@link #problem} says why. */
        PAUSED
    }
}
