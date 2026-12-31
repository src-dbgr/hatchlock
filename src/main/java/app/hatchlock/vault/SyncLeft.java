package app.hatchlock.vault;

/** What became of the user's wish to stop the folder sync on this computer. */
public enum SyncLeft {
    /** This computer does not sync the vault any more. */
    LEFT,
    /** It still does; {@link SyncOverview#problem} says why. It can be repeated, or done without telling the others. */
    FAILED,
    /** It goes on in the background: the folder is slow, or hangs. */
    RUNNING
}
