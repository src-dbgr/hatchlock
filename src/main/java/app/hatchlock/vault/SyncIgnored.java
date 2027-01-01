package app.hatchlock.vault;

/** What became of the wish to ignore a file that pauses the sync ({@link SwitchableVault#ignoreSyncFile}). */
public enum SyncIgnored {
    /** This file does not pause the sync any more; another one may, also one of the same name. Or the vault was locked meanwhile. */
    DONE,
    /** The last sync did not find it: the list that the user saw is out of date. */
    GONE,
    /** No result yet: the next sync that gets to look into the folder does it, unless the vault is locked before. */
    RUNNING
}
