package app.hatchlock.vault;

/**
 * The slots of a vault as the user sees them, without secrets: which ways in exist. Before the
 * vault is unlocked this is read from the file and not yet verified (docs/vault-format-6.md, section 5).
 *
 * @param master   the vault has a master slot (always true for formats 2 to 5)
 * @param keyFile  the master slot needs a key file
 * @param passkeys number of passkey slots
 * @param recovery the vault has a recovery slot
 * @param devices  number of device slots
 * @param unknown  number of slots of a kind (or with parameters) that only a newer version understands
 */
public record SlotSummary(boolean master, boolean keyFile, int passkeys, boolean recovery, int devices, int unknown) {

    /** No vault (yet), or one of a newer format. */
    public static final SlotSummary NONE = new SlotSummary(false, false, 0, false, 0, 0);

    /** Formats 2 to 5: one master passphrase, with or without key file. */
    static SlotSummary masterOnly(boolean keyFile) {
        return new SlotSummary(true, keyFile, 0, false, 0, 0);
    }
}
