package app.hatchlock.vault;

/**
 * The vault has no master slot, so the master passphrase can neither open it nor confirm an
 * operation (contract reason {@code NO_MASTER}). Such a vault is opened with a passkey, which
 * this version cannot use yet (concept 15.7, rule 1).
 */
public final class NoMasterException extends IllegalStateException {

    public NoMasterException() {
        super("This vault is unlocked with a passkey. Use the Hatchlock version that added passkeys, or a newer one,"
                + " or your recovery code.");
    }
}
