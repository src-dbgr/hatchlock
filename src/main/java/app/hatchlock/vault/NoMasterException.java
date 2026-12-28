package app.hatchlock.vault;

/**
 * The vault has no master slot, so the master passphrase can neither open it nor confirm an
 * operation (contract reason {@code NO_MASTER}). Such a vault is opened with a passkey in the web app;
 * the command line cannot use passkeys (concept unlock-and-recovery, section 8).
 */
public final class NoMasterException extends IllegalStateException {

    public NoMasterException() {
        super("This vault has no master passphrase. Unlock it with a passkey in the web app (hatch), or set a master"
                + " passphrase there or with hatch recover.");
    }
}
