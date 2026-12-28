package app.hatchlock.vault;

/**
 * The PRF output of a passkey opens no slot of the vault (contract reason {@code WRONG_PASSKEY}): another
 * credential, a passkey whose output differs on this device, or one of an earlier slot. Never fatal: every
 * vault has a recovery code (concept unlock-and-recovery 7.2).
 */
public final class WrongPasskeyException extends RuntimeException {

    public WrongPasskeyException() {
        super("This passkey did not open the vault on this device");
    }
}
