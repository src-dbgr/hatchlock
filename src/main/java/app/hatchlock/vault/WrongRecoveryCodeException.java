package app.hatchlock.vault;

/**
 * A well-formed recovery code (its checksum matches) does not open the vault's recovery slot
 * (contract reason {@code WRONG_RECOVERY_CODE}): the code of another vault, an older code that was
 * replaced since, or a typo that happened to pass the checksum (2⁻¹⁹).
 */
public final class WrongRecoveryCodeException extends Exception {

    public WrongRecoveryCodeException() {
        super("This recovery code does not open this vault. If you have several sheets, use the newest one.");
    }
}
