package app.hatchlock.vault;

/**
 * The master passphrase does not open the vault.
 */
public class WrongMasterException extends Exception {

    public WrongMasterException() {
        super("Wrong master passphrase");
    }
}
