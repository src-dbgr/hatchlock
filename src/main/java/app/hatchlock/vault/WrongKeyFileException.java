package app.hatchlock.vault;

/**
 * The key file does not belong to this vault.
 */
public class WrongKeyFileException extends Exception {

    public WrongKeyFileException() {
        super("Wrong key file");
    }
}
