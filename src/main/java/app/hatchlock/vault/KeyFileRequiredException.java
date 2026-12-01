package app.hatchlock.vault;

/**
 * The vault is protected with a key file, but none was given.
 */
public class KeyFileRequiredException extends RuntimeException {

    public KeyFileRequiredException() {
        super("This vault needs its key file");
    }
}
