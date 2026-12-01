package app.hatchlock.vault;

/**
 * How a batch import treats items for an account the vault has already (see {@link AccountKey}).
 */
public enum DuplicateMode {
    /** duplicates are not imported (default) */
    SKIP,
    /** duplicates are imported as additional entries */
    ADD;

    /**
     * @throws IllegalArgumentException for anything but "skip" and "add"
     */
    public static DuplicateMode parse(String value) {
        return switch (value) {
            case "skip" -> SKIP;
            case "add" -> ADD;
            default -> throw new IllegalArgumentException("Duplicates must be skip or add");
        };
    }
}
