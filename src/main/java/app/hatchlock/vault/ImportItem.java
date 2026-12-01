package app.hatchlock.vault;

import java.util.Arrays;
import java.util.Objects;

/**
 * One entry of a batch import ({@link VaultService#importAll}): descriptive fields plus a
 * stored password. Takes ownership of the password array; {@link #close()} wipes it.
 */
public final class ImportItem implements AutoCloseable {

    private final EntryDraft draft;
    private final char[] password;
    private final int line;

    /** Takes ownership of {@code password}. */
    public ImportItem(EntryDraft draft, char[] password) {
        this(draft, password, 0);
    }

    /**
     * Takes ownership of {@code password}.
     *
     * @param line line of the source file the item comes from (named in error messages), 0 if unknown
     */
    public ImportItem(EntryDraft draft, char[] password, int line) {
        this.draft = Objects.requireNonNull(draft, "draft");
        this.password = Objects.requireNonNull(password, "password");
        this.line = line;
    }

    public EntryDraft draft() {
        return draft;
    }

    /** Direct access, without a copy. Callers must not keep a reference. */
    public char[] password() {
        return password;
    }

    /** Source line, 0 if unknown. */
    public int line() {
        return line;
    }

    @Override
    public void close() {
        Arrays.fill(password, '\0');
    }

    /** Never print the password by accident. */
    @Override
    public String toString() {
        return "ImportItem[site=" + draft.site() + ", password=***]";
    }
}
