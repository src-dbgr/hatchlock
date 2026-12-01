package com.sam.key.vault;

import java.util.Arrays;
import java.util.Objects;

/**
 * One entry of a batch import ({@link VaultService#importAll}): descriptive fields plus a
 * stored password. Takes ownership of the password array; {@link #close()} wipes it.
 */
public final class ImportItem implements AutoCloseable {

    private final EntryDraft draft;
    private final char[] password;

    /** Takes ownership of {@code password}. */
    public ImportItem(EntryDraft draft, char[] password) {
        this.draft = Objects.requireNonNull(draft, "draft");
        this.password = Objects.requireNonNull(password, "password");
    }

    public EntryDraft draft() {
        return draft;
    }

    /** Direct access, without a copy. Callers must not keep a reference. */
    public char[] password() {
        return password;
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
