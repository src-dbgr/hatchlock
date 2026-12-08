package app.hatchlock.vault;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

/**
 * An {@link Entry} as the vault keeps it internally: plus the ids of the sealed secret
 * records that hold its stored passwords (never the passwords themselves), and the whole entry
 * JSON version 2 ({@link EntryV2}) that the {@link Entry} is a view of.
 *
 * @param secret          the entry's {@code secret}: the secret record of the current password, if any
 * @param previousSecrets aligned with {@link Entry#history()}: the secret record of each previous
 *                        stored password, null where the previous password is derived from a token
 * @param v2              the entry as stored, of which {@code entry} is the login view (title as site,
 *                        the first URL as url)
 */
record StoredEntry(Entry entry, UUID secret, List<UUID> previousSecrets, EntryV2 v2) {

    StoredEntry {
        Objects.requireNonNull(entry, "entry");
        Objects.requireNonNull(v2, "v2"); // checked by the reader rules, kinds without a password included
        if (previousSecrets.size() != entry.history().size()) {
            throw new IllegalArgumentException("One secret reference per previous password");
        }
        previousSecrets = Collections.unmodifiableList(new ArrayList<>(previousSecrets)); // may contain null
    }

    UUID id() {
        return entry.id();
    }

    /** Every secret reference of this entry (10.1), those of fields included. */
    List<UUID> allSecrets() {
        return v2.secretRefs();
    }

    /** Whether this version may change the entry (section 12, rule 3). */
    boolean writable() {
        return !v2.readOnly();
    }

    /** Whether the entry has a password this version can show: a login, or an entry of another kind that has one. */
    boolean hasPassword() {
        return entry.token() != null || secret != null;
    }
}
