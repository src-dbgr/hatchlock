package app.hatchlock.vault;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

/**
 * An {@link Entry} as the vault keeps it internally: plus the ids of the sealed secret
 * records that hold its stored passwords (never the passwords themselves), and in format 7 the
 * whole entry JSON version 2 ({@link EntryV2}) that the {@link Entry} is a view of.
 *
 * @param secret          secret record of the current password; non-null exactly for a STORED entry
 *                        (format 7: whatever the entry's {@code secret} is)
 * @param previousSecrets aligned with {@link Entry#history()}: the secret record of each previous
 *                        stored password, null where the previous password is derived from a token
 * @param v2              format 7: the entry as stored, of which {@code entry} is the login view
 *                        (title as site, the first URL as url); null in older formats
 */
record StoredEntry(Entry entry, UUID secret, List<UUID> previousSecrets, EntryV2 v2) {

    StoredEntry {
        Objects.requireNonNull(entry, "entry");
        if (previousSecrets.size() != entry.history().size()) {
            throw new IllegalArgumentException("One secret reference per previous password");
        }
        if (v2 == null) { // format 7 entries were checked by the reader rules, kinds without a password included
            if ((entry.kind() == Entry.Kind.STORED) != (secret != null)) {
                throw new IllegalArgumentException("A stored entry needs exactly one secret record");
            }
            for (int i = 0; i < previousSecrets.size(); i++) {
                if ((entry.history().get(i).kind() == Entry.Kind.STORED) != (previousSecrets.get(i) != null)) {
                    throw new IllegalArgumentException("Previous stored passwords need exactly one secret record");
                }
            }
        }
        previousSecrets = Collections.unmodifiableList(new ArrayList<>(previousSecrets)); // may contain null
    }

    StoredEntry(Entry entry, UUID secret, List<UUID> previousSecrets) {
        this(entry, secret, previousSecrets, null);
    }

    static StoredEntry generated(Entry entry) {
        return new StoredEntry(entry, null, Collections.nCopies(entry.history().size(), null));
    }

    UUID id() {
        return entry.id();
    }

    /**
     * All secret records of this entry: the current one (if stored) and the previous ones; in
     * format 7 every secret reference (10.1), those of fields included.
     */
    List<UUID> allSecrets() {
        if (v2 != null) {
            return v2.secretRefs();
        }
        List<UUID> all = new ArrayList<>();
        if (secret != null) {
            all.add(secret);
        }
        for (UUID previous : previousSecrets) {
            if (previous != null) {
                all.add(previous);
            }
        }
        return all;
    }

    /** Whether this version may change the entry (format 7, section 12, rule 3); older formats: always. */
    boolean writable() {
        return v2 == null || !v2.readOnly();
    }

    /** Whether the entry has a password this version can show: a login, or an entry of another kind that has one. */
    boolean hasPassword() {
        return entry.token() != null || secret != null;
    }
}
