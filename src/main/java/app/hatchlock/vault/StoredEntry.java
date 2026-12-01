package app.hatchlock.vault;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

/**
 * An {@link Entry} as the vault keeps it internally: plus the ids of the sealed secret
 * records that hold its stored passwords (never the passwords themselves).
 *
 * @param secret          secret record of the current password; non-null exactly for a STORED entry
 * @param previousSecrets aligned with {@link Entry#history()}: the secret record of each previous
 *                        stored password, null where the previous password is derived from a token
 */
record StoredEntry(Entry entry, UUID secret, List<UUID> previousSecrets) {

    StoredEntry {
        Objects.requireNonNull(entry, "entry");
        if ((entry.kind() == Entry.Kind.STORED) != (secret != null)) {
            throw new IllegalArgumentException("A stored entry needs exactly one secret record");
        }
        if (previousSecrets.size() != entry.history().size()) {
            throw new IllegalArgumentException("One secret reference per previous password");
        }
        for (int i = 0; i < previousSecrets.size(); i++) {
            if ((entry.history().get(i).kind() == Entry.Kind.STORED) != (previousSecrets.get(i) != null)) {
                throw new IllegalArgumentException("Previous stored passwords need exactly one secret record");
            }
        }
        previousSecrets = Collections.unmodifiableList(new ArrayList<>(previousSecrets)); // may contain null
    }

    static StoredEntry generated(Entry entry) {
        return new StoredEntry(entry, null, Collections.nCopies(entry.history().size(), null));
    }

    UUID id() {
        return entry.id();
    }

    /** All secret records of this entry: the current one (if stored) and the previous ones. */
    List<UUID> allSecrets() {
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
}
