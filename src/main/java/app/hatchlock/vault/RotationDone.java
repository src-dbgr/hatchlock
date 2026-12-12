package app.hatchlock.vault;

import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.List;

/**
 * The check mark of the rotation list after a re-key: the optional key {@code rotationDone} in the entry's {@code ext}
 * (docs/vault-format-7.md, 12.2), {@code {"at": instant}}: when the user confirmed that the entry's secrets were
 * changed at their source ("Changed at the site"). An entry is on the open list of a re-key made at {@code since}
 * unless it was created after {@code since} or carries a mark at or after {@code since} (section 16); a mark from
 * before a later re-key counts for nothing, so a second re-key puts every entry back on the list. The mark records
 * only its time, which is all its meaning depends on (section 12, rule 2); a writer that does not understand it keeps
 * it unchanged.
 */
final class RotationDone {

    static final String KEY = "rotationDone";

    private RotationDone() {
    }

    /** When the entry was checked off; null if it was not, or the value is malformed. */
    static Instant at(EntryV2 entry) {
        if (!(entry.ext().get(KEY) instanceof JsonValue.Obj value) || !(value.get("at") instanceof JsonValue.Str at)) {
            return null;
        }
        try {
            return Instant.parse(at.value());
        } catch (DateTimeParseException e) {
            return null;
        }
    }

    /** Whether the entry is open on the rotation list of a re-key made at {@code since}. */
    static boolean open(EntryV2 entry, Instant since) {
        if (entry.created().isAfter(since)) {
            return false; // made after the re-key: nothing of it was readable with the former data key
        }
        Instant done = at(entry);
        return done == null || done.isBefore(since);
    }

    /** The entry checked off at {@code at} (in place of an earlier mark, else at the end of {@code ext}). */
    static EntryV2 marked(EntryV2 entry, Instant at) {
        return PasswordAge.withExtKey(entry, KEY, new JsonValue.Obj(List.of(
                new JsonValue.Member("at", new JsonValue.Str(at.toString())))));
    }

    /** The entry without the mark. */
    static EntryV2 without(EntryV2 entry) {
        return PasswordAge.withExtKey(entry, KEY, null);
    }
}
