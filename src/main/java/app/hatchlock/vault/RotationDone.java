package app.hatchlock.vault;

import app.hatchlock.sync.LocalMerge;

import java.time.Instant;
import java.util.List;

/**
 * The check mark of the rotation list after a re-key: the optional key {@code rotationDone} in the entry's {@code ext}
 * (docs/vault-format-7.md, 12.2), {@code {"at": instant}}: when the user confirmed that the entry's secrets were
 * changed at their source ("Changed at the site"). An entry is on the open list of a re-key made at {@code since}
 * unless it was created after {@code since} or carries a mark at or after {@code since} (section 16); one that sync carried
 * over the re-key is on it whenever it was created, until it has a mark from after that. A mark from
 * before a later re-key counts for nothing, so a second re-key puts every entry back on the list (but
 * for a mark at the latest instant of the format, which no re-key is after). The mark records
 * only its time, which is all its meaning depends on (section 12, rule 2); a writer that does not understand it keeps
 * it unchanged.
 */
final class RotationDone {

    static final String KEY = "rotationDone";

    private RotationDone() {
    }

    /** When the entry was checked off; null if it was not, or the value is none that this app writes. */
    static Instant at(EntryV2 entry) {
        if (entry.crit().contains(KEY) || !(entry.ext().get(KEY) instanceof JsonValue.Obj value) || !(value.get("at") instanceof JsonValue.Str at)
                || !EntryV2Codec.validInstant(at.value())) {
            return null;
        }
        return Instant.parse(at.value());
    }

    /** Whether the entry is open on the rotation list of a re-key made at {@code since}. */
    static boolean open(EntryV2 entry, Instant since) {
        Instant known = knownUntil(entry, since);
        Instant done = at(entry);
        return known != null && (done == null || done.isBefore(known));
    }

    /**
     * Until when whoever had the former data key could read what the entry holds: the re-key, or the time at which a computer
     * that had missed it brought the entry along ({@code ext.sync.rekey}).
     *
     * @return null if it was made after the re-key
     */
    static Instant knownUntil(EntryV2 entry, Instant since) {
        Instant carried = LocalMerge.carriedOverRekey(entry.ext());
        if (entry.created().isAfter(since)) {
            return carried;
        }
        return carried != null && carried.isAfter(since) ? carried : since;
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
