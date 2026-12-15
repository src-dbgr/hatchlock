package app.hatchlock.vault;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * An entry of format 7 with everything a client shows (docs/vault-format-7.md, section 9), but no
 * password and no hidden or TOTP value. {@link Entry} is the login view of the same entry.
 *
 * @param kind        {@code login}, {@code note}, {@code card}, {@code identity}, {@code other}, or a
 *                    kind of a later version (then {@code readOnly})
 * @param urls        the websites, the first is the main one
 * @param hasPassword whether it has a current password (logins)
 * @param readOnly    written by a newer version with properties this one does not know (section 12, rule 3)
 * @param trashed     when it was moved to the trash, or null
 * @param conflict    for a conflict copy (concept folder-sync 5.4): the entry it was split from and why; else null
 */
public record EntryDetails(UUID id, String kind, String title, String username, List<String> urls, String notes,
                           List<EntryField> fields, List<String> tags, boolean favorite, String expires,
                           boolean reprompt, boolean hasPassword, boolean readOnly, Instant trashed, long rev,
                           Instant created, Instant updated, Conflict conflict) {

    /**
     * What makes an entry a conflict copy: the id of the entry it was split from, and why ({@code edit}: changed
     * on two devices; {@code purge}: changed on one while deleted on the other; {@code rekey}: changed before a
     * re-key).
     */
    public record Conflict(UUID of, String why) {
    }

    /** An entry that is no conflict copy. */
    public EntryDetails(UUID id, String kind, String title, String username, List<String> urls, String notes,
                        List<EntryField> fields, List<String> tags, boolean favorite, String expires,
                        boolean reprompt, boolean hasPassword, boolean readOnly, Instant trashed, long rev,
                        Instant created, Instant updated) {
        this(id, kind, title, username, urls, notes, fields, tags, favorite, expires, reprompt, hasPassword, readOnly,
                trashed, rev, created, updated, null);
    }

    public EntryDetails {
        urls = List.copyOf(urls);
        fields = List.copyOf(fields);
        tags = List.copyOf(tags);
    }

    static EntryDetails of(StoredEntry stored) {
        EntryV2 v2 = stored.v2();
        Entry entry = stored.entry();
        return new EntryDetails(entry.id(), v2.kind(), entry.draft().site(), v2.username(),
                v2.urls().stream().map(EntryV2.Url::url).toList(), v2.notes(),
                v2.fields().stream().map(EntryField::of).toList(), v2.tags(), v2.favorite(), v2.expires(),
                v2.reprompt(), stored.hasPassword(), v2.readOnly(), v2.trashed(), v2.rev(), v2.created(), v2.updated(),
                conflictOf(v2));
    }

    private static Conflict conflictOf(EntryV2 v2) {
        if (!v2.ext().has("sync")) {
            return null;
        }
        app.hatchlock.sync.LocalMerge.CopyMark mark = app.hatchlock.sync.LocalMerge.copyMark(v2.ext());
        return mark == null ? null : new Conflict(UUID.fromString(mark.of()), mark.why());
    }
}
