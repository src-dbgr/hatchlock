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
 */
public record EntryDetails(UUID id, String kind, String title, String username, List<String> urls, String notes,
                           List<EntryField> fields, List<String> tags, boolean favorite, String expires,
                           boolean reprompt, boolean hasPassword, boolean readOnly, Instant trashed, long rev,
                           Instant created, Instant updated) {

    public EntryDetails {
        urls = List.copyOf(urls);
        fields = List.copyOf(fields);
        tags = List.copyOf(tags);
    }

    static EntryDetails of(StoredEntry stored) {
        EntryV2 v2 = stored.v2();
        Entry entry = stored.entry();
        if (v2 == null) { // a vault of an older format, open read-only: its entries are logins
            EntryDraft draft = entry.draft();
            return new EntryDetails(entry.id(), EntryV2.LOGIN, draft.site(), draft.username(),
                    draft.url().isEmpty() ? List.of() : List.of(draft.url()), draft.notes(), List.of(), List.of(), false,
                    null, false, stored.hasPassword(), false, null, 0, entry.created(), entry.updated());
        }
        return new EntryDetails(entry.id(), v2.kind(), entry.draft().site(), v2.username(),
                v2.urls().stream().map(EntryV2.Url::url).toList(), v2.notes(),
                v2.fields().stream().map(EntryField::of).toList(), v2.tags(), v2.favorite(), v2.expires(),
                v2.reprompt(), stored.hasPassword(), v2.readOnly(), v2.trashed(), v2.rev(), v2.created(), v2.updated());
    }
}
