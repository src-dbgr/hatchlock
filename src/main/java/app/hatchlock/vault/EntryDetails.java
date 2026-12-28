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
     *
     * @param main            where the entry it was split from is now
     * @param mainAttachments whether that entry has attachments: those both versions had are with it only
     */
    public record Conflict(UUID of, String why, Main main, boolean mainAttachments) {
    }

    /** The entry a conflict copy was split from: in the vault, in the trash, or deleted for good. */
    public enum Main {
        ENTRY, TRASH, GONE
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

    /** @param entries finds an entry of the vault by its id, null if there is none */
    static EntryDetails of(StoredEntry stored, java.util.function.Function<UUID, StoredEntry> entries) {
        EntryV2 v2 = stored.v2();
        Entry entry = stored.entry();
        return new EntryDetails(entry.id(), v2.kind(), entry.draft().site(), v2.username(),
                v2.urls().stream().map(EntryV2.Url::url).toList(), v2.notes(),
                v2.fields().stream().map(EntryField::of).toList(), v2.tags(), v2.favorite(), v2.expires(),
                v2.reprompt(), stored.hasPassword(), v2.readOnly(), v2.trashed(), v2.rev(), v2.created(), v2.updated(),
                conflictOf(v2, entries));
    }

    private static Conflict conflictOf(EntryV2 v2, java.util.function.Function<UUID, StoredEntry> entries) {
        if (!v2.ext().has("sync")) {
            return null;
        }
        app.hatchlock.sync.LocalMerge.CopyMark mark = app.hatchlock.sync.LocalMerge.copyMark(v2.ext());
        if (mark == null) {
            return null;
        }
        UUID of = UUID.fromString(mark.of());
        StoredEntry main = entries.apply(of);
        return new Conflict(of, mark.why(), main == null ? Main.GONE : main.v2().trashed() == null ? Main.ENTRY : Main.TRASH,
                main != null && !main.v2().attachments().isEmpty());
    }
}
