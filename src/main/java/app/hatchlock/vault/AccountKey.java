package app.hatchlock.vault;

import java.util.Locale;

/**
 * The duplicate rule of the vault: two entries are for the same account if site and
 * username are equal after trimming, compared case-insensitively. Used when adding an entry
 * ({@link VaultService#duplicatesOf}) and by the CSV import.
 */
public record AccountKey(String site, String username) {

    public static AccountKey of(String site, String username) {
        return new AccountKey(normalize(site), normalize(username));
    }

    public static AccountKey of(EntryDraft draft) {
        return of(draft.site(), draft.username());
    }

    private static String normalize(String value) {
        return value == null ? "" : value.strip().toLowerCase(Locale.ROOT);
    }
}
