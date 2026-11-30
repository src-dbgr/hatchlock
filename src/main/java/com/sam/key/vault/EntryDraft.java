package com.sam.key.vault;

/**
 * The descriptive, user-editable fields of an entry.
 *
 * @param site     name or domain of the website, required
 * @param url      login address, optional ("" if absent)
 * @param username account name, optional ("" if absent)
 * @param notes    free text, optional ("" if absent)
 */
public record EntryDraft(String site, String url, String username, String notes) {

    public static final int MAX_SITE_LENGTH = 200;
    public static final int MAX_URL_LENGTH = 2000;
    public static final int MAX_USERNAME_LENGTH = 200;
    public static final int MAX_NOTES_LENGTH = 4000;

    public EntryDraft {
        site = normalize(site);
        url = normalize(url);
        username = normalize(username);
        notes = notes == null ? "" : notes;
        if (site.isEmpty()) {
            throw new IllegalArgumentException("Site is required");
        }
        requireMax("Site", site, MAX_SITE_LENGTH);
        requireMax("URL", url, MAX_URL_LENGTH);
        requireMax("Username", username, MAX_USERNAME_LENGTH);
        requireMax("Notes", notes, MAX_NOTES_LENGTH);
    }

    private static String normalize(String value) {
        return value == null ? "" : value.strip();
    }

    private static void requireMax(String field, String value, int max) {
        if (value.length() > max) {
            throw new IllegalArgumentException(field + " must not be longer than " + max + " characters");
        }
    }
}
