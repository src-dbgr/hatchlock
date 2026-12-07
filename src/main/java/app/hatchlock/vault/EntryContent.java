package app.hatchlock.vault;

import java.text.Normalizer;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * The values of an entry of format 7 a user edits besides its fields and password
 * (docs/vault-format-7.md, 9.1): kind, title, username (logins only), websites (the first is the
 * main one), notes, tags, favourite and expiry. The writer rules that need no other data are
 * applied here: title, username, websites and tags are trimmed (empty websites and tags dropped),
 * tags are in NFC, a blank expiry is none. Everything else is checked by the vault on the write.
 *
 * @param kind    {@code login}, {@code note}, {@code card}, {@code identity} or {@code other}
 * @param expires {@code YYYY-MM-DD}, {@code YYYY-MM} or null
 */
public record EntryContent(String kind, String title, String username, List<String> urls, String notes,
                           List<String> tags, boolean favorite, String expires) {

    public static final String LOGIN = "login";
    public static final String NOTE = "note";
    public static final String CARD = "card";
    public static final String IDENTITY = "identity";
    public static final String OTHER = "other";

    public EntryContent {
        Objects.requireNonNull(kind, "kind");
        title = title == null ? "" : title.strip();
        username = username == null ? "" : username.strip();
        urls = stripped(urls, false);
        notes = notes == null ? "" : notes;
        tags = stripped(tags, true);
        expires = expires == null || expires.isBlank() ? null : expires.strip();
    }

    /** An entry of {@code kind} with only a title. */
    public static EntryContent titled(String kind, String title) {
        return new EntryContent(kind, title, "", List.of(), "", List.of(), false, null);
    }

    private static List<String> stripped(List<String> values, boolean nfc) {
        List<String> result = new ArrayList<>();
        if (values != null) {
            for (String value : values) {
                String stripped = value == null ? "" : value.strip();
                if (!stripped.isEmpty()) {
                    result.add(nfc ? Normalizer.normalize(stripped, Normalizer.Form.NFC) : stripped);
                }
            }
        }
        return List.copyOf(result);
    }
}
