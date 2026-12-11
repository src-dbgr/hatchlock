package app.hatchlock.vault;

import java.util.Objects;

/**
 * The descriptive, user-editable fields of an entry: site (name or domain of the website,
 * required), url (login address), username and notes (all optional, "" if absent).
 * <p>
 * <b>Limits.</b> Each field has a limit in UTF-16 characters ({@link #MAX_SITE_LENGTH} and
 * so on) and must be valid UTF-16 (no unpaired surrogates); both are checked here. How many
 * bytes the fields take together is decided by the vault when it writes the entry, with the byte
 * limit of format 7 (docs/vault-format-7.md 9.9): a write that changes these values is refused if
 * the entry then counts more than 14 000 bytes <em>and</em> more than before, so that an entry
 * above the limit can still be changed as long as it does not grow. Characters
 * cost 1 to 6 bytes there (a control character 6, an emoji - two UTF-16 characters, written as two
 * six-byte escapes - 12), see {@link #encodedLength(CharSequence)}.
 * {@link #MAX_ENCODED_LENGTH} is the budget within which four fields always fit a new login.
 */
public final class EntryDraft {

    public static final int MAX_SITE_LENGTH = 200;
    public static final int MAX_URL_LENGTH = 2000;
    public static final int MAX_USERNAME_LENGTH = 200;
    public static final int MAX_NOTES_LENGTH = 4000;
    /**
     * Bytes the four fields can always take together in a new login (JSON-escaped UTF-8, without
     * quotes): the byte limit of format 7 (14 000) less the rest of a login as this API writes it (at
     * most 371 bytes). Plain ASCII text never reaches it: the character limits add up to 6400. Not
     * checked here: the vault applies the byte limit itself (see the class comment); importers use
     * this budget to shorten what they read.
     */
    public static final int MAX_ENCODED_LENGTH = 13_600;

    private final String site;
    private final String url;
    private final String username;
    private final String notes;

    /**
     * @throws IllegalArgumentException if the site is empty, a field is too long or contains an
     *                                  unpaired surrogate
     */
    public EntryDraft(String site, String url, String username, String notes) {
        this.site = normalize(site);
        this.url = normalize(url);
        this.username = normalize(username);
        this.notes = notes == null ? "" : notes;
        if (this.site.isEmpty()) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.TITLE_REQUIRED, "Site is required");
        }
        requireMax("Site", this.site, MAX_SITE_LENGTH);
        requireMax("URL", this.url, MAX_URL_LENGTH);
        requireMax("Username", this.username, MAX_USERNAME_LENGTH);
        requireMax("Notes", this.notes, MAX_NOTES_LENGTH);
        encodedLength(this.site); // valid UTF-16 only
        encodedLength(this.url);
        encodedLength(this.username);
        encodedLength(this.notes);
    }

    /**
     * A draft read back from the vault, whatever its size (an entry written by an earlier version
     * only had the record limit).
     */
    static EntryDraft stored(String site, String url, String username, String notes) {
        return new EntryDraft(site, url, username, notes);
    }

    public String site() {
        return site;
    }

    public String url() {
        return url;
    }

    public String username() {
        return username;
    }

    public String notes() {
        return notes;
    }

    /**
     * Upper bound of the bytes the value takes in the stored JSON record: its UTF-8 encoding
     * with JSON escapes ({@code "} and {@code \} 2 bytes, control characters 2 or 6 bytes,
     * characters outside the Basic Multilingual Plane such as emoji 12 bytes). Exact for the
     * escaping the vault uses (Jackson defaults; a test compares both).
     *
     * @throws IllegalArgumentException if the value contains an unpaired surrogate
     */
    public static int encodedLength(CharSequence value) {
        int total = 0;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (Character.isHighSurrogate(c) && i + 1 < value.length() && Character.isLowSurrogate(value.charAt(i + 1))) {
                total += 12; // Jackson escapes a surrogate pair as two backslash-u sequences
                i++;
            } else if (Character.isSurrogate(c)) {
                throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.VALUE_INVALID_CHARACTER,
                        "The text contains an invalid character");
            } else {
                total += encodedLength(c);
            }
        }
        return total;
    }

    /** Bytes of one code point in the stored JSON record (see {@link #encodedLength(CharSequence)}). */
    public static int encodedLength(int codePoint) {
        if (codePoint == '"' || codePoint == '\\' || codePoint == '\b' || codePoint == '\f'
                || codePoint == '\n' || codePoint == '\r' || codePoint == '\t') {
            return 2;
        }
        if (codePoint < 0x20) {
            return 6; // backslash, u, four hex digits
        }
        if (codePoint < 0x80) {
            return 1;
        }
        if (codePoint < 0x800) {
            return 2;
        }
        return codePoint < 0x10000 ? 3 : 12;
    }

    /** Sum of {@link #encodedLength(CharSequence)} over the four fields. */
    public static int encodedLength(String site, String url, String username, String notes) {
        return encodedLength(site) + encodedLength(url) + encodedLength(username) + encodedLength(notes);
    }

    private static String normalize(String value) {
        return value == null ? "" : value.strip();
    }

    private static void requireMax(String field, String value, int max) {
        if (value.length() > max) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.TEXT_TOO_LONG,
                    field + " must not be longer than " + max + " characters",
                    java.util.Map.of("what", field.toLowerCase(java.util.Locale.ROOT), "max", max));
        }
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof EntryDraft that && site.equals(that.site) && url.equals(that.url)
                && username.equals(that.username) && notes.equals(that.notes);
    }

    @Override
    public int hashCode() {
        return Objects.hash(site, url, username, notes);
    }

    @Override
    public String toString() {
        return "EntryDraft[site=" + site + ", url=" + url + ", username=" + username + ", notes=" + notes.length() + " chars]";
    }
}
