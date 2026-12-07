package app.hatchlock.vault;

import java.util.Objects;

/**
 * The descriptive, user-editable fields of an entry: site (name or domain of the website,
 * required), url (login address), username and notes (all optional, "" if absent).
 * <p>
 * <b>Limits.</b> Each field has a limit in UTF-16 characters ({@link #MAX_SITE_LENGTH} and
 * so on), and together the four fields must fit into {@link #MAX_ENCODED_LENGTH} bytes as
 * they are stored: JSON-escaped UTF-8, see {@link #encodedLength(CharSequence)}. The second
 * limit exists because an entry is one encrypted record of at most
 * {@code RecordCipher.MAX_PLAINTEXT_LENGTH} bytes, and characters cost 1 to 6 bytes there
 * (a control character 6, an emoji - two UTF-16 characters, written as two six-byte
 * escapes - 12). The budget is that of the byte limit of format 7 (14 000 bytes for everything of
 * an entry but its password references, docs/vault-format-7.md 9.9) less the rest of a login as
 * this API writes it (keys, quotes, a URL object, the largest revision and times, a trash time:
 * at most 371 bytes), so a draft that passes this validation can always be stored as a login,
 * whatever the entry's history. Fields must be valid UTF-16 (no unpaired surrogates).
 */
public final class EntryDraft {

    public static final int MAX_SITE_LENGTH = 200;
    public static final int MAX_URL_LENGTH = 2000;
    public static final int MAX_USERNAME_LENGTH = 200;
    public static final int MAX_NOTES_LENGTH = 4000;
    /**
     * Bytes the four fields may take together in the stored record (JSON-escaped UTF-8, without
     * quotes). Plain ASCII text never reaches it: the character limits add up to 6400. (Format 6
     * allowed 14 000; entries of that size from format 6 stay readable and can be shortened.)
     */
    public static final int MAX_ENCODED_LENGTH = 13_600;

    private final String site;
    private final String url;
    private final String username;
    private final String notes;

    /**
     * @throws IllegalArgumentException if the site is empty, a field is too long, the fields
     *                                  together exceed {@link #MAX_ENCODED_LENGTH} bytes or
     *                                  contain an unpaired surrogate
     */
    public EntryDraft(String site, String url, String username, String notes) {
        this(site, url, username, notes, true);
    }

    private EntryDraft(String site, String url, String username, String notes, boolean checkBudget) {
        this.site = normalize(site);
        this.url = normalize(url);
        this.username = normalize(username);
        this.notes = notes == null ? "" : notes;
        if (this.site.isEmpty()) {
            throw new IllegalArgumentException("Site is required");
        }
        requireMax("Site", this.site, MAX_SITE_LENGTH);
        requireMax("URL", this.url, MAX_URL_LENGTH);
        requireMax("Username", this.username, MAX_USERNAME_LENGTH);
        requireMax("Notes", this.notes, MAX_NOTES_LENGTH);
        if (checkBudget) {
            int encoded = encodedLength(this.site, this.url, this.username, this.notes);
            if (encoded > MAX_ENCODED_LENGTH) {
                throw new IllegalArgumentException("The entry is too large to be stored (" + encoded + " bytes, at most "
                        + MAX_ENCODED_LENGTH + "; emoji take 12 bytes, other special characters up to 6); shorten the notes");
            }
        }
    }

    /**
     * A draft read back from the vault: the character limits apply, the byte budget does not,
     * so that an entry written by an earlier version, which only had the record limit, can
     * always be read.
     */
    static EntryDraft stored(String site, String url, String username, String notes) {
        return new EntryDraft(site, url, username, notes, false);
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
                throw new IllegalArgumentException("The text contains an invalid character");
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
            throw new IllegalArgumentException(field + " must not be longer than " + max + " characters");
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
