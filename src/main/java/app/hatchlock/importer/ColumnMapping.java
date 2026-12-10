package app.hatchlock.importer;

import java.util.Map;
import java.util.Set;

/**
 * Where a detected format keeps each value; -1 for an absent column.
 *
 * @param format       human-readable format name
 * @param site         entry name; if absent or empty the site is derived from the URL
 * @param url          login address
 * @param username     account name
 * @param password     password (required)
 * @param notes        free text
 * @param totp         one-time code (an {@code otpauth://totp/} URI or a bare base32 key): imported as
 *                     a TOTP field of the entry
 * @param type         item type (Bitwarden); rows whose type is not {@code login} are skipped
 * @param archived     archived flag (1Password); archived items are skipped
 * @param multipleUrls whether the URL column may hold several comma-separated URLs (Bitwarden)
 * @param fields       custom fields, {@code name: value} per line (Bitwarden); only the Hatchlock
 *                     token ({@link CsvExport#TOKEN_FIELD}) is read from it, the others are reported as
 *                     not imported
 * @param email        an email next to the username (Proton Pass): the username if that is empty,
 *                     otherwise added to the notes
 * @param favorite     favourite flag ({@code 1}, {@code true} or {@code yes}): the entry becomes a favourite
 * @param tags         a folder, vault or tag column: its value becomes tags of the entry
 * @param tagList      whether {@code tags} holds several tags separated by commas, semicolons or line breaks
 *                     (1Password's tags) rather than one name (a folder or vault)
 * @param reprompt     Bitwarden's re-prompt flag ({@code 1}): the entry asks for the master passphrase again
 * @param dropped      columns of the format that are not imported, by their known (lower-case) name, with what
 *                     they hold; columns with the same description are reported together. Any other column
 *                     the mapping does not use is reported by its header.
 * @param silent       known columns that are not imported and not reported (an id of the exporting app)
 */
record ColumnMapping(String format, int site, int url, int username, int password, int notes,
                     int totp, int type, int archived, boolean multipleUrls, int fields, int email,
                     int favorite, int tags, boolean tagList, int reprompt,
                     Map<String, String> dropped, Set<String> silent) {

    ColumnMapping {
        dropped = Map.copyOf(dropped);
        silent = Set.copyOf(silent);
    }

    ColumnMapping(String format, int site, int url, int username, int password, int notes,
                  int totp, int type, int archived, boolean multipleUrls, int fields, int email) {
        this(format, site, url, username, password, notes, totp, type, archived, multipleUrls, fields, email,
                -1, -1, false, -1, Map.of(), Set.of());
    }

    ColumnMapping(String format, int site, int url, int username, int password, int notes,
                  int totp, int type, int archived, boolean multipleUrls, int fields) {
        this(format, site, url, username, password, notes, totp, type, archived, multipleUrls, fields, -1);
    }

    ColumnMapping(String format, int site, int url, int username, int password, int notes,
                  int totp, int type, int archived, boolean multipleUrls) {
        this(format, site, url, username, password, notes, totp, type, archived, multipleUrls, -1, -1);
    }

    /** The same mapping that also imports a favourite flag, tags and the re-prompt flag. */
    ColumnMapping withExtras(int favorite, int tags, boolean tagList, int reprompt) {
        return new ColumnMapping(format, site, url, username, password, notes, totp, type, archived, multipleUrls,
                fields, email, favorite, tags, tagList, reprompt, dropped, silent);
    }

    /** The same mapping with the columns of the format it does not import ({@link #dropped}, {@link #silent}). */
    ColumnMapping withDropped(Map<String, String> dropped, Set<String> silent) {
        return new ColumnMapping(format, site, url, username, password, notes, totp, type, archived, multipleUrls,
                fields, email, favorite, tags, tagList, reprompt, dropped, silent);
    }

    /** Whether the mapping reads column {@code index}. */
    boolean uses(int index) {
        return index >= 0 && (index == site || index == url || index == username || index == password
                || index == notes || index == totp || index == type || index == archived || index == fields
                || index == email || index == favorite || index == tags || index == reprompt);
    }
}
