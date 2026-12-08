package app.hatchlock.importer;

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
 *                     token ({@link CsvExport#TOKEN_FIELD}) is read from it
 * @param email        an email next to the username (Proton Pass): the username if that is empty,
 *                     otherwise added to the notes
 */
record ColumnMapping(String format, int site, int url, int username, int password, int notes,
                     int totp, int type, int archived, boolean multipleUrls, int fields, int email) {

    ColumnMapping(String format, int site, int url, int username, int password, int notes,
                  int totp, int type, int archived, boolean multipleUrls, int fields) {
        this(format, site, url, username, password, notes, totp, type, archived, multipleUrls, fields, -1);
    }

    ColumnMapping(String format, int site, int url, int username, int password, int notes,
                  int totp, int type, int archived, boolean multipleUrls) {
        this(format, site, url, username, password, notes, totp, type, archived, multipleUrls, -1, -1);
    }
}
