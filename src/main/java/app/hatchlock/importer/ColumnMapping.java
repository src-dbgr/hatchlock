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
 * @param totp         one-time password secret; never imported, only reported
 * @param type         item type (Bitwarden); rows whose type is not {@code login} are skipped
 * @param archived     archived flag (1Password); archived items are skipped
 * @param multipleUrls whether the URL column may hold several comma-separated URLs (Bitwarden)
 */
record ColumnMapping(String format, int site, int url, int username, int password, int notes,
                     int totp, int type, int archived, boolean multipleUrls) {
}
