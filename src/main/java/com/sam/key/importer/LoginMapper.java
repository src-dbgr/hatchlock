package com.sam.key.importer;

import com.sam.key.vault.EntryDraft;

import java.util.Arrays;
import java.util.List;
import java.util.Optional;

/**
 * Turns data rows into {@link ImportedLogin}s according to a {@link ColumnMapping}.
 * Problems are added to the warning list with the line number, never with a value.
 */
final class LoginMapper {

    static final String NO_NAME = "(no name)";

    private final ColumnMapping columns;
    private final List<String> warnings;

    LoginMapper(ColumnMapping columns, List<String> warnings) {
        this.columns = columns;
        this.warnings = warnings;
    }

    /** The login, or empty if the row is skipped (a warning has then been recorded). */
    Optional<ImportedLogin> map(CsvRow row) {
        int line = row.line();
        if (columns.type() >= 0 && !"login".equalsIgnoreCase(text(row, columns.type()))) {
            warnings.add("Line " + line + ": skipped, not a login item");
            return Optional.empty();
        }
        char[] password = row.field(columns.password());
        if (password.length == 0) {
            warnings.add("Line " + line + ": skipped, no password");
            return Optional.empty();
        }
        String url = text(row, columns.url());
        if (columns.multipleUrls()) {
            url = firstUrl(url);
        }
        String site = text(row, columns.site());
        if (site.isEmpty()) {
            site = Hosts.siteOf(url);
        }
        if (site.isEmpty()) {
            site = NO_NAME;
        }
        if (!text(row, columns.totp()).isEmpty()) {
            warnings.add("Line " + line + ": one-time password secret not imported");
        }
        return Optional.of(new ImportedLogin(
                limit(site, EntryDraft.MAX_SITE_LENGTH, "site", line),
                limit(url, EntryDraft.MAX_URL_LENGTH, "URL", line),
                limit(text(row, columns.username()), EntryDraft.MAX_USERNAME_LENGTH, "username", line),
                limit(text(row, columns.notes()), EntryDraft.MAX_NOTES_LENGTH, "notes", line),
                Arrays.copyOf(password, password.length)));
    }

    /** Metadata only (never the password column): trimmed String, "" for an absent column. */
    private static String text(CsvRow row, int column) {
        return column < 0 ? "" : new String(row.field(column)).strip();
    }

    private static String firstUrl(String urls) {
        int comma = urls.indexOf(',');
        return comma < 0 ? urls : urls.substring(0, comma).strip();
    }

    private String limit(String value, int max, String label, int line) {
        if (value.length() <= max) {
            return value;
        }
        int end = Character.isHighSurrogate(value.charAt(max - 1)) ? max - 1 : max;
        warnings.add("Line " + line + ": " + label + " truncated to " + max + " characters");
        return value.substring(0, end).strip();
    }
}
