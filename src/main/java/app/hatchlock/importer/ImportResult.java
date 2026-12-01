package app.hatchlock.importer;

import java.util.List;

/**
 * Outcome of parsing an export. Use with try-with-resources: {@link #close()} wipes the
 * passwords of all logins.
 *
 * @param format   detected format, e.g. {@code "Bitwarden"} or {@code "Generic CSV"}
 * @param logins   importable logins in file order
 * @param warnings human-readable notes with line numbers (skipped rows, truncated
 *                 fields); they never contain field values
 * @param skipped  number of data rows that were not imported
 */
public record ImportResult(String format, List<ImportedLogin> logins, List<String> warnings, int skipped)
        implements AutoCloseable {

    public ImportResult {
        logins = List.copyOf(logins);
        warnings = List.copyOf(warnings);
    }

    @Override
    public void close() {
        logins.forEach(ImportedLogin::close);
    }
}
