package app.hatchlock.importer;

import app.hatchlock.message.Notice;

import java.util.List;

/**
 * What a CSV import did ({@link ImportPlan#importInto}). Contains no password.
 *
 * @param imported          entries created
 * @param duplicatesSkipped logins not imported because the vault already had the account
 * @param skipped           rows of the file that are not logins, have no password or are archived
 * @param warnings          per-line notes; never containing a value
 * @param generated         of the entries created, those restored as generated entries from the
 *                          token in a Hatchlock export (see {@link CsvExport}); the others have
 *                          saved passwords
 */
public record ImportReport(int imported, int duplicatesSkipped, int skipped, List<Notice> warnings, int generated) {

    public ImportReport {
        warnings = List.copyOf(warnings);
    }

    public ImportReport(int imported, int duplicatesSkipped, int skipped, List<Notice> warnings) {
        this(imported, duplicatesSkipped, skipped, warnings, 0);
    }
}
