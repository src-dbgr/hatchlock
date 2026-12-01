package app.hatchlock.importer;

import java.util.List;

/**
 * What a CSV import did ({@link ImportPlan#importInto}). Contains no password.
 *
 * @param imported          entries created
 * @param duplicatesSkipped logins not imported because the vault already had the account
 * @param skipped           rows of the file that are not logins, have no password or are archived
 * @param warnings          per-line notes; never containing a value
 */
public record ImportReport(int imported, int duplicatesSkipped, int skipped, List<String> warnings) {

    public ImportReport {
        warnings = List.copyOf(warnings);
    }
}
