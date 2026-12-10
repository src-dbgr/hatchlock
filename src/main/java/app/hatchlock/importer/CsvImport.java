package app.hatchlock.importer;

import app.hatchlock.vault.DuplicateMode;
import app.hatchlock.vault.Entry;
import app.hatchlock.vault.VaultService;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Entry point: turns a password-manager CSV export (Bitwarden, 1Password, Apple Passwords/Safari,
 * Proton Pass, Chrome/Edge/Brave, Firefox or a generic spreadsheet, comma or semicolon separated) into {@link ImportedLogin}s
 * without ever creating a {@link String} from a password, and imports them.
 * <p>
 * The whole flow, shared by the web API and the command line:
 * <pre>{@code
 * try (ImportPlan plan = CsvImport.plan(bytes, vault.entries(), mode)) {   // parse + duplicates
 *     show(plan);                                                         // preview, no passwords
 *     ImportReport report = plan.importInto(vault);                       // one transaction
 * } finally {
 *     Arrays.fill(bytes, (byte) 0);
 * }
 * }</pre>
 * or, without a preview, {@link #importInto(VaultService, byte[], DuplicateMode)}.
 * <p>
 * Every login of a plan fits into the vault: over-long fields are truncated with a warning
 * (see {@link LoginMapper}), so an import never fails after an innocent preview because of a
 * field.
 */
public final class CsvImport {

    private CsvImport() {
    }

    /**
     * Parses an export and compares it with the vault's entries.
     *
     * @param csv      UTF-8 bytes, optionally with byte order mark; not modified, the caller wipes it
     * @param existing the entries in the vault, for the duplicate check
     * @return the plan; the caller closes it
     * @throws IllegalArgumentException for malformed CSV, an unknown header or exceeded limits
     *                                  (with the line, never with a value)
     */
    public static ImportPlan plan(byte[] csv, List<Entry> existing, DuplicateMode mode) {
        ImportResult result = parse(csv);
        try {
            return ImportPlan.of(result, existing, mode);
        } catch (RuntimeException | Error e) {
            result.close();
            throw e;
        }
    }

    /**
     * Parses an export and imports it in one transaction: {@link #plan} plus
     * {@link ImportPlan#importInto}. Every password is wiped afterwards.
     *
     * @param csv not modified; the caller wipes it
     */
    public static ImportReport importInto(VaultService vault, byte[] csv, DuplicateMode mode) {
        try (ImportPlan plan = plan(csv, vault.entries(), mode)) {
            return plan.importInto(vault);
        }
    }

    /**
     * Parses a whole export. The first line must be the header.
     *
     * @param csv UTF-8 bytes, optionally with byte order mark; not modified, the caller wipes it
     * @throws IllegalArgumentException for malformed CSV, an unknown header or exceeded
     *                                  limits; nothing is returned and nothing is left unwiped
     */
    public static ImportResult parse(byte[] csv) {
        try (CsvReader reader = CsvReader.read(csv)) {
            List<CsvRow> rows = reader.rows();
            if (rows.isEmpty()) {
                throw new IllegalArgumentException("CSV file is empty");
            }
            HeaderColumns header = HeaderColumns.of(rows.getFirst());
            ColumnMapping columns = FormatDetector.detect(header, reader.delimiter());
            List<String> warnings = new ArrayList<>();
            List<ImportedLogin> logins = new ArrayList<>();
            String customFields = columns.fields() < 0 ? "Custom fields"
                    : "Custom fields (column " + HeaderColumns.shown(rows.getFirst(), columns.fields()) + ")";
            LoginMapper mapper = new LoginMapper(columns, rows.getFirst().size(), warnings,
                    dropped(columns, header, rows.getFirst()), customFields);
            int skipped = 0;
            try {
                for (CsvRow row : rows.subList(1, rows.size())) {
                    Optional<ImportedLogin> login = mapper.map(row);
                    if (login.isPresent()) {
                        logins.add(login.get());
                    } else {
                        skipped++;
                    }
                }
                return new ImportResult(columns.format(), logins, warnings, skipped, mapper.notImported());
            } catch (RuntimeException e) {
                logins.forEach(ImportedLogin::close);
                throw e;
            }
        }
    }

    /**
     * Per column of the header: how the summary of the preview names it if the import does not read it, else
     * null. A column the format knows gets its description and the header names of every column with that
     * description, e.g. {@code Creation and change times (columns createTime, modifyTime)}; any other column
     * its header, e.g. {@code Column "Folder"}. The format was recognised, so the first row is a header and
     * its cells are names, not values.
     */
    static String[] dropped(ColumnMapping columns, HeaderColumns header, CsvRow headerRow) {
        String[] dropped = new String[header.size()];
        Map<String, List<String>> described = new LinkedHashMap<>();
        for (int i = 0; i < dropped.length; i++) {
            String known = header.name(i);
            if (columns.uses(i) || known != null && columns.silent().contains(known)) {
                continue;
            }
            String description = known == null ? null : columns.dropped().get(known);
            if (description != null) {
                described.computeIfAbsent(description, d -> new ArrayList<>()).add(HeaderColumns.shown(headerRow, i));
            }
        }
        for (int i = 0; i < dropped.length; i++) {
            String known = header.name(i);
            if (columns.uses(i) || known != null && columns.silent().contains(known)) {
                continue;
            }
            String description = known == null ? null : columns.dropped().get(known);
            if (description != null) {
                List<String> names = described.get(description);
                dropped[i] = description + " (column" + (names.size() == 1 ? " " : "s ") + String.join(", ", names) + ")";
            } else if (headerRow.field(i).length == 0 || new String(headerRow.field(i)).isBlank()) {
                dropped[i] = "Column " + (i + 1) + " (no header)";
            } else {
                dropped[i] = "Column \"" + HeaderColumns.shown(headerRow, i) + "\"";
            }
        }
        return dropped;
    }
}
