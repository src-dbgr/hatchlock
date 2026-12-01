package com.sam.key.importer;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * Entry point: turns a password-manager CSV export (Bitwarden, 1Password, Chrome/Edge/Brave,
 * Firefox or a generic spreadsheet) into {@link ImportedLogin}s without ever creating a
 * {@link String} from a password.
 * <pre>{@code
 * try (ImportResult result = CsvImport.parse(bytes)) {
 *     ...
 * } finally {
 *     Arrays.fill(bytes, (byte) 0);
 * }
 * }</pre>
 */
public final class CsvImport {

    private CsvImport() {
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
            ColumnMapping columns = FormatDetector.detect(HeaderColumns.of(rows.getFirst()));
            List<String> warnings = new ArrayList<>();
            List<ImportedLogin> logins = new ArrayList<>();
            LoginMapper mapper = new LoginMapper(columns, warnings);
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
                return new ImportResult(columns.format(), logins, warnings, skipped);
            } catch (RuntimeException e) {
                logins.forEach(ImportedLogin::close);
                throw e;
            }
        }
    }
}
