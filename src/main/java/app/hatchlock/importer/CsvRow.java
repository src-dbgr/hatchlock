package app.hatchlock.importer;

import java.util.Arrays;

/**
 * One record of a CSV file. Fields are owned {@code char[]} arrays (never {@link String}),
 * because a row of a password export contains a password; {@link #wipe()} overwrites them.
 */
public final class CsvRow {

    private static final char[] EMPTY = new char[0];

    private final int line;
    private final char[][] fields;

    CsvRow(int line, char[][] fields) {
        this.line = line;
        this.fields = fields;
    }

    /** Physical line (1-based) on which the record starts. */
    public int line() {
        return line;
    }

    public int size() {
        return fields.length;
    }

    /**
     * Direct access to a field, without a copy; callers must not keep a reference.
     * A missing field (row shorter than the header) is returned as an empty array.
     */
    public char[] field(int index) {
        return index >= 0 && index < fields.length ? fields[index] : EMPTY;
    }

    void wipe() {
        for (char[] field : fields) {
            Arrays.fill(field, '\0');
        }
    }

    /** Never prints field contents. */
    @Override
    public String toString() {
        return "CsvRow[line=" + line + ", fields=" + fields.length + "]";
    }
}
