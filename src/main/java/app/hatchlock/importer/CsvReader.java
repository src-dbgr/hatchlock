package app.hatchlock.importer;

import app.hatchlock.crypto.Utf8;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * RFC 4180 CSV parser for UTF-8 input (with or without byte order mark) that never
 * creates a {@link String} from a field.
 * <p>
 * Supported: quoted fields containing delimiters, line breaks and doubled quotes; CRLF, LF
 * (and lone CR) line endings; empty fields; a trailing line break or none. Blank lines
 * are skipped. As a tolerance, a quote inside an unquoted field is kept literally. The
 * delimiter is a comma, or a semicolon if the header line has more semicolons than commas
 * (spreadsheets saved in locales with a decimal comma).
 * <p>
 * Malformed input (an unterminated quoted field, a character other than the delimiter or a
 * line break after a closing quote, invalid UTF-8) and inputs over the limits (size, rows,
 * {@value #MAX_FIELDS} fields per row, field and row length) raise an
 * {@link IllegalArgumentException} naming the line. The message never contains field
 * contents, and nothing is returned in that case: rows parsed so far are wiped.
 * <p>
 * The input array is not modified. The decoded text and the field buffer are wiped
 * before {@link #read(byte[])} returns; the rows themselves are wiped by {@link #close()}.
 */
public final class CsvReader implements AutoCloseable {

    public static final int MAX_INPUT_BYTES = 5 * 1024 * 1024;
    public static final int MAX_ROWS = 50_000;
    public static final int MAX_FIELD_CHARS = 64 * 1024;
    /** Fields per row; no supported export has more than about a dozen columns. */
    public static final int MAX_FIELDS = 64;
    /** Characters of one record (all its fields), which may span several physical lines. */
    public static final int MAX_RECORD_CHARS = 128 * 1024;

    private final List<CsvRow> rows;
    private final char delimiter;

    private CsvReader(List<CsvRow> rows, char delimiter) {
        this.rows = rows;
        this.delimiter = delimiter;
    }

    /** Parses the whole input; the caller keeps ownership of (and wipes) {@code utf8}. */
    public static CsvReader read(byte[] utf8) {
        Objects.requireNonNull(utf8, "csv");
        if (utf8.length > MAX_INPUT_BYTES) {
            throw BitwardenJson.fileTooLarge(MAX_INPUT_BYTES / (1024 * 1024));
        }
        int offset = hasBom(utf8) ? 3 : 0;
        char[] text;
        try {
            text = Utf8.decode(utf8, offset, utf8.length - offset);
        } catch (Utf8.InvalidUtf8Exception e) {
            int line = lineAt(utf8, offset + e.offset());
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.CSV_INVALID, "CSV file is not valid UTF-8 (line " + line + ")",
                    java.util.Map.of("problem", "utf8", "line", line));
        }
        try {
            char delimiter = delimiterOf(text);
            return new CsvReader(new Parser(text, text.length, delimiter).parse(), delimiter);
        } finally {
            Arrays.fill(text, '\0');
        }
    }

    /** The delimiter of the file: a comma or a semicolon. */
    public char delimiter() {
        return delimiter;
    }

    /** All records in file order, including the header. Fields are shared, not copied. */
    public List<CsvRow> rows() {
        return Collections.unmodifiableList(rows);
    }

    /** Overwrites every field of every row. */
    @Override
    public void close() {
        rows.forEach(CsvRow::wipe);
    }

    private static boolean hasBom(byte[] bytes) {
        return bytes.length >= 3 && (bytes[0] & 0xFF) == 0xEF && (bytes[1] & 0xFF) == 0xBB && (bytes[2] & 0xFF) == 0xBF;
    }

    /** Line breaks are ASCII, so counting them in the bytes gives the line of a byte offset. */
    private static int lineAt(byte[] utf8, int end) {
        int line = 1;
        for (int i = 0; i < end; i++) {
            if (utf8[i] == '\n') {
                line++;
            }
        }
        return line;
    }

    /**
     * The delimiter, taken from the header line: a semicolon if it has more semicolons than
     * commas outside quotes (spreadsheets in locales with a decimal comma), else a comma.
     */
    static char delimiterOf(char[] text) {
        int commas = 0;
        int semicolons = 0;
        boolean quoted = false;
        for (char c : text) {
            if (c == '"') {
                quoted = !quoted;
            } else if (!quoted && (c == '\n' || c == '\r')) {
                break;
            } else if (!quoted && c == ',') {
                commas++;
            } else if (!quoted && c == ';') {
                semicolons++;
            }
        }
        return semicolons > commas ? ';' : ',';
    }

    private enum State { FIELD_START, UNQUOTED, QUOTED, AFTER_QUOTE }

    /** Single-pass state machine over the decoded text. */
    private static final class Parser {

        private final char[] text;
        private final int length;
        private final char delimiter;
        private int recordChars = 0;
        // fixed size: the field limit means it never grows, so no stale copies are left behind
        private final char[] field = new char[MAX_FIELD_CHARS];
        private int fieldLength = 0;
        private boolean fieldQuoted = false;
        private final List<char[]> fields = new ArrayList<>();
        private final List<CsvRow> rows = new ArrayList<>();
        private State state = State.FIELD_START;
        private int line = 1;
        private int recordLine = 1;
        private int quoteLine = 1;

        Parser(char[] text, int length, char delimiter) {
            this.text = text;
            this.length = length;
            this.delimiter = delimiter;
        }

        List<CsvRow> parse() {
            try {
                run();
                return rows;
            } catch (RuntimeException e) {
                rows.forEach(CsvRow::wipe);
                throw e;
            } finally {
                Arrays.fill(field, '\0');
                fields.forEach(f -> Arrays.fill(f, '\0'));
            }
        }

        private void run() {
            int i = 0;
            while (i < length) {
                char c = text[i];
                switch (state) {
                    case FIELD_START, UNQUOTED -> {
                        if (c == '"' && state == State.FIELD_START) {
                            state = State.QUOTED;
                            fieldQuoted = true;
                            quoteLine = line;
                            i++;
                        } else if (c == delimiter) {
                            endField();
                            i++;
                        } else if (c == '\n' || c == '\r') {
                            i = endRecord(i);
                        } else {
                            append(c);
                            state = State.UNQUOTED;
                            i++;
                        }
                    }
                    case QUOTED -> {
                        if (c == '"' && i + 1 < length && text[i + 1] == '"') {
                            append('"');
                            i += 2;
                        } else if (c == '"') {
                            state = State.AFTER_QUOTE;
                            i++;
                        } else {
                            append(c);
                            if (c == '\n' || (c == '\r' && !(i + 1 < length && text[i + 1] == '\n'))) {
                                line++;
                            }
                            i++;
                        }
                    }
                    case AFTER_QUOTE -> {
                        if (c == delimiter) {
                            endField();
                            i++;
                        } else if (c == '\n' || c == '\r') {
                            i = endRecord(i);
                        } else {
                            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.CSV_INVALID,
                                    "Malformed CSV on line " + line + ": unexpected character after a closing quote",
                                    java.util.Map.of("problem", "afterQuote", "line", line));
                        }
                    }
                }
            }
            if (state == State.QUOTED) {
                throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.CSV_INVALID,
                        "Malformed CSV: quoted field starting on line " + quoteLine + " is not terminated",
                        java.util.Map.of("problem", "openQuote", "line", quoteLine));
            }
            finishRecord(); // last line without line break
        }

        private void append(char c) {
            if (fieldLength == MAX_FIELD_CHARS) {
                throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.CSV_INVALID,
                        "Field on line " + line + " is longer than " + MAX_FIELD_CHARS + " characters",
                        java.util.Map.of("problem", "longField", "line", line, "max", MAX_FIELD_CHARS));
            }
            if (recordChars == MAX_RECORD_CHARS) {
                throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.CSV_INVALID,
                        "Row starting on line " + recordLine + " is longer than " + MAX_RECORD_CHARS + " characters",
                        java.util.Map.of("problem", "longRow", "line", recordLine, "max", MAX_RECORD_CHARS));
            }
            field[fieldLength++] = c;
            recordChars++;
        }

        private void endField() {
            if (fields.size() == MAX_FIELDS) {
                throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.CSV_INVALID,
                        "Row starting on line " + recordLine + " has more than " + MAX_FIELDS + " fields",
                        java.util.Map.of("problem", "manyFields", "line", recordLine, "max", MAX_FIELDS));
            }
            fields.add(Arrays.copyOf(field, fieldLength));
            Arrays.fill(field, 0, fieldLength, '\0');
            fieldLength = 0;
            fieldQuoted = false;
            state = State.FIELD_START;
        }

        /** Ends the record at the line break at {@code i}; returns the index after the break. */
        private int endRecord(int i) {
            finishRecord();
            int next = text[i] == '\r' && i + 1 < length && text[i + 1] == '\n' ? i + 2 : i + 1;
            line++;
            recordLine = line;
            return next;
        }

        private void finishRecord() {
            boolean blankLine = fields.isEmpty() && fieldLength == 0 && !fieldQuoted;
            if (blankLine) {
                state = State.FIELD_START;
                return;
            }
            endField();
            if (rows.size() >= MAX_ROWS) {
                throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.CSV_INVALID,
                        "CSV file has more than " + MAX_ROWS + " rows (line " + recordLine + ")",
                        java.util.Map.of("problem", "manyRows", "line", recordLine, "max", MAX_ROWS));
            }
            rows.add(new CsvRow(recordLine, fields.toArray(char[][]::new)));
            fields.clear(); // the arrays now belong to the row
            recordChars = 0;
        }
    }
}
