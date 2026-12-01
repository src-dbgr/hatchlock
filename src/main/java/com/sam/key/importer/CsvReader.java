package com.sam.key.importer;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CoderResult;
import java.nio.charset.CodingErrorAction;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * RFC 4180 CSV parser for UTF-8 input (with or without byte order mark) that never
 * creates a {@link String} from a field.
 * <p>
 * Supported: quoted fields containing commas, line breaks and doubled quotes; CRLF, LF
 * (and lone CR) line endings; empty fields; a trailing line break or none. Blank lines
 * are skipped. As a tolerance, a quote inside an unquoted field is kept literally.
 * <p>
 * Malformed input (an unterminated quoted field, a character other than a comma or
 * line break after a closing quote, invalid UTF-8) and inputs over the limits raise an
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

    private final List<CsvRow> rows;

    private CsvReader(List<CsvRow> rows) {
        this.rows = rows;
    }

    /** Parses the whole input; the caller keeps ownership of (and wipes) {@code utf8}. */
    public static CsvReader read(byte[] utf8) {
        Objects.requireNonNull(utf8, "csv");
        if (utf8.length > MAX_INPUT_BYTES) {
            throw new IllegalArgumentException("CSV file is larger than " + MAX_INPUT_BYTES / (1024 * 1024) + " MiB");
        }
        int offset = hasBom(utf8) ? 3 : 0;
        char[] text = new char[utf8.length - offset]; // UTF-8 never yields more chars than bytes
        try {
            int length = decodeUtf8(utf8, offset, text);
            return new CsvReader(new Parser(text, length).parse());
        } finally {
            Arrays.fill(text, '\0');
        }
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

    private static int decodeUtf8(byte[] in, int offset, char[] out) {
        CharsetDecoder decoder = UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);
        CharBuffer chars = CharBuffer.wrap(out);
        CoderResult result = decoder.decode(ByteBuffer.wrap(in, offset, in.length - offset), chars, true);
        if (result.isError()) {
            throw new IllegalArgumentException("CSV file is not valid UTF-8 (line " + lineAt(out, chars.position()) + ")");
        }
        decoder.flush(chars);
        return chars.position();
    }

    private static int lineAt(char[] text, int end) {
        int line = 1;
        for (int i = 0; i < end; i++) {
            if (text[i] == '\n') {
                line++;
            }
        }
        return line;
    }

    private enum State { FIELD_START, UNQUOTED, QUOTED, AFTER_QUOTE }

    /** Single-pass state machine over the decoded text. */
    private static final class Parser {

        private final char[] text;
        private final int length;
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

        Parser(char[] text, int length) {
            this.text = text;
            this.length = length;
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
                        } else if (c == ',') {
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
                        if (c == ',') {
                            endField();
                            i++;
                        } else if (c == '\n' || c == '\r') {
                            i = endRecord(i);
                        } else {
                            throw new IllegalArgumentException(
                                    "Malformed CSV on line " + line + ": unexpected character after a closing quote");
                        }
                    }
                }
            }
            if (state == State.QUOTED) {
                throw new IllegalArgumentException(
                        "Malformed CSV: quoted field starting on line " + quoteLine + " is not terminated");
            }
            finishRecord(); // last line without line break
        }

        private void append(char c) {
            if (fieldLength == MAX_FIELD_CHARS) {
                throw new IllegalArgumentException(
                        "Field on line " + line + " is longer than " + MAX_FIELD_CHARS + " characters");
            }
            field[fieldLength++] = c;
        }

        private void endField() {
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
                throw new IllegalArgumentException(
                        "CSV file has more than " + MAX_ROWS + " rows (line " + recordLine + ")");
            }
            rows.add(new CsvRow(recordLine, fields.toArray(char[][]::new)));
            fields.clear(); // the arrays now belong to the row
        }
    }
}
