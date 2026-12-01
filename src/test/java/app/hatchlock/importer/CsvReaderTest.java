package app.hatchlock.importer;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

class CsvReaderTest {

    private static List<List<String>> parse(String csv) {
        return parse(csv.getBytes(UTF_8));
    }

    private static List<List<String>> parse(byte[] csv) {
        try (CsvReader reader = CsvReader.read(csv)) {
            List<List<String>> result = new ArrayList<>();
            for (CsvRow row : reader.rows()) {
                List<String> fields = new ArrayList<>();
                for (int i = 0; i < row.size(); i++) {
                    fields.add(new String(row.field(i)));
                }
                result.add(fields);
            }
            return result;
        }
    }

    private static IllegalArgumentException fails(String csv) {
        return assertThrows(IllegalArgumentException.class, () -> CsvReader.read(csv.getBytes(UTF_8)));
    }

    @Test
    void simpleRowsWithLfAndCrLf() {
        assertEquals(List.of(List.of("a", "b"), List.of("c", "d"), List.of("e", "f")),
                parse("a,b\nc,d\r\ne,f\n"));
    }

    @Test
    void finalLineWithoutLineBreak() {
        assertEquals(List.of(List.of("a", "b"), List.of("c", "d")), parse("a,b\r\nc,d"));
    }

    @Test
    void quotedFieldsWithCommasQuotesAndLineBreaks() {
        assertEquals(List.of(List.of("x, y", "say \"hi\"", "line1\nline2", "crlf\r\ninside")),
                parse("\"x, y\",\"say \"\"hi\"\"\",\"line1\nline2\",\"crlf\r\ninside\"\r\n"));
    }

    @Test
    void emptyFields() {
        assertEquals(List.of(List.of("", "", ""), List.of("a", "", "")), parse(",,\na,\"\",\n"));
    }

    @Test
    void blankLinesAreSkippedButQuotedEmptyFieldIsARow() {
        assertEquals(List.of(List.of("a"), List.of(""), List.of("b")), parse("a\n\n\"\"\r\n\r\nb\n\n"));
    }

    @Test
    void byteOrderMarkIsRemoved() {
        byte[] bom = {(byte) 0xEF, (byte) 0xBB, (byte) 0xBF};
        byte[] body = "name,url\nä€😀,x".getBytes(UTF_8);
        byte[] csv = new byte[bom.length + body.length];
        System.arraycopy(bom, 0, csv, 0, 3);
        System.arraycopy(body, 0, csv, 3, body.length);
        assertEquals(List.of(List.of("name", "url"), List.of("ä€😀", "x")), parse(csv));
    }

    @Test
    void emptyInputHasNoRows() {
        assertEquals(List.of(), parse(""));
        assertEquals(List.of(), parse("\n\r\n"));
    }

    @Test
    void lineNumbersCountLineBreaksInsideQuotes() {
        try (CsvReader reader = CsvReader.read("h\n\"a\nb\"\r\nc\n\nd".getBytes(UTF_8))) {
            assertEquals(List.of(1, 2, 4, 6), reader.rows().stream().map(CsvRow::line).toList());
        }
    }

    @Test
    void unterminatedQuoteNamesItsLine() {
        IllegalArgumentException e = fails("a,b\nc,\"open\nstill open");
        assertTrue(e.getMessage().contains("line 2"), e.getMessage());
    }

    @Test
    void garbageAfterClosingQuoteNamesItsLine() {
        IllegalArgumentException e = fails("a,b\n\"x\"y,z\n");
        assertTrue(e.getMessage().contains("line 2"), e.getMessage());
    }

    @Test
    void invalidUtf8IsRejected() {
        byte[] csv = {'a', '\n', 'b', (byte) 0xC3, '\n'};
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> CsvReader.read(csv));
        assertTrue(e.getMessage().contains("UTF-8") && e.getMessage().contains("line 2"), e.getMessage());
    }

    @Test
    void inputSizeLimit() {
        byte[] csv = new byte[CsvReader.MAX_INPUT_BYTES + 1];
        Arrays.fill(csv, (byte) 'a');
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> CsvReader.read(csv));
        assertTrue(e.getMessage().contains("5 MiB"), e.getMessage());
    }

    @Test
    void rowLimit() {
        assertEquals(CsvReader.MAX_ROWS, parse("x\n".repeat(CsvReader.MAX_ROWS)).size());
        IllegalArgumentException e = fails("x\n".repeat(CsvReader.MAX_ROWS + 1));
        assertTrue(e.getMessage().contains("50000 rows"), e.getMessage());
    }

    @Test
    void fieldLimit() {
        assertEquals(CsvReader.MAX_FIELD_CHARS, parse("a".repeat(CsvReader.MAX_FIELD_CHARS)).getFirst().getFirst().length());
        IllegalArgumentException e = fails("h\n\"" + "a".repeat(CsvReader.MAX_FIELD_CHARS + 1) + "\"");
        assertTrue(e.getMessage().contains("line 2") && e.getMessage().contains("65536"), e.getMessage());
    }

    @Test
    void fieldsPerRowLimit() {
        String ok = ",".repeat(CsvReader.MAX_FIELDS - 1);
        assertEquals(CsvReader.MAX_FIELDS, parse("h\n" + ok).get(1).size());
        IllegalArgumentException e = fails("h\nx\n" + ok + ",");
        assertTrue(e.getMessage().contains("line 3") && e.getMessage().contains("64 fields"), e.getMessage());
    }

    @Test
    void rowLengthLimitNamesTheLineWhereTheRowStarts() {
        String field = "a".repeat(CsvReader.MAX_FIELD_CHARS - 1);
        IllegalArgumentException e = fails("h\n\"" + field + "\",\"" + field + "\",\"x\nsecret-value\"");
        assertTrue(e.getMessage().contains("line 2") && e.getMessage().contains(String.valueOf(CsvReader.MAX_RECORD_CHARS)),
                e.getMessage());
        assertFalse(e.getMessage().contains("secret"));
    }

    @Test
    void semicolonDelimiterIsDetectedFromTheHeader() {
        assertEquals(List.of(List.of("name", "url", "password"), List.of("a;b", "x,y", "p")),
                parse("name;url;password\n\"a;b\";x,y;p\n"));
        assertEquals(List.of(List.of("name", "url", "note;x")), parse("name,url,note;x"),
                "more commas than semicolons outside quotes: comma");
        assertEquals(List.of(List.of("a,b;c", "d")), parse("\"a,b;c\";d"), "quoted delimiters do not count");
    }

    @Test
    void invalidUtf8NamesTheLineOfTheBadByte() {
        byte[] csv = {'a', '\n', 'b', '\n', 'c', (byte) 0xC3, '\n'};
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> CsvReader.read(csv));
        assertTrue(e.getMessage().contains("line 3"), e.getMessage());
    }

    @Test
    void closeZeroesAllFields() {
        CsvReader reader = CsvReader.read("user,secret\n\"p,w\",x\n".getBytes(UTF_8));
        List<char[]> fields = new ArrayList<>();
        for (CsvRow row : reader.rows()) {
            for (int i = 0; i < row.size(); i++) {
                fields.add(row.field(i));
            }
        }
        reader.close();
        for (char[] field : fields) {
            assertTrue(field.length > 0);
            for (char c : field) {
                assertEquals('\0', c);
            }
        }
    }

    @Test
    void inputIsNotModified() {
        byte[] csv = "a,\"b\"\n".getBytes(UTF_8);
        byte[] copy = csv.clone();
        parse(csv);
        assertArrayEquals(copy, csv);
    }

    @Test
    void rowToStringHidesFields() {
        try (CsvReader reader = CsvReader.read("hunter2\n".getBytes(UTF_8))) {
            assertFalse(reader.rows().getFirst().toString().contains("hunter2"));
        }
    }
}
