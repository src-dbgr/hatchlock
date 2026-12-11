package app.hatchlock.message;

import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.*;

/**
 * docs/API.md documents exactly the codes the server sends ({@link Code}); the web app's test checks it has a
 * text for each of them (web/src/api/serverMessages.test.ts), so the server, the contract and the app agree.
 */
class CodeTest {

    private static final Pattern ROW = Pattern.compile("^\\| `([A-Z][A-Z0-9_]+)` \\|", Pattern.MULTILINE);

    static Set<String> documented() throws Exception {
        String api = Files.readString(Path.of("docs/API.md"));
        int from = api.indexOf("\n## Message codes\n");
        int to = api.indexOf("\n## ", from + 1);
        assertTrue(from >= 0 && to > from, "docs/API.md has a section \"Message codes\"");
        Set<String> codes = new TreeSet<>();
        Matcher matcher = ROW.matcher(api.substring(from, to));
        while (matcher.find()) {
            assertTrue(codes.add(matcher.group(1)), "documented once: " + matcher.group(1));
        }
        return codes;
    }

    @Test
    void everyCodeIsDocumentedAndEveryDocumentedCodeExists() throws Exception {
        Set<String> sent = new TreeSet<>(Arrays.stream(Code.values()).map(Code::name).toList());
        assertEquals(sent, documented());
    }

    @Test
    void theDataOfAMessageIsCopied() {
        java.util.Map<String, Object> data = new java.util.HashMap<>();
        data.put("line", 7);
        InvalidInputException e = new InvalidInputException(Code.CSV_EMPTY, "x", data);
        data.put("line", 8);
        assertEquals(7, e.data().get("line"));
        assertEquals("x", e.getMessage(), "the English message for the command line");
        Notice notice = Notice.of(Code.ROW_NO_PASSWORD, "Line 7: skipped, no password", java.util.Map.of("line", 7));
        assertEquals("Line 7: skipped, no password", notice.toString());
        assertEquals(java.util.Map.of("line", 7, "reason", "ROW_NO_PASSWORD"), Coded.nested(notice));
    }
}
