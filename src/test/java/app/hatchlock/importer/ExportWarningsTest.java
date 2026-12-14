package app.hatchlock.importer;

import app.hatchlock.message.Code;
import app.hatchlock.message.Notice;
import app.hatchlock.vault.Entry;
import app.hatchlock.vault.EntryDraft;
import app.hatchlock.vault.EntryExport;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.IntStream;

import static org.junit.jupiter.api.Assertions.*;

/** One warning per entry for fields of later kinds, and the bound of the warnings an export response carries. */
class ExportWarningsTest {

    private static List<Notice> titlesTooLong(int n) {
        return IntStream.range(0, n).mapToObj(i -> Notice.of(Code.EXPORT_TITLE_TOO_LONG, "t" + i
                + ": the title is longer than Bitwarden imports", Map.of("title", "t" + i))).toList();
    }

    @Test
    void atMostTwentyWarningsAreSentThenOneWithTheNumberOfTheOthers() {
        assertEquals(titlesTooLong(20), ExportWarnings.capped(titlesTooLong(20)), "up to the bound: all of them");

        List<Notice> sent = ExportWarnings.capped(titlesTooLong(520));
        assertEquals(ExportWarnings.MAX_SENT + 1, sent.size());
        assertEquals(titlesTooLong(20), sent.subList(0, 20), "the first ones, in order");
        Notice summary = sent.getLast();
        assertEquals(Code.EXPORT_MORE_WARNINGS, summary.code());
        assertEquals(Map.of("count", 500, "total", 520), summary.data());
        assertEquals("500 more warnings (520 in all); the command line export (hatch export) shows them all.",
                summary.message());

        assertEquals("1 more warning (21 in all); the command line export (hatch export) shows them all.",
                ExportWarnings.capped(titlesTooLong(21)).getLast().message());
    }

    @Test
    void anEntryWithManyFieldsOfLaterKindsGetsOneShortWarning() {
        Entry entry = new Entry(UUID.randomUUID(), new EntryDraft("Later", "", "", ""), null, List.of(), Instant.now(),
                Instant.now());
        List<String> labels = IntStream.range(0, 50).mapToObj(i -> "A rather long field label number " + i).toList();
        List<Notice> warnings = new ArrayList<>();
        try (EntryExport export = new EntryExport("recipe", false, List.of(), List.of(), labels)) {
            ExportWarnings.newerFields(entry, export, warnings);
        }
        assertEquals(1, warnings.size());
        Notice warning = warnings.getFirst();
        assertEquals(Code.EXPORT_FIELD_OF_NEWER_VERSION, warning.code());
        assertEquals(50, warning.data().get("count"));
        String shown = (String) warning.data().get("labels");
        assertTrue(shown.startsWith("\"A rather long field label number 0\", ") && shown.endsWith("…"), shown);
        assertTrue(shown.length() <= ExportWarnings.MAX_LABELS + 1, shown);
        assertTrue(warning.message().length() < 400, warning.message());

        List<Notice> none = new ArrayList<>();
        try (EntryExport export = new EntryExport("note", false, List.of(), List.of())) {
            ExportWarnings.newerFields(entry, export, none);
        }
        assertEquals(List.of(), none, "no warning for an entry without such fields");
    }
}
