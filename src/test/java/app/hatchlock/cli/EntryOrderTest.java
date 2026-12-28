package app.hatchlock.cli;

import app.hatchlock.vault.Entry;
import app.hatchlock.vault.EntryDraft;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/** The orders of {@code hatch list --sort}: names as people sort them, creation and last change. */
class EntryOrderTest {

    private static Entry entry(String site, String created, String updated) {
        return new Entry(UUID.randomUUID(), new EntryDraft(site, "", "", ""), null, List.of(), Instant.parse(created), Instant.parse(updated));
    }

    private static List<String> sorted(List<String> names, Locale locale) {
        List<String> copy = new ArrayList<>(names);
        copy.sort(EntryOrder.names(locale));
        return copy;
    }

    @Test
    void namesSortNumbersByValueUmlautsWithTheirLetterAndIgnoreCase() {
        List<String> names = List.of("Bank 10", "bank 2", "Zoo", "Ärzte", "Apotheke", "Bank 1", "Bank 02");
        for (Locale locale : List.of(Locale.GERMAN, Locale.forLanguageTag("de-CH"), Locale.ENGLISH)) {
            assertEquals(List.of("Apotheke", "Ärzte", "Bank 1", "bank 2", "Bank 02", "Bank 10", "Zoo"), sorted(names, locale), locale.toString());
        }
        assertTrue(EntryOrder.names(Locale.GERMAN).compare("Bank", "bank") != 0, "the spelling breaks a tie");
        assertTrue(EntryOrder.names(Locale.GERMAN).compare("Server 99999999999999999999", "Server 100000000000000000000") < 0,
                "numbers of any length");
    }

    @Test
    void ordersByNameCreationAndLastChange() {
        Entry a = entry("a", "2026-01-01T00:00:00Z", "2026-06-01T00:00:00Z");
        Entry b = entry("b", "2026-02-01T00:00:00Z", "2026-03-01T00:00:00Z");
        Entry c = entry("c", "2026-02-01T00:00:00Z", "2026-04-01T00:00:00Z");
        assertEquals(List.of("a", "b", "c"), order("name", a, b, c));
        assertEquals(List.of("c", "b", "a"), order("-name", a, b, c));
        assertEquals(List.of("a", "b", "c"), order("created", c, b, a), "a tie by name");
        assertEquals(List.of("b", "c", "a"), order("-created", a, b, c));
        assertEquals(List.of("b", "c", "a"), order("changed", a, b, c));
        assertEquals(List.of("a", "c", "b"), order("-changed", a, b, c));
        assertTrue(EntryOrder.parse("used").isEmpty(), "no last used");
        assertTrue(EntryOrder.parse("Name").isEmpty());
    }

    private static List<String> order(String option, Entry... entries) {
        List<Entry> list = new ArrayList<>(List.of(entries));
        list.sort(EntryOrder.parse(option).orElseThrow().comparator(Locale.ENGLISH));
        return list.stream().map(e -> e.draft().site()).toList();
    }
}
