package app.hatchlock.cli;

import app.hatchlock.FastTestKdf;
import app.hatchlock.vault.EntryDetails;
import app.hatchlock.vault.SqliteVault;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.ZoneId;
import java.util.List;
import java.util.Locale;

import static org.junit.jupiter.api.Assertions.*;

/** {@code hatch tag}, {@code hatch tags}, {@code hatch favorite}, {@code hatch expires} and the filters of {@code hatch list}. */
class TagsCliTest {

    private static final String MASTER = "a long master passphrase";
    /** Noon of 2026-12-08 in the system's time zone: the list compares expiry dates with the local date. */
    private static final Clock NOW = Clock.fixed(java.time.LocalDate.of(2026, 12, 8).atTime(12, 0)
            .atZone(ZoneId.systemDefault()).toInstant(), ZoneId.of("UTC"));

    @TempDir
    Path dir;

    private SqliteVault vault;

    @BeforeEach
    void open() {
        vault = SqliteVault.open(dir.resolve("vault.db"), new FastTestKdf(), new SecureRandom());
        hatch("init", MASTER, MASTER, ScriptedTerminal.GROUP, ScriptedTerminal.GROUP);
        hatch("add alpha.example --user ann", MASTER);
        hatch("add beta.example --user bob", MASTER);
        hatch("new --kind card Visa", MASTER);
    }

    @AfterEach
    void close() {
        if (vault != null) {
            vault.close();
        }
    }

    private ScriptedTerminal hatch(String commandLine, String... input) {
        ScriptedTerminal terminal = new ScriptedTerminal(input);
        int exit = new VaultCli(terminal, vault, new SecureRandom()).clock(NOW)
                .run(Arguments.parse(commandLine.split(" ")));
        assertEquals(terminal.errors.isEmpty(), exit == VaultCli.OK, exit + " " + terminal.errors); // usage errors: 2
        return terminal;
    }

    private EntryDetails details(String title) throws Exception {
        try (app.hatchlock.crypto.Secret master = app.hatchlock.crypto.Secret.fromPassphrase(MASTER.toCharArray())) {
            vault.unlockVault(master);
        }
        try {
            return vault.details(vault.entries().stream().filter(e -> e.draft().site().equals(title)).findFirst()
                    .orElseThrow().id());
        } finally {
            vault.lockVault();
        }
    }

    /** The sites of the list, in its order (the header left out). */
    private static List<String> sites(ScriptedTerminal list) {
        return list.output.stream().skip(1).map(line -> line.split("\\s+")[0]).toList();
    }

    @Test
    void tagsAreAddedRemovedAndListed() throws Exception {
        ScriptedTerminal tagged = hatch("tag add alpha --tag Work,bank,work", MASTER);
        assertEquals("Tagged alpha.example: #Work, #bank", tagged.output.getLast());
        assertEquals(List.of("Work", "bank"), details("alpha.example").tags(), "each tag once, ignoring case");
        hatch("tag add beta --tag WORK", MASTER);
        assertEquals(List.of("WORK"), details("beta.example").tags());
        assertEquals("alpha.example has these tags already.", hatch("tag add alpha --tag work", MASTER).output.getLast());

        ScriptedTerminal tags = hatch("tags", MASTER);
        assertEquals(List.of("    1  bank", "    2  Work"), tags.output.subList(tags.output.size() - 2, tags.output.size()));

        ScriptedTerminal work = hatch("list --tag work", MASTER);
        assertEquals(List.of("alpha.example", "beta.example"), sites(work));
        assertTrue(work.output.getFirst().endsWith("MARKED"), work.output.getFirst());
        assertTrue(work.output.get(1).endsWith("#Work  #bank"), work.output.get(1));
        assertEquals(List.of("alpha.example"), sites(hatch("list --tag BANK", MASTER)));
        assertEquals("No entry matches these filters.", hatch("list --tag none", MASTER).output.getLast());

        hatch("tag rm alpha --tag WORK", MASTER);
        assertEquals(List.of("bank"), details("alpha.example").tags());
        assertEquals("alpha.example has none of these tags.", hatch("tag rm alpha --tag work", MASTER).output.getLast());
    }

    @Test
    void aTagIsRenamedOnEveryEntry() throws Exception {
        hatch("tag add alpha --tag work,Job", MASTER);
        hatch("tag add beta --tag Work", MASTER);
        hatch("tag add Visa --tag private", MASTER);
        ScriptedTerminal renamed = hatch("tag rename WORK job", MASTER);
        assertEquals("Renamed #WORK to #job on 2 entries.", renamed.output.getLast());
        assertEquals(List.of("job"), details("alpha.example").tags(), "merged with the tag it already had");
        assertEquals(List.of("job"), details("beta.example").tags());
        assertEquals(List.of("private"), details("Visa").tags());
        assertEquals("No entry has the tag #work.", hatch("tag rename work x", MASTER).output.getLast());
    }

    @Test
    void badTagsAreRefusedBeforeTheMasterIsAskedFor() throws Exception {
        ScriptedTerminal long_ = hatch("tag add alpha --tag " + "x".repeat(51));
        assertEquals("A tag can have at most 50 characters.", long_.errors.getFirst());
        assertTrue(long_.prompts.isEmpty());
        assertEquals("Give at least one tag.", hatch("tag add alpha --tag ,").errors.getFirst());
        assertTrue(hatch("tag add alpha").errors.getFirst().startsWith("Usage: hatch tag add|rm"));
        assertTrue(hatch("tag rename a").errors.getFirst().startsWith("Usage: hatch tag rename"));
        assertEquals("The new name is one tag (no comma).", hatch("tag rename a b,c").errors.getFirst());

        StringBuilder many = new StringBuilder("t0");
        for (int i = 1; i <= 20; i++) {
            many.append(",t").append(i);
        }
        assertEquals("An entry can have at most 20 tags.", hatch("tag add alpha --tag " + many, MASTER).errors.getFirst());
        assertEquals(List.of(), details("alpha.example").tags(), "nothing changed");
    }

    @Test
    void favouritesComeFirst() throws Exception {
        assertEquals(List.of("alpha.example", "beta.example", "Visa"), sites(hatch("list", MASTER)));
        assertFalse(hatch("list", MASTER).output.getFirst().contains("MARKED"), "no column without marks");
        assertEquals("Visa is a favourite now: hatch list shows it first.", hatch("favorite Visa on", MASTER).output.getLast());
        assertTrue(details("Visa").favorite());
        ScriptedTerminal list = hatch("list", MASTER);
        assertEquals(List.of("Visa", "alpha.example", "beta.example"), sites(list));
        assertTrue(list.output.get(1).endsWith("favourite"), list.output.get(1));
        assertEquals(List.of("Visa"), sites(hatch("list --favorites", MASTER)));
        assertEquals("Visa is a favourite already.", hatch("favorite Visa on", MASTER).output.getLast());
        hatch("favorite Visa off", MASTER);
        assertFalse(details("Visa").favorite());
        assertEquals("No entry matches these filters.", hatch("list --favorites", MASTER).output.getLast());
        assertTrue(hatch("favorite Visa maybe").errors.getFirst().startsWith("Usage: hatch favorite"));
    }

    @Test
    void expiryDatesAreSetListedAndRemoved() throws Exception {
        hatch("expires Visa 2026-12", MASTER); // the end of this month: soon
        assertEquals("2026-12", details("Visa").expires());
        hatch("expires alpha 2026-12-07", MASTER); // yesterday: expired
        hatch("expires beta 2027-06-30", MASTER); // far away: not marked
        ScriptedTerminal list = hatch("list", MASTER);
        assertTrue(list.output.stream().anyMatch(l -> l.startsWith("alpha.example") && l.endsWith("expired 2026-12-07")),
                list.output.toString());
        assertTrue(list.output.stream().anyMatch(l -> l.startsWith("Visa") && l.endsWith("expires 2026-12")),
                list.output.toString());
        assertTrue(list.output.stream().anyMatch(l -> l.startsWith("beta.example") && !l.contains("expire")));
        assertEquals(List.of("alpha.example", "Visa"), sites(hatch("list --expiring", MASTER)), "the earliest first");

        assertTrue(hatch("expires Visa 2026-13").errors.getFirst().startsWith("The date is YYYY-MM-DD or YYYY-MM"));
        assertTrue(hatch("expires Visa tomorrow").errors.getFirst().startsWith("The date is"));
        assertEquals("Visa expires on 2026-12 already.", hatch("expires Visa 2026-12", MASTER).output.getLast());
        hatch("expires Visa off", MASTER);
        assertNull(details("Visa").expires());
        assertEquals(List.of("alpha.example"), sites(hatch("list --expiring", MASTER)));
    }

    @Test
    void sortOrdersEachGroupFavouritesStillFirst() {
        Locale before = Locale.getDefault();
        Locale.setDefault(Locale.GERMAN);
        try {
            hatch("add Bank10 --user ann", MASTER);
            hatch("add Bank2 --user ann", MASTER);
            hatch("add Ärzte --user ann", MASTER);
            hatch("add apotheke --user ann", MASTER);
            List<String> byName = List.of("alpha.example", "apotheke", "Ärzte", "Bank2", "Bank10", "beta.example", "Visa");
            assertEquals(byName, sites(hatch("list --sort name", MASTER)));
            assertEquals(byName.reversed(), sites(hatch("list --sort -name", MASTER)));
            assertEquals(List.of("alpha.example", "apotheke", "Bank10", "Bank2", "beta.example", "Visa", "Ärzte"),
                    sites(hatch("list", MASTER)), "without --sort: character by character, as before");

            hatch("favorite Visa on", MASTER);
            assertEquals("Visa", sites(hatch("list --sort -name", MASTER)).getFirst(), "favourites first");
            assertEquals("Visa", sites(hatch("list --sort -changed", MASTER)).getFirst());
            assertEquals(List.of("Bank2", "Bank10"), sites(hatch("list bank --sort name", MASTER)), "the search too");

            hatch("expires Bank10 2026-12-10", MASTER);
            hatch("expires Bank2 2026-12-20", MASTER);
            assertEquals(List.of("Bank10", "Bank2"), sites(hatch("list --expiring", MASTER)), "the earliest first");
            assertEquals(List.of("Bank2", "Bank10"), sites(hatch("list --expiring --sort name", MASTER)), "--sort replaces it");

            ScriptedTerminal wrong = hatch("list --sort used");
            assertTrue(wrong.errors.getFirst().startsWith("Unknown order \"used\" for --sort: use name, -name, created"),
                    wrong.errors.toString());
        } finally {
            Locale.setDefault(before);
        }
    }

    @Test
    void theWordsAndTheFiltersTogether() {
        hatch("tag add alpha --tag web", MASTER);
        hatch("tag add beta --tag web", MASTER);
        assertEquals(List.of("beta.example"), sites(hatch("list bob --tag web", MASTER)));
        assertEquals("No entry matches \"carol\" with these filters.", hatch("list carol --tag web", MASTER).output.getLast());
        assertEquals("No entry matches \"carol\".", hatch("list carol", MASTER).output.getLast());
    }
}
