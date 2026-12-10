package app.hatchlock.cli;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.vault.EntryDraft;
import app.hatchlock.vault.SqliteVault;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** {@code hatch health}. */
class HealthCliTest {

    private static final String MASTER = "a long master passphrase";

    @TempDir
    Path dir;

    private SqliteVault vault;

    @BeforeEach
    void open() {
        vault = SqliteVault.open(dir.resolve("vault.db"), new FastTestKdf(), new SecureRandom());
        hatch("init", MASTER, MASTER, ScriptedTerminal.GROUP, ScriptedTerminal.GROUP);
        hatch("add alpha.example --user ann", MASTER);
    }

    @AfterEach
    void close() {
        if (vault != null) {
            vault.close();
        }
    }

    private ScriptedTerminal hatch(String commandLine, String... input) {
        ScriptedTerminal terminal = new ScriptedTerminal(input);
        int exit = new VaultCli(terminal, vault, new SecureRandom()).run(Arguments.parse(commandLine.split(" ")));
        assertEquals(VaultCli.OK, exit, terminal.errors.toString());
        return terminal;
    }

    private void stored(String site, String password) throws Exception {
        try (Secret master = Secret.fromPassphrase(MASTER.toCharArray())) {
            vault.unlockVault(master);
        }
        try {
            vault.addStored(new EntryDraft(site, "", "me", ""), password.toCharArray());
        } finally {
            vault.lockVault();
        }
    }

    @Test
    void aGoodVaultHasNothingToReport() {
        assertEquals(List.of("Checked 1 password.", "No weak or reused password found."), hatch("health", MASTER).output);
    }

    @Test
    void weakAndReusedPasswordsAreListed() throws Exception {
        stored("shop.example", "Summer2024!");
        stored("forum.example", "t7#Kq9!zR2@mW4$xLp");
        stored("news.example", "t7#Kq9!zR2@mW4$xLp");
        List<String> output = hatch("health", MASTER).output;
        assertEquals("Checked 4 passwords.", output.getFirst());
        int weak = output.indexOf("Weak (1), estimated strength in bits:");
        assertTrue(weak > 0, output.toString());
        assertTrue(output.get(weak + 1).endsWith("  shop.example (me)"), output.get(weak + 1));
        int reused = output.indexOf("Reused (1 password shared by several entries):");
        assertEquals("  forum.example (me), news.example (me)", output.get(reused + 1));
        assertFalse(String.join("\n", output).contains("t7#Kq9"), "no password in the output");
    }

    @Test
    void leakedPasswordsAreListedWithAPwnedPasswordsFile() throws Exception {
        stored("forum.example", "t7#Kq9!zR2@mW4$xLp");
        java.util.TreeMap<String, Long> known = new java.util.TreeMap<>();
        known.put(app.hatchlock.health.BreachListTest.sha1("t7#Kq9!zR2@mW4$xLp"), 12L);
        Path file = app.hatchlock.health.BreachListTest.breachFile(dir, 1000, "\r\n", known);
        List<String> output = hatch("health --breached " + file, MASTER).output;
        assertEquals("Checked 2 passwords, also against the Pwned Passwords file.", output.getFirst());
        int leaked = output.indexOf("Leaked (1), times seen in leaks:");
        assertTrue(leaked > 0, output.toString());
        assertEquals("       12  forum.example (me)", output.get(leaked + 1));
    }

    @Test
    void possibleDuplicatesAreListedByGroup() throws Exception {
        try (Secret master = Secret.fromPassphrase(MASTER.toCharArray())) {
            vault.unlockVault(master);
        }
        try {
            vault.addStored(new EntryDraft("GitHub", "https://github.com", "ann", ""), "t7#Kq9!zR2@mW4$xLp".toCharArray());
            vault.addStored(new EntryDraft("github.com", "", "Ann", ""), "t7#Kq9!zR2@mW4$xLp".toCharArray());
        } finally {
            vault.lockVault();
        }
        hatch("add Alpha.example --user ANN --yes", MASTER);
        List<String> output = hatch("health", MASTER).output;
        int duplicates = output.indexOf("Possible duplicates (2), the most recently changed first:");
        assertTrue(duplicates > 0, output.toString());
        String today = java.time.LocalDate.now().toString();
        // ordered by site: alpha.example before GitHub; within a group the most recently changed first
        assertTrue(output.get(duplicates + 1).toLowerCase(java.util.Locale.ROOT).startsWith("  alpha.example (ann)") && output.get(duplicates + 1)
                .endsWith("), different passwords"), output.get(duplicates + 1));
        assertEquals(List.of("    " + today + "  generated  Alpha.example (ANN)", "    " + today + "  generated  alpha.example (ann)"),
                output.subList(duplicates + 2, duplicates + 4).stream().sorted().toList());
        assertTrue(output.get(duplicates + 4).endsWith(", same password"), output.get(duplicates + 4));
        assertEquals(List.of("    " + today + "  saved      GitHub (ann)  https://github.com", "    " + today + "  saved      github.com (Ann)"),
                output.subList(duplicates + 5, duplicates + 7).stream().sorted().toList());
        assertFalse(String.join("\n", output).contains("t7#Kq9"), "no password in the output");
    }

    @Test
    void aWrongFileIsNamedBeforeTheMasterIsAskedFor() throws Exception {
        Path file = dir.resolve("notes.txt");
        java.nio.file.Files.writeString(file, "hello\n");
        ScriptedTerminal terminal = new ScriptedTerminal();
        int exit = new VaultCli(terminal, vault, new SecureRandom())
                .run(Arguments.parse(("health --breached " + file).split(" ")));
        assertEquals(VaultCli.FAILED, exit);
        assertTrue(terminal.errors.toString().contains("not a Pwned Passwords file"), terminal.errors.toString());
    }
}
