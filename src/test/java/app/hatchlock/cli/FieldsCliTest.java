package app.hatchlock.cli;

import app.hatchlock.FastTestKdf;
import app.hatchlock.vault.EntryDetails;
import app.hatchlock.vault.SqliteVault;
import app.hatchlock.vault.VaultService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** {@code hatch new}, {@code hatch fields}, {@code hatch field add|set|rm} and {@code hatch totp}. */
class FieldsCliTest {

    private static final String MASTER = "a long master passphrase";
    /** RFC 6238 seed "12345678901234567890" in base32. */
    private static final String KEY = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    @TempDir
    Path dir;

    private SqliteVault vault;

    @BeforeEach
    void open() {
        vault = SqliteVault.open(dir.resolve("vault.db"), new FastTestKdf(), new SecureRandom());
        hatch("init", MASTER, MASTER, ScriptedTerminal.GROUP, ScriptedTerminal.GROUP);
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
        assertEquals(terminal.errors.isEmpty() ? VaultCli.OK : VaultCli.FAILED, exit, terminal.errors.toString());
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

    @Test
    void aCardWithItsFieldsFromTheCommandLine() throws Exception {
        ScriptedTerminal created = hatch("new --kind card Visa --notes personal", MASTER);
        assertTrue(created.output.getFirst().startsWith("Added the card Visa."), created.output.toString());
        assertTrue(created.output.get(1).contains("--role card.number"));

        ScriptedTerminal number = hatch("field add Visa --label Number --kind hidden --role card.number", MASTER,
                "4111 1111 1111 4242", "4111 1111 1111 4242");
        assertTrue(number.errors.isEmpty(), number.errors.toString());
        assertTrue(number.prompts.contains("Value of Number (not shown):"), "asked without echo: " + number.prompts);
        hatch("field add Visa --label Holder --role card.holder --value Jane", MASTER);
        hatch("field add Visa --label Expiry --kind date --role card.expiry", MASTER, "2029-03");

        ScriptedTerminal closed = hatch("fields Visa", MASTER);
        assertTrue(closed.secrets.isEmpty(), "without --show no hidden value is opened");
        assertTrue(closed.output.contains(" 1  Number: •••• 4242"), closed.output.toString());
        assertTrue(closed.output.contains(" 2  Holder: Jane"), closed.output.toString());
        assertTrue(closed.output.contains(" 3  Expiry: 2029-03"), closed.output.toString());
        assertTrue(closed.output.getFirst().endsWith("(card)"));
        assertFalse(String.join("\n", closed.output).contains("4111 1111"));
        assertEquals(List.of("4111 1111 1111 4242"), hatch("fields Visa --show", MASTER).secrets, "--show opens it");

        EntryDetails card = details("Visa");
        assertEquals("card", card.kind());
        assertEquals("4242", card.fields().getFirst().hint());
        assertEquals("personal", card.notes());

        assertEquals("The values do not match.", hatch("field add Visa --label CVV --kind hidden", MASTER, "123", "124")
                .errors.getFirst());
        assertEquals(3, details("Visa").fields().size(), "nothing added");
    }

    @Test
    void hiddenValuesAreNeverTakenFromTheCommandLine() {
        hatch("new --kind note Diary", MASTER);
        ScriptedTerminal refused = hatch("field add Diary --label PIN --kind hidden --value 1234");
        assertTrue(refused.errors.getFirst().startsWith("A hidden value is never taken from the command line"),
                refused.errors.toString());
        assertTrue(refused.prompts.isEmpty(), "refused before the master is asked for");
        assertTrue(hatch("field add Diary --label Code --kind totp --value " + KEY).errors.getFirst()
                .startsWith("A one-time code key is never taken"));
        hatch("field add Diary --label PIN", MASTER, "1234"); // text: asked for, echo is fine
        assertTrue(hatch("field set Diary --field PIN --kind hidden --value 1"/* even on a change */).errors.getFirst()
                .startsWith("A hidden value is never taken"));
    }

    @Test
    void setAndRemoveAField() throws Exception {
        hatch("new --kind other Locker", MASTER);
        hatch("field add Locker --label Combination --kind hidden", MASTER, "12-34-56", "12-34-56");
        hatch("field add Locker --label Room", MASTER, "B 101");

        ScriptedTerminal relabelled = hatch("field set Locker --field 1 --label Code", MASTER);
        assertEquals(List.of("Master passphrase:"), relabelled.prompts, "only the label: no value asked for");
        hatch("field set Locker --field code", MASTER, "65-43-21", "65-43-21");
        assertEquals(List.of("65-43-21"), hatch("fields Locker --show", MASTER).secrets);
        hatch("field set Locker --field Room --value C-7", MASTER);
        assertEquals("C-7", details("Locker").fields().get(1).value());

        assertEquals("Nothing changed.", hatch("field rm Locker --field Room", MASTER, "n").output.getLast());
        hatch("field rm Locker --field Room --yes", MASTER);
        assertEquals(1, details("Locker").fields().size());
        assertEquals("This entry has no field \"Room\" (see hatch fields).",
                hatch("field rm Locker --field Room --yes", MASTER).errors.getFirst());
        assertEquals("This entry has 1 field(s): --field 1 to 1.", hatch("field set Locker --field 5", MASTER).errors.getFirst());
        assertTrue(hatch("field set Locker", MASTER).errors.getFirst().startsWith("hatch field set needs --field"));
    }

    @Test
    void theOneTimeCodeIsShownOrCopied() {
        hatch("add github.com --user octo", MASTER);
        ScriptedTerminal added = hatch("field add github --label 2FA --kind totp", MASTER,
                "otpauth://totp/GitHub:octo?secret=" + KEY + "&issuer=GitHub");
        assertTrue(added.output.stream().anyMatch(line -> line.contains("turns two factors into one")), added.output.toString());
        assertTrue(added.prompts.contains("Key or otpauth:// URI of 2FA (not shown):"), added.prompts.toString());

        ScriptedTerminal shown = hatch("totp github", MASTER);
        assertTrue(shown.output.getLast().matches("2FA: \\d{6}   \\(\\d{1,2} s left\\)"), shown.output.toString());
        assertTrue(shown.secrets.isEmpty());
        assertFalse(String.join("\n", shown.output).contains(KEY), "never the key");
        assertTrue(hatch("fields github", MASTER).output.contains(" 1  2FA: (one-time code)"), "not computed without --show");
        assertTrue(hatch("fields github --show", MASTER).output.getLast().matches(" 1  2FA: \\d{6}   \\(\\d{1,2} s left\\)"));

        String[] copied = new String[1];
        int[] clears = {0};
        Clipboard clipboard = new Clipboard() {
            @Override
            public void write(char[] text) {
                copied[0] = new String(text);
            }

            @Override
            public char[] read() {
                return copied[0].toCharArray();
            }

            @Override
            public void clear() {
                clears[0]++;
            }
        };
        ScriptedTerminal terminal = new ScriptedTerminal(MASTER);
        int exit = new VaultCli(terminal, vault, new SecureRandom(), VaultHint.named("vault"), () -> clipboard,
                java.time.Duration.ZERO).run(Arguments.parse("totp github --copy".split(" ")));
        assertEquals(VaultCli.OK, exit, terminal.errors.toString());
        assertTrue(copied[0].matches("\\d{6}"), copied[0]);
        assertEquals(1, clears[0], "cleared after the delay as for passwords");
        assertTrue(terminal.output.contains("Clipboard cleared."), terminal.output.toString());
        assertEquals(VaultService.State.LOCKED, vault.state());

        assertTrue(hatch("field add github --label Bad --kind totp", MASTER, "otpauth://hotp/x?secret=" + KEY)
                .errors.getFirst().startsWith("Counter-based codes"));
        hatch("field add github --label Second --kind totp", MASTER, KEY);
        assertTrue(hatch("totp github", MASTER).errors.getFirst().contains("2 one-time codes; choose one with --field"));
        assertTrue(hatch("totp github --field Second", MASTER).output.getLast().startsWith("Second: "));
        hatch("new --kind note Plain", MASTER);
        assertTrue(hatch("totp Plain", MASTER).errors.getFirst().startsWith("Plain has no one-time code."));
    }

    /** Without --show nothing is opened: no ANSI masking to rely on, nothing in plain text where colours are off. */
    @Test
    void hiddenValuesAndCodesStayClosedWithoutShowAlsoWhereTheTerminalCannotMask() {
        hatch("new --kind card Visa", MASTER);
        hatch("field add Visa --label Number --kind hidden --role card.number", MASTER, "4111 1111 1111 4242",
                "4111 1111 1111 4242");
        hatch("field add Visa --label PIN --kind hidden", MASTER, "9876", "9876");
        hatch("field add Visa --label Code --kind totp", MASTER, KEY);
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        ConsoleTerminal plain = new ConsoleTerminal(null, new java.io.ByteArrayInputStream((MASTER + "\n").getBytes(
                java.nio.charset.StandardCharsets.UTF_8)), new java.io.PrintStream(out, true, java.nio.charset.StandardCharsets.UTF_8),
                out, false); // no console, no colours (NO_COLOR, a pipe)
        assertEquals(VaultCli.OK, new VaultCli(plain, vault, new SecureRandom()).run(Arguments.parse("fields Visa".split(" "))));
        String printed = out.toString(java.nio.charset.StandardCharsets.UTF_8);
        assertFalse(printed.contains("4111"), printed);
        assertFalse(printed.contains("9876"), printed);
        assertFalse(printed.contains("cannot mask"), "nothing to mask: " + printed);
        assertTrue(printed.contains(" 1  Number: •••• 4242"), printed);
        assertTrue(printed.lines().anyMatch(" 2  PIN: ••••"::equals), printed); // no hint: nothing after the dots
        assertTrue(printed.contains(" 3  Code: (one-time code)"), printed);
        assertFalse(printed.matches("(?s).*\\d{6}   \\(.*"), "no code computed: " + printed);

        ScriptedTerminal shown = hatch("fields Visa --show", MASTER);
        assertEquals(List.of("4111 1111 1111 4242", "9876"), shown.secrets, "--show opens them as get --show does");
        assertTrue(shown.output.getLast().matches(" 3  Code: \\d{6}   \\(\\d{1,2} s left\\)"), shown.output.toString());
    }

    /** Re-prompt (concept entry-model-2 4.2) on the command line: the master once more, once per command. */
    @Test
    void anEntryWithRePromptAsksForTheMasterOnceMore() throws Exception {
        hatch("new --kind card Visa", MASTER);
        hatch("field add Visa --label Number --kind hidden --role card.number", MASTER, "4111 1111 1111 4242",
                "4111 1111 1111 4242");
        hatch("field add Visa --label CVV --kind hidden --role card.cvv", MASTER, "123", "123");
        hatch("field add Visa --label Code --kind totp", MASTER, KEY);
        ScriptedTerminal on = hatch("reprompt Visa on", MASTER);
        assertEquals(List.of("Master passphrase:"), on.prompts, "setting it needs no re-entry");
        assertTrue(on.output.getLast().contains("now asks for the master passphrase again"), on.output.toString());
        assertTrue(details("Visa").reprompt());
        assertTrue(hatch("reprompt Visa on", MASTER).output.getLast().contains("already"));

        assertEquals(1, hatch("fields Visa", MASTER).prompts.size(), "nothing opened, nothing asked");
        ScriptedTerminal shown = hatch("fields Visa --show", MASTER, MASTER);
        assertEquals(List.of("Master passphrase:", "Master passphrase:"), shown.prompts, "once for every value");
        assertEquals(List.of("4111 1111 1111 4242", "123"), shown.secrets);
        assertTrue(shown.output.stream().anyMatch(line -> line.contains("\"Visa\" asks for the master passphrase again")),
                shown.output.toString());
        assertEquals(2, hatch("totp Visa", MASTER, MASTER).prompts.size());

        ScriptedTerminal wrong = new ScriptedTerminal(MASTER, "not the master passphrase");
        assertEquals(VaultCli.FAILED, new VaultCli(wrong, vault, new SecureRandom())
                .run(Arguments.parse("fields Visa --show".split(" "))));
        assertEquals(List.of("Wrong master passphrase."), wrong.errors);
        assertTrue(wrong.secrets.isEmpty());

        Path export = dir.resolve("export.csv");
        ScriptedTerminal exported = hatch("export-csv " + export + " --yes", MASTER, MASTER);
        assertEquals(2, exported.prompts.size(), exported.prompts.toString());
        assertTrue(java.nio.file.Files.readString(export).contains("4111 1111 1111 4242"));

        assertEquals(1, hatch("field add Visa --label PIN --kind hidden", MASTER, "1234", "1234").prompts.stream()
                .filter(prompt -> prompt.equals("Master passphrase:")).count(), "adding a value reveals nothing");
        ScriptedTerminal toText = hatch("field set Visa --field PIN --kind text --value 999", MASTER, MASTER);
        assertEquals(2, toText.prompts.size(), "a hidden field becomes text: " + toText.output);
        assertEquals("999", details("Visa").fields().get(3).value());

        ScriptedTerminal off = hatch("reprompt Visa off", MASTER, MASTER);
        assertEquals(2, off.prompts.size(), "clearing it needs the master again");
        assertFalse(details("Visa").reprompt());
        assertEquals(1, hatch("totp Visa", MASTER).prompts.size());
        assertTrue(hatch("reprompt Visa off", MASTER).output.getLast().contains("has no re-prompt"));

        ScriptedTerminal usage = new ScriptedTerminal();
        assertEquals(VaultCli.USAGE, new VaultCli(usage, vault, new SecureRandom())
                .run(Arguments.parse("reprompt Visa maybe".split(" "))));
    }

    /** Re-prompt guards a login's current and previous passwords as well. */
    @Test
    void aLoginWithRePromptAsksForTheMasterOnceMoreForItsPasswords() {
        hatch("add github.com --user octo --yes", MASTER);
        hatch("reprompt github on", MASTER);
        ScriptedTerminal rotated = hatch("rotate github --yes", MASTER, MASTER);
        assertEquals(2, rotated.prompts.size(), "the new password is shown: " + rotated.prompts);
        ScriptedTerminal shown = hatch("get github --show", MASTER, MASTER);
        assertEquals(List.of("Master passphrase:", "Master passphrase:"), shown.prompts);
        assertEquals(1, shown.secrets.size());
        ScriptedTerminal previous = hatch("get github --previous 1", MASTER, MASTER);
        assertEquals(2, previous.prompts.size());
        assertEquals(1, previous.secrets.size());
        ScriptedTerminal wrong = new ScriptedTerminal(MASTER, "not the master passphrase");
        assertEquals(VaultCli.FAILED, new VaultCli(wrong, vault, new SecureRandom()).run(Arguments.parse("get github"
                .split(" "))));
        assertTrue(wrong.secrets.isEmpty());
        hatch("reprompt github off", MASTER, MASTER);
        assertEquals(1, hatch("get github", MASTER).prompts.size());
    }

    /** A damaged value is left out of the export and named on standard error; the export is written. */
    @Test
    void anExportLeavesOutADamagedValueAndSaysWhich() throws Exception {
        hatch("new --kind note Diary", MASTER);
        hatch("field add Diary --label PIN --kind hidden", MASTER, "2468", "2468");
        try (app.hatchlock.crypto.Secret master = app.hatchlock.crypto.Secret.fromPassphrase(MASTER.toCharArray())) {
            vault.unlockVault(master);
        }
        java.util.UUID secret = java.util.UUID.randomUUID();
        app.hatchlock.vault.TestVaults.insertRawEntry(vault, "other", "Damaged", "[{\"id\":\"" + java.util.UUID.randomUUID()
                + "\",\"kind\":\"totp\",\"label\":\"Code\",\"role\":\"\",\"secret\":\"" + secret
                + "\",\"ext\":{},\"crit\":[]}]", java.util.Map.of(secret, new byte[]{(byte) 0xff}));
        vault.lockVault();
        Path export = dir.resolve("export.csv");
        ScriptedTerminal exported = hatch("export-csv " + export + " --yes", MASTER);
        assertTrue(exported.output.getLast().equals("Left out of the export, because the vault could not open them"
                + " (damaged): Damaged: Code."), exported.output.toString());
        String csv = java.nio.file.Files.readString(export);
        assertTrue(csv.contains("2468") && csv.contains("Damaged"), csv);
    }

    /**
     * Every export of the command line (CSV, plain and encrypted complete JSON) leaves out the value and the secret
     * records of a field of a later kind, also valid UTF-8, and names the field.
     */
    @Test
    void everyExportLeavesOutFieldsOfLaterKindsAndNamesThem() throws Exception {
        hatch("new --kind note Diary", MASTER);
        hatch("field add Diary --label PIN --kind hidden", MASTER, "2468", "2468");
        try (app.hatchlock.crypto.Secret master = app.hatchlock.crypto.Secret.fromPassphrase(MASTER.toCharArray())) {
            vault.unlockVault(master);
        }
        java.util.UUID secret = java.util.UUID.randomUUID();
        app.hatchlock.vault.TestVaults.insertRawEntry(vault, "recipe", "Later", "[{\"id\":\"" + java.util.UUID.randomUUID()
                + "\",\"kind\":\"passkey\",\"label\":\"Key\",\"role\":\"\",\"value\":\"LATER-VALUE\",\"secrets\":[\""
                + secret + "\"],\"ext\":{},\"crit\":[]}]",
                java.util.Map.of(secret, "LATER-SECRET".getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        vault.lockVault();
        String named = "Later: 1 field of a newer Hatchlock version is not exported (\"Key\"). Open the vault with that"
                + " version to export it.";

        Path csv = dir.resolve("export.csv");
        ScriptedTerminal csvRun = hatch("export-csv " + csv + " --yes", MASTER);
        assertTrue(csvRun.output.contains(named), csvRun.output.toString());
        assertLeftOut(java.nio.file.Files.readString(csv));

        Path json = dir.resolve("export.json");
        ScriptedTerminal jsonRun = hatch("export " + json + " --plain --format json --yes", MASTER);
        assertTrue(jsonRun.output.contains(named), jsonRun.output.toString());
        assertLeftOut(java.nio.file.Files.readString(json));

        Path age = dir.resolve("export.json.age");
        String passphrase = "export passphrase for the backup";
        ScriptedTerminal ageRun = new ScriptedTerminal(MASTER, passphrase, passphrase);
        assertEquals(VaultCli.OK, new VaultCli(ageRun, vault, new SecureRandom()).exportWorkFactor(10)
                .run(Arguments.parse(("export " + age).split(" "))), ageRun.errors.toString());
        assertTrue(ageRun.output.contains(named), ageRun.output.toString());
        try (app.hatchlock.crypto.Secret key = app.hatchlock.age.AgeFile.passphrase(passphrase.toCharArray())) {
            assertLeftOut(new String(app.hatchlock.age.AgeFile.decrypt(java.nio.file.Files.readAllBytes(age), key, 1 << 20),
                    java.nio.charset.StandardCharsets.UTF_8));
        }
    }

    private static void assertLeftOut(String export) {
        assertTrue(export.contains("2468") && export.contains("Later"), export);
        assertFalse(export.contains("LATER-VALUE") || export.contains("LATER-SECRET"), export);
    }

    @Test
    void newNeedsAKindWithoutPassword() {
        assertEquals("hatch new needs --kind note, card, identity or other.", hatch("new Title").errors.getFirst());
        assertEquals("A login is added with its password: hatch add <site>", hatch("new --kind login x").errors.getFirst());
        assertEquals("--kind is note, card, identity or other.", hatch("new --kind recipe x").errors.getFirst());
        hatch("new --kind identity Me", MASTER);
        assertTrue(hatch("list", MASTER).output.get(1).contains("identity"), "the list shows the kind");
    }

    @Test
    void theCommandsCheckTheirOptions() {
        assertEquals("field", Commands.check(Arguments.parse("field add x --label a --kind hidden --role card.pin".split(" "))).name());
        assertThrows(IllegalArgumentException.class, () -> Commands.check(Arguments.parse("fields x --copy".split(" "))));
        assertThrows(IllegalArgumentException.class, () -> Commands.check(Arguments.parse("totp x --show".split(" "))));
        assertThrows(IllegalArgumentException.class, () -> Commands.check(Arguments.parse("field add".split(" "))),
                "needs an action and a search term");
        ScriptedTerminal terminal = new ScriptedTerminal();
        assertEquals(VaultCli.USAGE, new VaultCli(terminal, vault, new SecureRandom())
                .run(Arguments.parse("field edit x".split(" "))));
    }
}
