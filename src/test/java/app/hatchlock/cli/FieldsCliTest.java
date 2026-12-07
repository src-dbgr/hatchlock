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

        ScriptedTerminal masked = hatch("fields Visa", MASTER);
        assertEquals(List.of("4111 1111 1111 4242"), masked.secrets, "hidden values only through secret(), masked");
        assertTrue(masked.output.contains(" 2  Holder: Jane"), masked.output.toString());
        assertTrue(masked.output.contains(" 3  Expiry: 2029-03"), masked.output.toString());
        assertTrue(masked.output.getFirst().endsWith("(card)"));
        assertFalse(String.join("\n", masked.output).contains("4111"));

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
        assertTrue(hatch("fields github", MASTER).output.getLast().matches(" 1  2FA: \\d{6}   \\(\\d{1,2} s left\\)"));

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
