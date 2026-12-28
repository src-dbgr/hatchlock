package app.hatchlock.cli;

import app.hatchlock.FastTestKdf;
import app.hatchlock.vault.DeviceSlotFixture;
import app.hatchlock.vault.SqliteVault;
import app.hatchlock.vault.VaultDirectory;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.security.SecureRandom;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code hatch slots} and {@code hatch slots remove} (docs/concepts/device-slot.md, section 7) on the fixture vault with
 * three device slots: the list with odd meta values shown as unknown or cut, the removal of a device with the master
 * and the confirmation, and the refusal for master and recovery slots.
 */
class SlotsCliTest {

    private static final String MASTER = DeviceSlotFixture.MASTER;

    @TempDir
    Path dir;

    private final FastTestKdf kdf = new FastTestKdf();

    private int run(ScriptedTerminal terminal, String... args) {
        try (SqliteVault vault = SqliteVault.open(dir.resolve("vault.db"), kdf, new SecureRandom(), true)) {
            return new VaultCli(terminal, vault, new SecureRandom(), new VaultHint(new VaultDirectory(dir), "vault", false))
                    .interactive(true).run(Arguments.parse(args));
        }
    }

    private ScriptedTerminal ok(String commandLine, String... input) {
        ScriptedTerminal terminal = new ScriptedTerminal(input);
        assertEquals(VaultCli.OK, run(terminal, commandLine.split(" ")), terminal.errors.toString());
        return terminal;
    }

    @Test
    void listsEverySlotAndRemovesADevice() {
        DeviceSlotFixture.create(dir.resolve("vault.db"), kdf);
        String list = String.join("\n", ok("slots", MASTER).output);
        assertTrue(list.contains("master passphrase"), list);
        assertTrue(list.contains("recovery code"), list);
        assertTrue(list.contains("01010101  device \"Work Mac\": macOS, Mac, device password, added 2026-12-01"), list);
        assertTrue(list.contains("Anyone who knows the login password of \"Work Mac\" and has that Mac"), list);
        assertTrue(list.contains("02020202  device \"iPhone, 2 Dec 2026\": iOS, iPhone, protection unknown"), list);
        assertTrue(list.contains("03030303  device: iOS, " + "M".repeat(64) + ", protection unknown"), list);
        assertFalse(list.contains("M".repeat(65)), "the model is cut");

        ScriptedTerminal declined = ok("slots remove 02020202", MASTER, "n");
        String text = String.join("\n", declined.output);
        assertTrue(text.contains("Copies of the vault made before now can still be opened with that device"), text);
        assertTrue(text.contains("Nothing was changed."), text);
        assertTrue(String.join("\n", ok("slots", MASTER).output).contains("02020202"));

        ScriptedTerminal removed = ok("slots remove 02020202", MASTER, "y");
        assertTrue(String.join("\n", removed.output).contains("Removed: \"iPhone, 2 Dec 2026\" can no longer unlock"),
                removed.output.toString());
        assertFalse(String.join("\n", ok("slots", MASTER).output).contains("02020202"));

        ScriptedTerminal wrong = new ScriptedTerminal("not the master passphrase");
        assertEquals(VaultCli.FAILED, run(wrong, "slots", "remove", "03030303", "--yes"));
        assertTrue(String.join("\n", ok("slots", MASTER).output).contains("03030303"), "a wrong master removes nothing");
    }

    @Test
    void masterAndRecoveryAreNeverRemovedAndAPrefixMustBeUnique() {
        DeviceSlotFixture.create(dir.resolve("vault.db"), kdf);
        String list = String.join("\n", ok("slots", MASTER).output);
        for (String kind : new String[] {"master passphrase", "recovery code"}) {
            String line = list.lines().filter(l -> l.contains(kind)).findFirst().orElseThrow();
            String id = line.strip().substring(0, 8);
            ScriptedTerminal refused = new ScriptedTerminal(MASTER, "y");
            assertEquals(VaultCli.FAILED, run(refused, "slots", "remove", id, "--yes"));
            assertTrue(String.join("\n", refused.errors).contains("Nothing was changed"), refused.errors.toString());
        }
        assertEquals(5, ok("slots", MASTER).output.stream().filter(l -> l.matches("  [0-9a-f]{8}  .*")).count());

        for (String prefix : new String[] {"0", "0202020", "phone"}) {
            ScriptedTerminal tooShort = new ScriptedTerminal(MASTER);
            assertEquals(VaultCli.USAGE, run(tooShort, "slots", "remove", prefix, "--yes"), prefix);
            assertTrue(String.join("\n", tooShort.errors).contains("at least the 8 hex digits"), tooShort.errors.toString());
            assertTrue(tooShort.prompts.isEmpty(), "refused before the master is asked for");
        }
        assertTrue(String.join("\n", ok("slots", MASTER).output).contains("02020202"), "--yes with a short prefix removes nothing");
    }
}
