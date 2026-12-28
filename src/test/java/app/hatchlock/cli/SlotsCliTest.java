package app.hatchlock.cli;

import app.hatchlock.FastTestKdf;
import app.hatchlock.TestAuthenticator;
import app.hatchlock.crypto.Secret;
import app.hatchlock.vault.DeviceSlotFixture;
import app.hatchlock.vault.ReEntry;
import app.hatchlock.vault.RecoveryCodeOffer;
import app.hatchlock.vault.SqliteVault;
import app.hatchlock.vault.TestVaults;
import app.hatchlock.vault.VaultDirectory;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.List;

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

    /** A vault with a master, its recovery code and the passkey "Laptop"; without the master if {@code removeMaster}. */
    private String passkeyVault(boolean removeMaster) throws Exception {
        TestAuthenticator laptop = new TestAuthenticator(1);
        try (SqliteVault vault = new SqliteVault(dir.resolve("vault.db"), kdf, new SecureRandom());
             Secret master = Secret.fromPassphrase(MASTER.toCharArray())) {
            String code = TestVaults.create(vault, master);
            byte[] salt = vault.offerPasskey(new ReEntry.Master(master, null), "Laptop").prfSalt();
            vault.commitPasskey(salt, laptop.answer(salt), List.of("internal"));
            if (removeMaster) {
                vault.removeMaster(laptop.answer(salt));
            }
            return code;
        }
    }

    @Test
    void listsAndRemovesAPasskey() throws Exception {
        passkeyVault(false);
        String list = String.join("\n", ok("slots", MASTER).output);
        String line = list.lines().filter(l -> l.contains("passkey \"Laptop\"")).findFirst().orElseThrow();
        ScriptedTerminal removed = ok("slots remove " + line.strip().substring(0, 8), MASTER, "y");
        String text = String.join("\n", removed.output);
        assertTrue(text.contains("This passkey can no longer unlock the current vault. Copies of the vault made before now"), text);
        assertTrue(text.contains("Removed: the passkey \"Laptop\" can no longer unlock"), text);
        assertFalse(String.join("\n", ok("slots", MASTER).output).contains("Laptop"));
    }

    @Test
    void aVaultWithoutAMasterPointsToTheWebAppAndRecovers() throws Exception {
        String code = passkeyVault(true);
        for (String command : new String[] {"list", "master", "recovery-code", "slots remove 01234567 --yes"}) {
            ScriptedTerminal refused = new ScriptedTerminal(MASTER);
            assertEquals(VaultCli.FAILED, run(refused, command.split(" ")), command);
            assertTrue(String.join("\n", refused.errors).contains("This vault has no master passphrase. Unlock it with a passkey"),
                    command + ": " + refused.errors);
            assertTrue(refused.prompts.isEmpty(), command + ": nothing is asked first");
        }
        ScriptedTerminal rekey = new ScriptedTerminal(MASTER);
        assertEquals(VaultCli.FAILED, run(rekey, "rekey"));
        assertTrue(String.join("\n", rekey.errors).contains("1 passkey(s)"), rekey.errors.toString());

        ScriptedTerminal slots = ok("slots");
        String text = String.join("\n", slots.output);
        assertTrue(text.contains("has no master passphrase. It opens with:\n  1 passkey(s), in the web app\n  the recovery code"), text);
        assertTrue(slots.prompts.isEmpty());
        assertTrue(code.startsWith("spmr1:"));
        try (SqliteVault vault = new SqliteVault(dir.resolve("vault.db"), kdf, new SecureRandom());
             RecoveryCodeOffer offer = vault.startRecovery(code.toCharArray());
             Secret next = Secret.fromPassphrase("a new master passphrase".toCharArray())) {
            vault.finishRecovery(next, null, TestVaults.confirm(offer)); // what hatch recover does
        }
        assertTrue(String.join("\n", ok("slots", "a new master passphrase").output).contains("passkey \"Laptop\""));
    }
}
