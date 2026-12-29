package app.hatchlock.cli;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.vault.EntryDraft;
import app.hatchlock.vault.SqliteVault;
import app.hatchlock.vault.TestVaults;
import app.hatchlock.vault.VaultDirectory;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** {@code hatch vaults merge <file> <vault>} (concept folder-sync 8.4): run as the vault's merge command. */
class MergeCliTest {

    private static final String MASTER = "a long master passphrase";
    private static final SecureRandom RANDOM = new SecureRandom();

    @TempDir
    Path dir;

    private int run(ScriptedTerminal terminal, boolean interactive, String... args) {
        try (SqliteVault vault = SqliteVault.open(dir.resolve("vault.db"), new FastTestKdf(), RANDOM, interactive)) {
            return new VaultCli(terminal, vault, RANDOM, new VaultHint(new VaultDirectory(dir), "vault", false))
                    .interactive(interactive).run(Arguments.parse(args));
        }
    }

    private static void renote(Path file, String notes) throws Exception {
        try (SqliteVault vault = SqliteVault.open(file, new FastTestKdf(), RANDOM)) {
            vault.unlockVault(Secret.fromPassphrase(MASTER.toCharArray()));
            UUID id = vault.entries().getFirst().id();
            vault.update(id, new EntryDraft("a.example", "", "user", notes));
        }
    }

    @Test
    void mergesACopyAndSaysWhatItKeptAndASecondRunChangesNothing() throws Exception {
        Path live = dir.resolve("vault.db");
        try (SqliteVault vault = SqliteVault.open(live, new FastTestKdf(), RANDOM)) {
            TestVaults.create(vault, Secret.fromPassphrase(MASTER.toCharArray()));
            vault.add(new EntryDraft("a.example", "", "user", "first"), PasswordPolicy.DEFAULT);
        }
        Path copy = dir.resolve("vault 2.db");
        Files.copy(live, copy);
        renote(copy, "there");
        Thread.sleep(3);
        renote(live, "here");

        ScriptedTerminal merged = new ScriptedTerminal(MASTER);
        assertEquals(VaultCli.OK, run(merged, true, VaultCli.MERGE_COMMAND, copy.toString()), merged.errors.toString());
        String text = String.join("\n", merged.output);
        assertTrue(text.contains("Merged: 0 new, 0 changed, 0 deleted entries."), text);
        assertTrue(text.contains("1 entry was changed in both. No change was lost"), text);
        assertTrue(text.contains("The copy itself was not changed."), text);

        ScriptedTerminal again = new ScriptedTerminal(MASTER);
        assertEquals(VaultCli.OK, run(again, true, VaultCli.MERGE_COMMAND, copy.toString()));
        assertTrue(String.join("\n", again.output).contains("Nothing to merge"), again.output.toString());
    }

    @Test
    void needsATerminalAndAFile() throws Exception {
        try (SqliteVault vault = SqliteVault.open(dir.resolve("vault.db"), new FastTestKdf(), RANDOM)) {
            TestVaults.create(vault, Secret.fromPassphrase(MASTER.toCharArray()));
        }
        ScriptedTerminal script = new ScriptedTerminal(MASTER);
        assertEquals(VaultCli.FAILED, run(script, false, VaultCli.MERGE_COMMAND, "copy.db"));
        assertTrue(script.errors.toString().contains("needs a terminal"), script.errors.toString());
        ScriptedTerminal usage = new ScriptedTerminal(MASTER);
        assertEquals(VaultCli.USAGE, run(usage, true, VaultCli.MERGE_COMMAND));
    }

    @Test
    void aCopyWithAnUnfinishedTransactionIsRefusedWithTheWayToFinishIt() throws Exception {
        Path live = dir.resolve("vault.db");
        try (SqliteVault vault = SqliteVault.open(live, new FastTestKdf(), RANDOM)) {
            TestVaults.create(vault, Secret.fromPassphrase(MASTER.toCharArray()));
        }
        Path copy = Files.copy(live, dir.resolve("vault 2.db"));
        Files.writeString(dir.resolve("vault 2.db-journal"), "hot");
        ScriptedTerminal terminal = new ScriptedTerminal(MASTER);
        assertEquals(VaultCli.FAILED, run(terminal, true, VaultCli.MERGE_COMMAND, copy.toString()));
        assertEquals(List.of(copy.toAbsolutePath() + " has an unfinished transaction (a -journal file next to it), so it"
                + " cannot be read without changing it. Copy it together with its -journal file to another folder,"
                + " under a vault name (e.g. copy.db and copy.db-journal), open that copy once with --vault, then"
                + " merge it."), terminal.errors);
    }
}
