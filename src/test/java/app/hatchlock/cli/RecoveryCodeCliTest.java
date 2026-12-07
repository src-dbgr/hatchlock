package app.hatchlock.cli;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.vault.NewerFormats;
import app.hatchlock.vault.SqliteVault;
import app.hatchlock.vault.TestVaults;
import app.hatchlock.vault.VaultDirectory;
import app.hatchlock.vault.VaultService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The recovery code on the command line (concept 8, 5.4, 13.5): {@code hatch init} with the code,
 * {@code hatch recover}, {@code hatch recovery-code [new]}, the mandatory step in a terminal, and
 * the grace period with its exit code without one. Interactive runs use the scripted terminal.
 */
class RecoveryCodeCliTest {

    private static final String MASTER = "a long master passphrase";
    private static final String NEW_MASTER = "the new master passphrase";
    private static final String GROUP = ScriptedTerminal.GROUP;

    @TempDir
    Path dir;

    private final FastTestKdf kdf = new FastTestKdf();
    private Clock clock = Clock.systemUTC();

    private Path file() {
        return dir.resolve("vault.db");
    }

    private int run(boolean interactive, Terminal terminal, String... args) {
        try (SqliteVault vault = SqliteVault.open(file(), kdf, new SecureRandom(), interactive)) {
            return new VaultCli(terminal, vault, new SecureRandom(), new VaultHint(new VaultDirectory(dir), "vault", false))
                    .interactive(interactive).clock(clock).run(Arguments.parse(args));
        }
    }

    private ScriptedTerminal ok(boolean interactive, String commandLine, String... input) {
        ScriptedTerminal terminal = new ScriptedTerminal(input);
        assertEquals(VaultCli.OK, run(interactive, terminal, commandLine.split(" ")), terminal.errors.toString());
        return terminal;
    }

    /** hatch init in a terminal; returns the recovery code shown. */
    private String init() {
        return ok(true, "init", MASTER, MASTER, GROUP, GROUP).recoveryCode();
    }

    private boolean opensWith(String master) {
        ScriptedTerminal terminal = new ScriptedTerminal(master);
        return run(false, terminal, "list") == VaultCli.OK;
    }

    @Test
    void initShowsTheCodeWithWhatItIsForAndAsksForTwoGroups() {
        ScriptedTerminal terminal = ok(true, "init", MASTER, MASTER, GROUP, GROUP);
        String code = terminal.recoveryCode();
        assertTrue(code.matches("spmr1:([0-9A-HJKMNP-TV-Z]{5}-){10}[0-9A-HJKMNP-TV-Z]{5}"), code);
        String output = String.join("\n", terminal.output);
        assertTrue(output.contains("this code is the only way back into this vault"), output);
        assertTrue(output.contains("Write it on paper by hand"), output);
        assertTrue(output.contains("Not in a photo, a\nnote app, a cloud document or an e-mail"), output);
        assertTrue(output.contains("number 1"), output);
        assertEquals(2, terminal.prompts.stream().filter(p -> p.matches("Group \\d+:")).count(), terminal.prompts.toString());
        assertTrue(terminal.output.getLast().startsWith("Add an entry with:"));
        ScriptedTerminal status = ok(false, "recovery-code", MASTER);
        assertTrue(status.output.getFirst().startsWith("vault \"vault\" has recovery code 1, created "), status.output.toString());
    }

    @Test
    void initWritesNothingUntilTheGroupsMatch() {
        ScriptedTerminal wrong = new ScriptedTerminal(MASTER, MASTER, ScriptedTerminal.WRONG_GROUP, GROUP,
                GROUP, ScriptedTerminal.WRONG_GROUP, ScriptedTerminal.WRONG_GROUP, ScriptedTerminal.WRONG_GROUP);
        assertEquals(VaultCli.FAILED, run(true, wrong, "init"));
        assertTrue(wrong.errors.getFirst().matches("Group \\d+ does not match the recovery code\\. .*"), wrong.errors.toString());
        assertTrue(wrong.errors.getLast().matches("Groups \\d+ and \\d+ do not match the recovery code\\. .*"), wrong.errors.toString());
        assertEquals(3, wrong.errors.size(), "asked three times");
        assertFalse(Files.exists(file()), "nothing was created");

        ScriptedTerminal second = ok(true, "init", MASTER, MASTER, ScriptedTerminal.WRONG_GROUP, GROUP, GROUP, GROUP);
        assertEquals(1, second.errors.size());
        assertTrue(opensWith(MASTER));
    }

    @Test
    void initWithoutATerminalPrintsTheCodeOnlyWhenAskedTo() {
        ScriptedTerminal refused = new ScriptedTerminal(MASTER, MASTER);
        assertEquals(VaultCli.USAGE, run(false, refused, "init"), "wrong usage: nothing was created");
        assertTrue(refused.errors.getFirst().contains("--print-recovery-code"), refused.errors.toString());
        assertTrue(refused.errors.getFirst().contains("Nothing was created."));
        assertFalse(Files.exists(file()));
        assertTrue(refused.secrets.isEmpty());

        ScriptedTerminal printed = ok(false, "init --print-recovery-code", MASTER, MASTER);
        assertEquals(1, printed.secrets.size(), "the code alone on standard output");
        String code = printed.recoveryCode();
        assertTrue(printed.output.stream().anyMatch(line -> line.contains("only way back into the vault")), printed.output.toString());
        assertTrue(printed.prompts.stream().noneMatch(p -> p.startsWith("Group")), "nothing to confirm without a terminal");
        // the printed code is the vault's
        ScriptedTerminal recover = ok(true, "recover", code, NEW_MASTER, NEW_MASTER, GROUP, GROUP);
        assertTrue(recover.output.stream().anyMatch(line -> line.startsWith("Done:")), recover.output.toString());
    }

    @Test
    void printRecoveryCodeWritesNothingButTheCodeToStandardOutput() {
        java.io.ByteArrayOutputStream stdout = new java.io.ByteArrayOutputStream();
        java.io.ByteArrayOutputStream stderr = new java.io.ByteArrayOutputStream();
        byte[] input = (MASTER + "\n" + MASTER + "\n").getBytes(java.nio.charset.StandardCharsets.UTF_8);
        ConsoleTerminal console = new ConsoleTerminal(null, new java.io.ByteArrayInputStream(input),
                new java.io.PrintStream(stdout, true, java.nio.charset.StandardCharsets.UTF_8), stdout, false,
                new java.io.PrintStream(stderr, true, java.nio.charset.StandardCharsets.UTF_8));
        assertEquals(VaultCli.OK, run(false, console, "init", "--print-recovery-code"), stderr.toString());
        String out = stdout.toString(java.nio.charset.StandardCharsets.UTF_8);
        assertTrue(out.matches("spmr1:([0-9A-HJKMNP-TV-Z]{5}-){10}[0-9A-HJKMNP-TV-Z]{5}\n"), "the code alone: [" + out + "]");
        String err = stderr.toString(java.nio.charset.StandardCharsets.UTF_8);
        for (String expected : new String[] {"Master passphrase:", "Creating the vault", "only way back into the vault",
                "Vault created"}) {
            assertTrue(err.contains(expected), expected + " on standard error: " + err);
        }
        ok(true, "recover", out.strip(), NEW_MASTER, NEW_MASTER, GROUP, GROUP); // it is the vault's code
    }

    @Test
    void recoverSetsANewMasterAndANewCodeAndTheOldOnesStopWorking() {
        String code = init();
        ok(false, "add github.com", MASTER);
        ScriptedTerminal before = ok(false, "get github --show", MASTER);

        char[] typo = TestVaults.locatableTypo(code, 12); // in group 2
        ScriptedTerminal recover = ok(true, "recover", new String(typo), code, NEW_MASTER, NEW_MASTER, GROUP, GROUP);
        assertTrue(recover.errors.getFirst().startsWith("This recovery code has a typo."), recover.errors.toString());
        assertTrue(recover.errors.getFirst().contains("Check group 2."), recover.errors.toString());
        String newCode = recover.recoveryCode();
        assertNotEquals(code, newCode);
        assertTrue(String.join("\n", recover.output).contains("recovery code 2"), recover.output.toString());

        assertFalse(opensWith(MASTER), "the old master no longer opens it");
        assertTrue(opensWith(NEW_MASTER));
        assertEquals(before.secrets.getFirst(), ok(false, "get github --show", NEW_MASTER).secrets.getFirst(), "no password changed");

        ScriptedTerminal old = new ScriptedTerminal(code);
        assertEquals(VaultCli.FAILED, run(true, old, "recover"));
        assertTrue(old.errors.getFirst().startsWith("This recovery code does not open this vault."), old.errors.toString());
        ok(true, "recover", newCode, MASTER, MASTER, GROUP, GROUP);
        assertTrue(opensWith(MASTER));
    }

    @Test
    void anAbandonedRecoverChangesNothing() throws Exception {
        String code = init();
        byte[] before = Files.readAllBytes(file());
        // the input ends while the groups of the new code are asked: nothing is saved
        ScriptedTerminal ended = new ScriptedTerminal(code, NEW_MASTER, NEW_MASTER);
        assertEquals(VaultCli.FAILED, run(true, ended, "recover"));
        // three wrong confirmations
        ScriptedTerminal wrong = new ScriptedTerminal(code, NEW_MASTER, NEW_MASTER, ScriptedTerminal.WRONG_GROUP, GROUP,
                ScriptedTerminal.WRONG_GROUP, GROUP, ScriptedTerminal.WRONG_GROUP, GROUP);
        assertEquals(VaultCli.FAILED, run(true, wrong, "recover"));
        // a new master that is too short
        assertEquals(VaultCli.FAILED, run(true, new ScriptedTerminal(code, "short", "short"), "recover"));
        assertTrue(java.util.Arrays.equals(before, Files.readAllBytes(file())), "byte-identical");
        assertTrue(opensWith(MASTER));
        ok(true, "recover", code, NEW_MASTER, NEW_MASTER, GROUP, GROUP); // the old code still works
    }

    @Test
    void recoverNeedsATerminalAndNeverTreatsTheCodeAsTheMaster() {
        String code = init();
        ScriptedTerminal script = new ScriptedTerminal(code);
        assertEquals(VaultCli.FAILED, run(false, script, "recover"));
        assertTrue(script.errors.getFirst().contains("needs a terminal"), script.errors.toString());
        assertEquals(VaultCli.FAILED, run(false, new ScriptedTerminal(code), "list"), "the code is no master");
        ScriptedTerminal reEntry = new ScriptedTerminal(code);
        assertEquals(VaultCli.FAILED, run(true, reEntry, "recovery-code", "new"), "nor a re-entry");
        assertEquals("Wrong master passphrase.", reEntry.errors.getFirst());
    }

    @Test
    void recoverOfAKeyFileVaultKeepsTheKeyFileOrRemovesItOnlyWhenAsked() throws Exception {
        Path key = dir.resolve("vault.key");
        ok(false, "keyfile new " + key);
        String code = ok(true, "init --keyfile " + key, MASTER, MASTER, GROUP, GROUP).recoveryCode();
        ScriptedTerminal declined = new ScriptedTerminal(code, NEW_MASTER, NEW_MASTER, "n");
        assertEquals(VaultCli.FAILED, run(true, declined, "recover"));
        assertTrue(declined.errors.getFirst().contains("--keyfile"), declined.errors.toString());

        String kept = ok(true, "recover --keyfile " + key, code, NEW_MASTER, NEW_MASTER, GROUP, GROUP).recoveryCode();
        assertEquals(VaultCli.OK, run(false, new ScriptedTerminal(NEW_MASTER), "list", "--keyfile", key.toString()));
        ok(true, "recover", kept, MASTER, MASTER, "y", GROUP, GROUP);
        assertTrue(opensWith(MASTER), "the key file was removed on request");
    }

    @Test
    void aNewCodeNeedsTheMasterAndReplacesTheOldOne() {
        String code = init();
        ScriptedTerminal script = new ScriptedTerminal(MASTER);
        assertEquals(VaultCli.FAILED, run(false, script, "recovery-code", "new"));
        assertTrue(script.errors.getFirst().contains("needs a terminal"));
        assertEquals(VaultCli.FAILED, run(true, new ScriptedTerminal("not the master passphrase"), "recovery-code", "new"));

        ScriptedTerminal regenerated = ok(true, "recovery-code new", MASTER, GROUP, GROUP);
        String next = regenerated.recoveryCode();
        assertNotEquals(code, next);
        assertTrue(regenerated.output.stream().anyMatch(line -> line.startsWith("Recovery code 2 is set up")), regenerated.output.toString());
        assertTrue(ok(false, "recovery-code", MASTER).output.getFirst().contains("has recovery code 2"));
        assertEquals(VaultCli.FAILED, run(true, new ScriptedTerminal(code), "recover"), "the old code is replaced");
        ok(true, "recover", next, NEW_MASTER, NEW_MASTER, GROUP, GROUP);
    }

    /** A vault of format 5 updated by an unlock in a terminal: {M}, the recovery code is due from now on. */
    private Instant updatedVault() throws Exception {
        NewerFormats.format5(file(), kdf, MASTER);
        try (SqliteVault vault = SqliteVault.open(file(), kdf, new SecureRandom(), true);
             Secret master = Secret.fromPassphrase(MASTER.toCharArray())) {
            vault.unlockVault(master);
            return vault.recoveryCodeDue().orElseThrow();
        }
    }

    @Test
    void inATerminalTheCodeIsOfferedAtOnceAndTheCommandStopsIfDeclined() throws Exception {
        updatedVault();
        ScriptedTerminal declined = new ScriptedTerminal(MASTER, "n");
        assertEquals(VaultCli.RECOVERY_CODE_REQUIRED, run(true, declined, "list"));
        assertTrue(declined.output.stream().noneMatch(line -> line.contains("github.com")), "the command did nothing");
        assertTrue(declined.errors.getFirst().contains("hatch recovery-code new"), declined.errors.toString());
        assertEquals(VaultCli.RECOVERY_CODE_REQUIRED, run(true, new ScriptedTerminal(MASTER), "list"), "no answer is no");

        ScriptedTerminal accepted = ok(true, "list", MASTER, "", GROUP, GROUP); // Enter: yes
        assertTrue(accepted.output.stream().anyMatch(line -> line.contains("this code is the only way back")));
        assertTrue(accepted.output.stream().anyMatch(line -> line.contains("github.com")), "then the command goes on");
        ok(false, "list", MASTER); // done: no note, no question
        ok(true, "recover", accepted.recoveryCode(), NEW_MASTER, NEW_MASTER, GROUP, GROUP);
    }

    @Test
    void recoveryCodeNewCreatesTheMandatoryCodeWithoutASecondQuestion() throws Exception {
        updatedVault();
        ScriptedTerminal status = ok(false, "recovery-code", MASTER);
        assertTrue(status.output.getFirst().contains("has no recovery code yet"), status.output.toString());
        ScriptedTerminal created = ok(true, "recovery-code new", MASTER, GROUP, GROUP);
        assertTrue(created.prompts.stream().noneMatch(p -> p.startsWith("Create it now?")), created.prompts.toString());
        assertTrue(created.output.stream().anyMatch(line -> line.startsWith("Recovery code 1 is set up")), created.output.toString());
    }

    @Test
    void withoutATerminalTheGracePeriodEndsWithItsOwnExitCode() throws Exception {
        Instant since = updatedVault();
        String stopDate = java.time.format.DateTimeFormatter.ofPattern("yyyy-MM-dd").withZone(java.time.ZoneId.systemDefault())
                .format(since.plus(VaultCli.GRACE_PERIOD));

        clock = Clock.fixed(since.plus(Duration.ofDays(13)), ZoneOffset.UTC);
        ScriptedTerminal within = ok(false, "add other.example", MASTER);
        String option = new VaultHint(new VaultDirectory(dir), "vault", false).option();
        assertTrue(within.output.contains("This vault has no recovery code yet; run hatch recovery-code new" + option
                + " in a terminal. Scripted use stops on " + stopDate + "."), within.output.toString());
        assertTrue(within.output.stream().anyMatch(line -> line.startsWith("Added other.example")));

        clock = Clock.fixed(since.plus(VaultCli.GRACE_PERIOD).plusSeconds(1), ZoneOffset.UTC);
        for (String command : new String[] {"list", "add late.example"}) {
            ScriptedTerminal after = new ScriptedTerminal(MASTER);
            assertEquals(VaultCli.RECOVERY_CODE_REQUIRED, run(false, after, command.split(" ")), command);
            assertEquals("This vault has no recovery code yet; run hatch recovery-code new" + option + " in a terminal."
                    + " Scripted use stopped on " + stopDate + ". Nothing was changed.", after.errors.getFirst());
        }
        // a read-only copy is never stopped: reading works after the grace period
        Path copy = new VaultDirectory(dir).backup("vault", dir.resolve("backups"));
        try (SqliteVault vault = SqliteVault.open(copy, kdf, new SecureRandom(), false)) {
            ScriptedTerminal read = new ScriptedTerminal(MASTER);
            assertEquals(VaultCli.OK, new VaultCli(read, vault, new SecureRandom(), VaultHint.named("vault")).interactive(false)
                    .clock(clock).run(Arguments.parse(new String[] {"list"})), read.errors.toString());
            assertTrue(read.output.stream().anyMatch(line -> line.contains("other.example")));
        }
        // in a terminal it is offered, as always
        ok(true, "list", MASTER, "y", GROUP, GROUP);
        ok(false, "list", MASTER);
        try (SqliteVault vault = SqliteVault.open(file(), kdf, new SecureRandom(), false)) {
            assertEquals(VaultService.State.LOCKED, vault.state());
            assertTrue(vault.slots().recovery());
        }
    }
}
