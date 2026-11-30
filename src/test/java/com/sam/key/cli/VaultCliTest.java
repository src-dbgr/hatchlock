package com.sam.key.cli;

import com.sam.key.FastTestKdf;
import com.sam.key.vault.SqliteVault;
import com.sam.key.vault.VaultService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.security.SecureRandom;

import static org.junit.jupiter.api.Assertions.*;

class VaultCliTest {

    private static final String MASTER = "a long master passphrase";

    @TempDir
    Path dir;

    private SqliteVault vault;

    @BeforeEach
    void open() {
        vault = SqliteVault.open(dir.resolve("vault.db"), new FastTestKdf(), new SecureRandom());
    }

    @AfterEach
    void close() {
        vault.close();
    }

    /** Runs "spm <args>" with the given terminal input. */
    private ScriptedTerminal spm(String commandLine, String... input) {
        ScriptedTerminal terminal = new ScriptedTerminal(input);
        int exit = new VaultCli(terminal, vault, new SecureRandom()).run(Arguments.parse(commandLine.split(" ")));
        assertEquals(terminal.errors.isEmpty() ? VaultCli.OK : VaultCli.FAILED, exit, terminal.errors.toString());
        return terminal;
    }

    private void init() {
        spm("init", MASTER, MASTER);
    }

    @Test
    void initCreatesTheVaultAndLocksAgain() {
        ScriptedTerminal terminal = spm("init", MASTER, MASTER);
        assertTrue(terminal.errors.isEmpty(), terminal.errors.toString());
        assertEquals(VaultService.State.LOCKED, vault.state(), "every command ends locked");
        assertEquals("The vault already exists.", spm("init").errors.getFirst());
    }

    @Test
    void initRejectsMismatchAndShortPassphrases() {
        assertEquals("The passphrases do not match.", spm("init", MASTER, MASTER + "x").errors.getFirst());
        assertTrue(spm("init", "short", "short").errors.getFirst().contains("at least 12 characters"));
        assertEquals(VaultService.State.UNINITIALIZED, vault.state());
    }

    @Test
    void commandsNeedAVault() {
        assertEquals("There is no vault yet. Create one with: spm init", spm("list").errors.getFirst());
    }

    @Test
    void addThenGetShowsTheSamePassword() {
        init();
        ScriptedTerminal added = spm("add github.com --user sam --url https://github.com --length 24 --classes lud --show", MASTER);
        assertTrue(added.errors.isEmpty(), added.errors.toString());
        String password = added.secrets.getFirst();
        assertTrue(password.matches("[a-zA-Z0-9]{24}"), password);
        assertTrue(added.output.stream().anyMatch(line -> line.startsWith("Token:    spm1:")));

        ScriptedTerminal got = spm("get github", MASTER);
        assertEquals(password, got.secrets.getFirst());
        assertTrue(got.output.contains("github.com  ·  sam"));
    }

    @Test
    void wrongMasterIsReported() {
        init();
        assertEquals("Wrong master passphrase.", spm("list", "wrong passphrase!").errors.getFirst());
    }

    @Test
    void listFiltersAndShowsPolicies() {
        init();
        spm("add github.com --user sam", MASTER);
        spm("add gitlab.com --user sam --length 40", MASTER);
        spm("add bank.example --user jane --length 20 --classes lud", MASTER);

        ScriptedTerminal all = spm("list", MASTER);
        assertEquals(4, all.output.size(), "header + 3 entries: " + all.output);
        assertTrue(all.output.get(1).startsWith("bank.example"), "sorted by site");
        assertTrue(all.output.get(1).contains("20 · lud · 119 bits"));

        ScriptedTerminal git = spm("list git", MASTER);
        assertEquals(3, git.output.size(), "header + 2 entries");
        assertEquals("No entry matches \"nothing\".", spm("list nothing", MASTER).output.getFirst());
    }

    @Test
    void ambiguousSearchAsksWhichEntry() {
        init();
        spm("add github.com --user work", MASTER);
        spm("add github.com --user private --show", MASTER);
        ScriptedTerminal terminal = spm("get github --show", MASTER, "2");
        assertTrue(terminal.output.contains(" 1  github.com  ·  private"));
        assertTrue(terminal.output.contains("github.com  ·  work"), "entry 2 (sorted by username) was chosen");
        assertEquals(1, terminal.secrets.size());
        assertFalse(spm("get github", MASTER, "7").errors.isEmpty());
    }

    @Test
    void exactSiteMatchWins() {
        init();
        spm("add git", MASTER);
        spm("add github.com", MASTER);
        ScriptedTerminal terminal = spm("get git --show", MASTER);
        assertTrue(terminal.output.contains("git"), "no choice needed: " + terminal.output);
    }

    @Test
    void rotateKeepsTheOldPasswordInTheHistory() {
        init();
        String old = spm("add github.com --show", MASTER).secrets.getFirst();
        assertTrue(spm("rotate github", MASTER, "n").output.contains("Nothing changed."));

        ScriptedTerminal rotated = spm("rotate github --yes --show", MASTER);
        String fresh = rotated.secrets.getFirst();
        assertNotEquals(old, fresh);
        assertEquals(old, spm("get github --previous 0 --show", MASTER).secrets.getFirst());
        assertEquals(fresh, spm("get github --show", MASTER).secrets.getFirst());
        assertEquals("This entry has 1 previous password(s).", spm("get github --previous 3", MASTER).errors.getFirst());
    }

    @Test
    void rotateKeepsThePolicyUnlessOverridden() {
        init();
        spm("add pin.example --length 20 --classes d", MASTER);
        String rotated = spm("rotate pin --yes --show", MASTER).secrets.getFirst();
        assertTrue(rotated.matches("[0-9]{20}"), rotated);
    }

    @Test
    void removeAsksForConfirmation() {
        init();
        spm("add github.com", MASTER);
        spm("rm github", MASTER, "n");
        assertEquals(2, spm("list", MASTER).output.size());
        spm("rm github", MASTER, "y");
        assertEquals("The vault is empty.", spm("list", MASTER).output.getFirst());
    }

    @Test
    void importsATokenOfTheCommandLineTool() {
        init();
        String token = spm("add source.example", MASTER).output.stream()
                .filter(line -> line.startsWith("Token:")).findFirst().orElseThrow().substring(10);
        String password = spm("get source --show", MASTER).secrets.getFirst();
        spm("import copy.example " + token + " --user sam", MASTER);
        assertEquals(password, spm("get copy.example --show", MASTER).secrets.getFirst());
        assertFalse(spm("import broken.example spm1:broken", MASTER).errors.isEmpty());
    }

    @Test
    void passwordsAreMaskedByDefault() {
        init();
        spm("add github.com", MASTER);
        // ScriptedTerminal records the value; masking is the terminal's job - here we check the flag is passed
        ScriptedTerminal masked = new ScriptedTerminal(MASTER) {
            @Override
            public void secret(String label, char[] value, boolean isMasked) {
                assertTrue(isMasked);
                super.secret(label, value, isMasked);
            }
        };
        new VaultCli(masked, vault, new SecureRandom()).run(Arguments.parse(new String[]{"get", "github"}));
        assertEquals(1, masked.secrets.size());
    }

    @Test
    void invalidInputIsReportedNotThrown() {
        init();
        assertFalse(spm("add x --length 4", MASTER).errors.isEmpty());
        assertFalse(spm("add x --classes q", MASTER).errors.isEmpty());
        assertFalse(spm("get", MASTER).errors.isEmpty());
        assertFalse(spm("nonsense").errors.isEmpty());
        assertEquals("Input ended unexpectedly.", spm("list").errors.getFirst());
    }

    @Test
    void keyFileWorkflowChangesNoPassword() {
        init();
        String password = spm("add github.com --show", MASTER).secrets.getFirst();
        Path key = dir.resolve("usb").resolve("vault.key");

        assertTrue(spm("keyfile").output.getFirst().startsWith("This vault has no key file"));
        spm("keyfile new " + key);
        assertTrue(key.toFile().exists());
        assertTrue(spm("keyfile new " + key).errors.getFirst().contains("already exists"), "never overwritten");

        spm("keyfile on " + key, MASTER);
        assertTrue(vault.requiresKeyFile());
        assertTrue(spm("keyfile").output.getFirst().startsWith("This vault is protected with a key file"));

        assertEquals("This vault is protected with a key file. Add --keyfile <file>.", spm("get github").errors.getFirst());
        assertEquals(password, spm("get github --show --keyfile " + key, MASTER).secrets.getFirst(), "same password");

        Path other = dir.resolve("other.key");
        spm("keyfile new " + other);
        assertEquals("Wrong key file - it does not belong to this vault.",
                spm("get github --keyfile " + other, MASTER).errors.getFirst());

        spm("keyfile off --keyfile " + key, MASTER);
        assertFalse(vault.requiresKeyFile());
        assertEquals(password, spm("get github --show", MASTER).secrets.getFirst());
    }

    @Test
    void initWithKeyFile() {
        Path key = dir.resolve("vault.key");
        spm("keyfile new " + key);
        spm("init --keyfile " + key, MASTER, MASTER);
        assertTrue(vault.requiresKeyFile());
        spm("add a.example --keyfile " + key, MASTER);
        assertEquals(2, spm("list --keyfile " + key, MASTER).output.size());
        assertFalse(spm("init --keyfile " + dir.resolve("missing.key"), MASTER, MASTER).errors.isEmpty());
    }

    @Test
    void argumentsAreParsedStrictly() {
        Arguments args = Arguments.parse(new String[]{"get", "my", "bank", "--previous", "2", "--show", "--vault", "/x.db"});
        assertEquals("get", args.command());
        assertEquals("my bank", args.rest());
        assertEquals(2, args.intValue("--previous", -1));
        assertTrue(args.flag("--show"));
        assertEquals("/x.db", args.value("--vault").orElseThrow());
        assertEquals("", Arguments.parse(new String[0]).command(), "no command = web app");
        assertEquals("token", Arguments.parse(new String[]{"--cli"}).command(), "old --cli still works");
        assertThrows(IllegalArgumentException.class, () -> Arguments.parse(new String[]{"get", "--bogus"}));
        assertThrows(IllegalArgumentException.class, () -> Arguments.parse(new String[]{"add", "x", "--user"}));
        assertThrows(IllegalArgumentException.class, () -> Arguments.parse(new String[]{"add", "x", "--length", "abc"}).intValue("--length", 1));
    }
}
