package com.sam.key.cli;

import com.sam.key.FastTestKdf;
import com.sam.key.password.PasswordPolicy;
import com.sam.key.vault.SqliteVault;
import com.sam.key.vault.VaultService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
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

    // ---- stored passwords ----

    @Test
    void addStoredAsksTwiceAndGetShowsIt() {
        init();
        ScriptedTerminal added = spm("add shop.example --stored --user sam", MASTER, " stored pw ", " stored pw ");
        assertTrue(added.secrets.isEmpty(), "the typed password is not echoed");
        assertEquals(" stored pw ", spm("get shop --show", MASTER).secrets.getFirst(), "exactly as typed");

        assertEquals("The passwords do not match.", spm("add other --stored", MASTER, "a", "b").errors.getFirst());
        assertEquals("The password must not be empty.", spm("add other --stored", MASTER, "", "").errors.getFirst());
        assertTrue(spm("add other --stored --length 20", MASTER).errors.getFirst().contains("--length and --classes"));
        assertEquals(2, spm("list", MASTER).output.size(), "header + 1 entry: nothing else was added");
    }

    @Test
    void listShowsTheKind() {
        init();
        spm("add generated.example --length 20 --classes lud", MASTER);
        spm("add stored.example --stored", MASTER, "pw", "pw");
        ScriptedTerminal list = spm("list", MASTER);
        assertTrue(list.output.getFirst().contains("KIND"));
        assertTrue(list.output.get(1).contains("generated") && list.output.get(1).contains("20 · lud · 119 bits"), list.output.get(1));
        assertTrue(list.output.get(2).contains("stored"), list.output.get(2));
    }

    @Test
    void setPasswordReplacesAStoredPasswordOnly() {
        init();
        spm("add shop.example --stored", MASTER, "old pw", "old pw");
        spm("set-password shop", MASTER, "new pw", "new pw");
        assertEquals("new pw", spm("get shop --show", MASTER).secrets.getFirst());
        assertEquals("old pw", spm("get shop --show --previous 0", MASTER).secrets.getFirst());
        assertEquals("The passwords do not match.", spm("set-password shop", MASTER, "a", "b").errors.getFirst());

        spm("add github.com", MASTER);
        assertEquals("github.com has a generated password. Replace it with: spm rotate github.com",
                spm("set-password github", MASTER).errors.getFirst());
    }

    @Test
    void rotateAndGetWorkForStoredEntries() {
        init();
        spm("add shop.example --stored", MASTER, "old pw", "old pw");
        String fresh = spm("rotate shop --yes --show", MASTER).secrets.getFirst();
        assertEquals(PasswordPolicy.DEFAULT.length(), fresh.length(), "a stored entry gets the default policy");
        assertEquals(fresh, spm("get shop --show", MASTER).secrets.getFirst());
        assertEquals("old pw", spm("get shop --show --previous 0", MASTER).secrets.getFirst());
        assertTrue(spm("list", MASTER).output.get(1).contains("generated"));
    }

    // ---- CSV import and export ----

    private static final String CSV = """
            name,url,username,password,note
            GitHub,https://github.com,SAM,csv pw one,
            Bank,https://bank.example,jane,"csv, ""pw"" two",
            NoPassword,https://none.example,x,,
            """;

    private Path csvFile(String content) throws Exception {
        Path file = dir.resolve("export-" + System.nanoTime() + ".csv");
        Files.writeString(file, content);
        return file;
    }

    @Test
    void importCsvShowsWhatHappensAndAsks() throws Exception {
        init();
        spm("add github.com --stored --user sam", MASTER, "existing", "existing");
        Path file = csvFile(CSV.replace("GitHub", "github.com"));

        ScriptedTerminal dry = spm("import-csv " + file + " --dry-run", MASTER);
        assertTrue(dry.output.contains("Format: Chrome/Edge/Brave"), dry.output.toString());
        assertTrue(dry.output.contains("2 login(s); 1 already in the vault (same site and username); 1 row(s) skipped."), dry.output.toString());
        assertTrue(dry.output.contains("  github.com  ·  SAM  (duplicate, skipped)"), dry.output.toString());
        assertTrue(dry.output.contains("Dry run: 1 entry would be imported. Nothing changed."));
        assertTrue(dry.output.stream().noneMatch(line -> line.contains("csv pw")), "never a password");
        assertEquals(2, spm("list", MASTER).output.size());

        assertTrue(spm("import-csv " + file, MASTER, "n").output.contains("Nothing changed."));
        assertEquals(2, spm("list", MASTER).output.size());

        ScriptedTerminal imported = spm("import-csv " + file, MASTER, "y");
        assertTrue(imported.output.contains("Imported 1 entry, skipped 1 duplicate(s)."), imported.output.toString());
        assertEquals("csv, \"pw\" two", spm("get bank --show", MASTER).secrets.getFirst());

        ScriptedTerminal added = spm("import-csv " + file + " --duplicates add --yes", MASTER);
        assertTrue(added.output.contains("Imported 2 entries."), added.output.toString());
        assertEquals(5, spm("list", MASTER).output.size(), "header + 4");
        assertTrue(spm("import-csv " + file + " --yes", MASTER).output.contains("Nothing to import."));
    }

    @Test
    void importCsvRejectsBadInput() throws Exception {
        init();
        assertEquals("Duplicates must be skip or add",
                spm("import-csv " + csvFile(CSV) + " --duplicates maybe", MASTER).errors.getFirst());
        assertTrue(spm("import-csv " + dir.resolve("missing.csv"), MASTER).errors.getFirst().startsWith("There is no file"));
        ScriptedTerminal unknown = spm("import-csv " + csvFile("a,b\nsecret-cell,2\n"), MASTER);
        assertTrue(unknown.errors.getFirst().startsWith("Unrecognised CSV format"));
        assertFalse(unknown.errors.getFirst().contains("secret-cell"));
        assertTrue(spm("import-csv", MASTER).errors.getFirst().startsWith("Usage: spm import-csv"));
        assertEquals("The vault is empty.", spm("list", MASTER).output.getFirst());
    }

    @Test
    void exportCsvWritesAllPasswordsAfterConfirmation() throws Exception {
        init();
        String generated = spm("add github.com --user sam --url https://github.com --notes x --classes lud --show", MASTER)
                .secrets.getFirst();
        spm("add shop.example --stored --user jane", MASTER, "a \"quoted\", pw", "a \"quoted\", pw");
        Path file = dir.resolve("out").resolve("all.csv");
        Files.createDirectories(file.getParent());

        ScriptedTerminal refused = spm("export-csv " + file, "wrong name");
        assertTrue(refused.output.contains("Nothing exported."));
        assertTrue(refused.output.stream().anyMatch(line -> line.contains("ALL passwords") && line.contains("plain text")));
        assertFalse(Files.exists(file));

        ScriptedTerminal exported = spm("export-csv " + file, "vault", MASTER);
        assertTrue(exported.output.stream().anyMatch(line -> line.startsWith("Exported 2 entries")), exported.output.toString());
        if (file.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
        }
        String csv = Files.readString(file);
        assertTrue(csv.startsWith(com.sam.key.importer.CsvExport.HEADER + "\r\n"), csv);
        assertTrue(csv.contains("\"\",\"\",\"login\",\"github.com\",\"x\",\"\",\"0\",\"https://github.com\",\"sam\",\""
                + generated + "\",\"\"\r\n"), csv);
        assertTrue(csv.contains("\"a \"\"quoted\"\", pw\""), csv);

        assertTrue(spm("export-csv " + file + " --yes", MASTER).errors.getFirst().contains("exists already"), "never overwrites");

        // round trip into another vault: same passwords
        try (SqliteVault other = SqliteVault.open(dir.resolve("other.db"), new FastTestKdf(), new SecureRandom())) {
            ScriptedTerminal terminal = new ScriptedTerminal(MASTER, MASTER);
            new VaultCli(terminal, other, new SecureRandom(), "other").run(Arguments.parse(new String[]{"init"}));
            terminal = new ScriptedTerminal(MASTER);
            assertEquals(VaultCli.OK, new VaultCli(terminal, other, new SecureRandom(), "other")
                    .run(Arguments.parse(new String[]{"import-csv", file.toString(), "--yes"})), terminal.errors.toString());
            assertTrue(terminal.output.contains("Format: Bitwarden"), terminal.output.toString());
            terminal = new ScriptedTerminal(MASTER);
            new VaultCli(terminal, other, new SecureRandom()).run(Arguments.parse(new String[]{"get", "github.com", "--show"}));
            assertEquals(generated, terminal.secrets.getFirst());
            terminal = new ScriptedTerminal(MASTER);
            new VaultCli(terminal, other, new SecureRandom()).run(Arguments.parse(new String[]{"get", "shop", "--show"}));
            assertEquals("a \"quoted\", pw", terminal.secrets.getFirst());
        }
    }

    @Test
    void exportCsvNeedsTheNameOfTheVaultInUse() throws Exception {
        init();
        Path file = dir.resolve("work.csv");
        ScriptedTerminal terminal = new ScriptedTerminal("vault");
        new VaultCli(terminal, vault, new SecureRandom(), "work").run(Arguments.parse(new String[]{"export-csv", file.toString()}));
        assertTrue(terminal.output.contains("Nothing exported."), "this vault is called work");
        terminal = new ScriptedTerminal(MASTER);
        assertEquals(VaultCli.OK, new VaultCli(terminal, vault, new SecureRandom(), "work")
                .run(Arguments.parse(new String[]{"export-csv", file.toString(), "--yes"})));
        assertTrue(Files.readString(file).startsWith(com.sam.key.importer.CsvExport.HEADER));
    }

    // ---- master passphrase ----

    private static final String NEW_MASTER = "a brand new master passphrase";

    @Test
    void masterChangesThePassphraseButNoPassword() {
        init();
        String password = spm("add github.com --show", MASTER).secrets.getFirst();
        assertEquals("Wrong master passphrase.", spm("master", MASTER + "x").errors.getFirst());
        assertEquals("The passphrases do not match.", spm("master", MASTER, NEW_MASTER, NEW_MASTER + "x").errors.getFirst());
        assertTrue(spm("master", MASTER, "short", "short").errors.getFirst().contains("at least 12 characters"));

        ScriptedTerminal changed = spm("master", MASTER, NEW_MASTER, NEW_MASTER);
        assertTrue(changed.output.contains("Master passphrase changed. No password changed."), changed.output.toString());
        assertEquals("Wrong master passphrase.", spm("list", MASTER).errors.getFirst());
        assertEquals(password, spm("get github --show", NEW_MASTER).secrets.getFirst());
    }

    @Test
    void masterOfAKeyFileVaultNeedsTheKeyFile() {
        Path key = dir.resolve("vault.key");
        spm("keyfile new " + key);
        spm("init --keyfile " + key, MASTER, MASTER);
        assertEquals("This vault is protected with a key file. Add --keyfile <file>.", spm("master", MASTER).errors.getFirst());
        spm("master --keyfile " + key, MASTER, NEW_MASTER, NEW_MASTER);
        assertTrue(vault.requiresKeyFile());
        assertEquals("The vault is empty.", spm("list --keyfile " + key, NEW_MASTER).output.getFirst());
    }

    @Test
    void masterNeedsAVault() {
        assertEquals("There is no vault yet. Create one with: spm init", spm("master").errors.getFirst());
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
