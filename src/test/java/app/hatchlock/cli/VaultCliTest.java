package app.hatchlock.cli;

import app.hatchlock.FastTestKdf;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.crypto.Secret;
import app.hatchlock.vault.Entry;
import app.hatchlock.vault.EntryDraft;
import app.hatchlock.vault.SqliteVault;
import app.hatchlock.vault.VaultDirectory;
import app.hatchlock.vault.VaultService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.util.List;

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
        if (vault != null) { // null if the setup failed
            vault.close();
        }
    }

    /** Runs "hatch <args>" with the given terminal input. */
    private ScriptedTerminal hatch(String commandLine, String... input) {
        ScriptedTerminal terminal = new ScriptedTerminal(input);
        int exit = new VaultCli(terminal, vault, new SecureRandom()).run(Arguments.parse(commandLine.split(" ")));
        assertEquals(terminal.errors.isEmpty() ? VaultCli.OK : VaultCli.FAILED, exit, terminal.errors.toString());
        return terminal;
    }

    private void init() {
        hatch("init", MASTER, MASTER, ScriptedTerminal.GROUP, ScriptedTerminal.GROUP);
    }

    @Test
    void initCreatesTheVaultAndLocksAgain() {
        ScriptedTerminal terminal = hatch("init", MASTER, MASTER, ScriptedTerminal.GROUP, ScriptedTerminal.GROUP);
        assertTrue(terminal.errors.isEmpty(), terminal.errors.toString());
        assertEquals(VaultService.State.LOCKED, vault.state(), "every command ends locked");
        assertEquals("The vault already exists.", hatch("init").errors.getFirst());
        assertTrue(terminal.output.getFirst().endsWith("several random words are best. For a suggestion: hatch passphrase"),
                terminal.output.getFirst());
    }

    @Test
    void initRejectsMismatchAndShortPassphrases() {
        assertEquals("The passphrases do not match.", hatch("init", MASTER, MASTER + "x").errors.getFirst());
        assertTrue(hatch("init", "short", "short").errors.getFirst().contains("at least 12 characters"));
        assertEquals(VaultService.State.UNINITIALIZED, vault.state());
    }

    @Test
    void commandsNeedAVault() {
        assertEquals("There is no vault \"vault\" yet. Create it with: hatch init", hatch("list").errors.getFirst());
    }

    @Test
    void addThenGetShowsTheSamePassword() {
        init();
        ScriptedTerminal added = hatch("add github.com --user alice --url https://github.com --length 24 --classes lud --show", MASTER);
        assertTrue(added.errors.isEmpty(), added.errors.toString());
        String password = added.secrets.getFirst();
        assertTrue(password.matches("[a-zA-Z0-9]{24}"), password);
        assertTrue(added.output.stream().anyMatch(line -> line.startsWith("Token:    spm1:")));

        ScriptedTerminal got = hatch("get github", MASTER);
        assertEquals(password, got.secrets.getFirst());
        assertTrue(got.output.contains("github.com  ·  alice"));
    }

    @Test
    void wrongMasterIsReported() {
        init();
        assertEquals("Wrong master passphrase.", hatch("list", "wrong passphrase!").errors.getFirst());
    }

    @Test
    void listFiltersAndShowsPolicies() {
        init();
        hatch("add github.com --user alice", MASTER);
        hatch("add gitlab.com --user alice --length 40", MASTER);
        hatch("add bank.example --user jane --length 20 --classes lud", MASTER);

        ScriptedTerminal all = hatch("list", MASTER);
        assertEquals(4, all.output.size(), "header + 3 entries: " + all.output);
        assertTrue(all.output.get(1).startsWith("bank.example"), "sorted by site");
        assertTrue(all.output.get(1).contains("20 · lud · 119 bits"));

        ScriptedTerminal git = hatch("list git", MASTER);
        assertEquals(3, git.output.size(), "header + 2 entries");
        assertEquals("No entry matches \"nothing\".", hatch("list nothing", MASTER).output.getFirst());
    }

    @Test
    void ambiguousSearchAsksWhichEntry() {
        init();
        hatch("add github.com --user work", MASTER);
        hatch("add github.com --user private --show", MASTER);
        ScriptedTerminal terminal = hatch("get github --show", MASTER, "2");
        assertTrue(terminal.output.stream().anyMatch(line -> line.startsWith(" 1  github.com  ·  private   generated ")),
                terminal.output.toString());
        assertTrue(terminal.output.contains("github.com  ·  work"), "entry 2 (sorted by username) was chosen");
        assertEquals(1, terminal.secrets.size());
        assertFalse(hatch("get github", MASTER, "7").errors.isEmpty());
    }

    @Test
    void exactSiteMatchWins() {
        init();
        hatch("add git", MASTER);
        hatch("add github.com", MASTER);
        ScriptedTerminal terminal = hatch("get git --show", MASTER);
        assertTrue(terminal.output.contains("git"), "no choice needed: " + terminal.output);
    }

    @Test
    void rotateKeepsTheOldPasswordInTheHistory() {
        init();
        String old = hatch("add github.com --show", MASTER).secrets.getFirst();
        assertTrue(hatch("rotate github", MASTER, "n").output.contains("Nothing changed."));

        ScriptedTerminal rotated = hatch("rotate github --yes --show", MASTER);
        String fresh = rotated.secrets.getFirst();
        assertNotEquals(old, fresh);
        assertEquals(old, hatch("get github --previous 1 --show", MASTER).secrets.getFirst());
        assertEquals(fresh, hatch("get github --show", MASTER).secrets.getFirst());
        assertEquals("This entry has 1 previous password(s): --previous 1 to 1.", hatch("get github --previous 3", MASTER).errors.getFirst());
        assertEquals("--previous counts from 1, the most recent previous password.",
                hatch("get github --previous 0").errors.getFirst(), "checked before the master is asked for");
    }

    @Test
    void rotateKeepsThePolicyUnlessOverridden() {
        init();
        hatch("add pin.example --length 20 --classes d", MASTER);
        String rotated = hatch("rotate pin --yes --show", MASTER).secrets.getFirst();
        assertTrue(rotated.matches("[0-9]{20}"), rotated);
    }

    @Test
    void notesShowsTheNotesOfAnEntry() {
        init();
        hatch("add github.com --notes recovery-codes-in-the-safe", MASTER);
        ScriptedTerminal shown = hatch("notes github", MASTER);
        assertTrue(shown.output.contains("recovery-codes-in-the-safe"), shown.output.toString());
        assertTrue(shown.secrets.isEmpty(), "no password");
        hatch("add empty.example", MASTER);
        assertTrue(hatch("notes empty", MASTER).output.contains("This entry has no notes."));
    }

    @Test
    void removeAsksForConfirmation() {
        init();
        hatch("add github.com", MASTER);
        hatch("rm github", MASTER, "n");
        assertEquals(2, hatch("list", MASTER).output.size());
        hatch("rm github", MASTER, "y");
        assertEquals("The vault is empty.", hatch("list", MASTER).output.getFirst());
    }

    @Test
    void importsATokenOfTheCommandLineTool() {
        init();
        String token = hatch("add source.example", MASTER).output.stream()
                .filter(line -> line.startsWith("Token:")).findFirst().orElseThrow().substring(10);
        String password = hatch("get source --show", MASTER).secrets.getFirst();
        hatch("import copy.example " + token + " --user alice", MASTER);
        assertEquals(password, hatch("get copy.example --show", MASTER).secrets.getFirst());
        assertFalse(hatch("import broken.example spm1:broken", MASTER).errors.isEmpty());
    }

    @Test
    void passwordsAreMaskedByDefault() {
        init();
        hatch("add github.com", MASTER);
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
        assertFalse(hatch("add x --length 4", MASTER).errors.isEmpty());
        assertFalse(hatch("add x --classes q", MASTER).errors.isEmpty());
        assertFalse(hatch("get", MASTER).errors.isEmpty());
        assertFalse(hatch("nonsense").errors.isEmpty());
        assertEquals("Input ended unexpectedly.", hatch("list").errors.getFirst());
    }

    @Test
    void keyFileWorkflowChangesNoPassword() {
        init();
        String password = hatch("add github.com --show", MASTER).secrets.getFirst();
        Path key = dir.resolve("usb").resolve("vault.key");

        assertTrue(hatch("keyfile").output.getFirst().startsWith("This vault has no key file"));
        hatch("keyfile new " + key);
        assertTrue(key.toFile().exists());
        assertTrue(hatch("keyfile new " + key).errors.getFirst().contains("already exists"), "never overwritten");

        hatch("keyfile on " + key, MASTER);
        assertTrue(vault.requiresKeyFile());
        assertTrue(hatch("keyfile").output.getFirst().startsWith("This vault is protected with a key file"));

        assertEquals("This vault is protected with a key file. Add --keyfile <file>.", hatch("get github").errors.getFirst());
        assertEquals(password, hatch("get github --show --keyfile " + key, MASTER).secrets.getFirst(), "same password");

        Path other = dir.resolve("other.key");
        hatch("keyfile new " + other);
        assertEquals("Wrong key file - it does not belong to this vault.",
                hatch("get github --keyfile " + other, MASTER).errors.getFirst());

        hatch("keyfile off --keyfile " + key, MASTER);
        assertFalse(vault.requiresKeyFile());
        assertEquals(password, hatch("get github --show", MASTER).secrets.getFirst());
    }

    @Test
    void initWithKeyFile() {
        Path key = dir.resolve("vault.key");
        hatch("keyfile new " + key);
        hatch("init --keyfile " + key, MASTER, MASTER, ScriptedTerminal.GROUP, ScriptedTerminal.GROUP);
        assertTrue(vault.requiresKeyFile());
        hatch("add a.example --keyfile " + key, MASTER);
        assertEquals(2, hatch("list --keyfile " + key, MASTER).output.size());
        assertFalse(hatch("init --keyfile " + dir.resolve("missing.key"), MASTER, MASTER, ScriptedTerminal.GROUP, ScriptedTerminal.GROUP).errors.isEmpty());
    }

    // ---- stored passwords ----

    @Test
    void addStoredAsksTwiceAndGetShowsIt() {
        init();
        ScriptedTerminal added = hatch("add shop.example --stored --user alice", MASTER, " stored pw ", " stored pw ");
        assertTrue(added.secrets.isEmpty(), "the typed password is not echoed");
        assertEquals(" stored pw ", hatch("get shop --show", MASTER).secrets.getFirst(), "exactly as typed");

        assertEquals("The passwords do not match.", hatch("add other --stored", MASTER, "a", "b").errors.getFirst());
        assertEquals("The password must not be empty.", hatch("add other --stored", MASTER, "", "").errors.getFirst());
        assertTrue(hatch("add other --stored --length 20", MASTER).errors.getFirst().contains("--length, --classes and --show"));
        assertEquals(2, hatch("list", MASTER).output.size(), "header + 1 entry: nothing else was added");
    }

    @Test
    void listShowsTheKind() {
        init();
        hatch("add generated.example --length 20 --classes lud", MASTER);
        hatch("add stored.example --stored", MASTER, "pw", "pw");
        ScriptedTerminal list = hatch("list", MASTER);
        assertTrue(list.output.getFirst().contains("KIND"));
        assertTrue(list.output.get(1).contains("generated") && list.output.get(1).contains("20 · lud · 119 bits"), list.output.get(1));
        assertTrue(list.output.get(2).contains("saved"), list.output.get(2));
    }

    @Test
    void setPasswordReplacesAStoredPasswordOnly() {
        init();
        hatch("add shop.example --stored", MASTER, "old pw", "old pw");
        hatch("set-password shop", MASTER, "new pw", "new pw");
        assertEquals("new pw", hatch("get shop --show", MASTER).secrets.getFirst());
        assertEquals("old pw", hatch("get shop --show --previous 1", MASTER).secrets.getFirst());
        assertEquals("The passwords do not match.", hatch("set-password shop", MASTER, "a", "b").errors.getFirst());

        hatch("add github.com", MASTER);
        assertEquals("github.com has a generated password. Replace it with: hatch rotate github.com",
                hatch("set-password github", MASTER).errors.getFirst());
    }

    @Test
    void rotateAndGetWorkForStoredEntries() {
        init();
        hatch("add shop.example --stored", MASTER, "old pw", "old pw");
        String fresh = hatch("rotate shop --yes --show", MASTER).secrets.getFirst();
        assertEquals(PasswordPolicy.DEFAULT.length(), fresh.length(), "a stored entry gets the default policy");
        assertEquals(fresh, hatch("get shop --show", MASTER).secrets.getFirst());
        assertEquals("old pw", hatch("get shop --show --previous 1", MASTER).secrets.getFirst());
        assertTrue(hatch("list", MASTER).output.get(1).contains("generated"));
    }

    // ---- CSV import and export ----

    private static final String CSV = """
            name,url,username,password,note
            GitHub,https://github.com,ALICE,csv pw one,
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
        hatch("add github.com --stored --user alice", MASTER, "existing", "existing");
        Path file = csvFile(CSV.replace("GitHub", "github.com"));

        ScriptedTerminal dry = hatch("import-csv " + file + " --dry-run", MASTER);
        assertTrue(dry.output.contains("Format: Chrome/Edge/Brave"), dry.output.toString());
        assertTrue(dry.output.contains("2 login(s); 1 already in the vault (same account); 1 row(s) skipped."), dry.output.toString());
        assertTrue(dry.output.contains("  github.com  ·  ALICE  (duplicate, skipped)"), dry.output.toString());
        int notTakenOver = dry.output.indexOf("Not taken over:");
        assertTrue(notTakenOver >= 0, dry.output.toString());
        assertEquals("  Rows without a password: 1 row", dry.output.get(notTakenOver + 1));
        assertTrue(dry.output.contains("Dry run: 1 entry would be imported. Nothing changed."));
        assertTrue(dry.output.stream().noneMatch(line -> line.contains("csv pw")), "never a password");
        assertEquals(2, hatch("list", MASTER).output.size());

        assertTrue(hatch("import-csv " + file, MASTER, "n").output.contains("Nothing changed."));
        assertEquals(2, hatch("list", MASTER).output.size());

        ScriptedTerminal imported = hatch("import-csv " + file, MASTER, "y");
        assertTrue(imported.output.contains("Imported 1 entry, skipped 1 duplicate(s)."), imported.output.toString());
        assertEquals("csv, \"pw\" two", hatch("get bank --show", MASTER).secrets.getFirst());

        ScriptedTerminal added = hatch("import-csv " + file + " --duplicates add --yes", MASTER);
        assertTrue(added.output.contains("Imported 2 entries."), added.output.toString());
        assertEquals(5, hatch("list", MASTER).output.size(), "header + 4");
        assertTrue(hatch("import-csv " + file + " --yes", MASTER).output.contains("Nothing to import."));
    }

    @Test
    void importAKeePassDatabaseWithPasswordAndKeyFile() throws Exception {
        init();
        byte[] key = new byte[32];
        key[0] = 7;
        Path keyFile = dir.resolve("db.keyx");
        Files.write(keyFile, key);
        Path file = dir.resolve("db.kdbx");
        Files.write(file, app.hatchlock.importer.KdbxTestFiles.database("kp pw", key, 10, false));

        ScriptedTerminal dry = hatch("import " + file + " --key-file " + keyFile + " --dry-run", "kp pw", MASTER);
        assertTrue(dry.output.contains("Format: KeePass (KDBX 4)"), dry.output.toString());
        assertTrue(dry.output.contains("2 entries; 0 already in the vault (same account); 1 item(s) skipped."),
                dry.output.toString());
        assertTrue(dry.output.stream().anyMatch(line -> line.startsWith("Deriving the key")), dry.output.toString());
        assertTrue(dry.output.stream().noneMatch(line -> line.contains("kdbx-password")), "never a password");

        assertEquals("The password or key file does not open this KeePass database. If it needs a YubiKey or OnlyKey"
                        + " (challenge-response), remove that in KeePassXC for the import, or save a copy without it.",
                hatch("import " + file + " --dry-run", "kp pw", MASTER).errors.getFirst(), "without its key file");

        ScriptedTerminal imported = hatch("import " + file + " --key-file " + keyFile, "kp pw", MASTER, "y");
        assertTrue(imported.output.contains("Imported 2 entries."), imported.output.toString());
        assertTrue(imported.output.stream().noneMatch(line -> line.contains("plain text")), "the file is encrypted");
        assertEquals("kdbx-password", hatch("get mail --show", MASTER).secrets.getFirst());

        assertTrue(hatch("import-csv " + csvFile(CSV) + " --key-file " + keyFile, MASTER).errors.getFirst()
                .contains("--key-file"), "only for a KeePass database");
    }

    @Test
    void importCsvRejectsBadInput() throws Exception {
        init();
        assertEquals("Duplicates must be skip or add",
                hatch("import-csv " + csvFile(CSV) + " --duplicates maybe", MASTER).errors.getFirst());
        assertTrue(hatch("import-csv " + dir.resolve("missing.csv"), MASTER).errors.getFirst().startsWith("There is no file"));
        ScriptedTerminal unknown = hatch("import-csv " + csvFile("a,b\nsecret-cell,2\n"), MASTER);
        assertTrue(unknown.errors.getFirst().startsWith("Unrecognised CSV format"));
        assertFalse(unknown.errors.getFirst().contains("secret-cell"));
        assertTrue(hatch("import-csv", MASTER).errors.getFirst().startsWith("Usage: hatch import-csv"));
        assertEquals("The vault is empty.", hatch("list", MASTER).output.getFirst());
    }

    @Test
    void exportCsvWritesAllPasswordsAfterConfirmation() throws Exception {
        init();
        ScriptedTerminal added = hatch("add github.com --user alice --url https://github.com --notes x --classes lud --show", MASTER);
        String generated = added.secrets.getFirst();
        String token = added.output.stream().filter(line -> line.startsWith("Token:")).findFirst().orElseThrow()
                .substring("Token:".length()).strip();
        hatch("add shop.example --stored --user jane", MASTER, "a \"quoted\", pw", "a \"quoted\", pw");
        Path file = dir.resolve("out").resolve("all.csv");
        Files.createDirectories(file.getParent());

        ScriptedTerminal refused = hatch("export-csv " + file, "wrong name");
        assertTrue(refused.output.contains("Nothing exported."));
        assertTrue(refused.output.stream().anyMatch(line -> line.contains("ALL passwords") && line.contains("plain text")));
        assertFalse(Files.exists(file));

        ScriptedTerminal exported = hatch("export-csv " + file, "vault", MASTER);
        assertTrue(exported.output.stream().anyMatch(line -> line.startsWith("Exported 2 entries")), exported.output.toString());
        if (file.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
        }
        String csv = Files.readString(file);
        assertTrue(csv.startsWith(app.hatchlock.importer.CsvExport.HEADER + "\r\n"), csv);
        assertTrue(csv.contains("\"\",\"\",\"login\",\"github.com\",\"x\",\"hatchlock-token: " + token
                + "\",\"0\",\"https://github.com\",\"alice\",\"" + generated + "\",\"\"\r\n"), csv);
        assertTrue(csv.contains("\"a \"\"quoted\"\", pw\""), csv);

        assertTrue(hatch("export-csv " + file + " --yes", MASTER).errors.getFirst().contains("exists already"), "never overwrites");

        // round trip into another vault: same passwords
        try (SqliteVault other = SqliteVault.open(dir.resolve("other.db"), new FastTestKdf(), new SecureRandom())) {
            ScriptedTerminal terminal = new ScriptedTerminal(MASTER, MASTER, ScriptedTerminal.GROUP, ScriptedTerminal.GROUP);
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
        assertTrue(Files.readString(file).startsWith(app.hatchlock.importer.CsvExport.HEADER));
    }

    private static final String EXPORT_PASSPHRASE = "export passphrase for the backup";

    /** Runs "hatch <args>" with a low scrypt work factor for encrypted exports. */
    private ScriptedTerminal hatchFast(VaultService target, String commandLine, String... input) {
        ScriptedTerminal terminal = new ScriptedTerminal(input);
        int exit = new VaultCli(terminal, target, new SecureRandom()).exportWorkFactor(10)
                .run(Arguments.parse(commandLine.split(" ")));
        assertEquals(terminal.errors.isEmpty() ? VaultCli.OK : VaultCli.FAILED, exit, terminal.errors.toString());
        return terminal;
    }

    @Test
    void exportEncryptsWithAPassphraseAndImportCsvOpensTheFile() throws Exception {
        init();
        String generated = hatch("add github.com --user alice --show", MASTER).secrets.getFirst();
        hatch("add shop.example --stored --user jane", MASTER, "saved pw", "saved pw");
        Path file = dir.resolve("all.csv.age");

        assertEquals("The passphrases do not match.",
                hatchFast(vault, "export " + file, MASTER, EXPORT_PASSPHRASE, EXPORT_PASSPHRASE + "x").errors.getFirst());
        assertTrue(hatchFast(vault, "export " + file, MASTER, "too short", "too short").errors.getFirst()
                .startsWith("The export passphrase needs at least 12 characters"));
        assertFalse(Files.exists(file));

        ScriptedTerminal exported = hatchFast(vault, "export " + file, MASTER, EXPORT_PASSPHRASE, EXPORT_PASSPHRASE);
        assertTrue(exported.output.stream().anyMatch(line -> line.startsWith("Exported 2 entries") && line.contains("age")),
                exported.output.toString());
        assertTrue(exported.output.stream().anyMatch(line -> line.contains("hatch passphrase")), "suggestion hint");
        if (file.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
        }
        byte[] bytes = Files.readAllBytes(file);
        assertTrue(new String(bytes, 0, 32, java.nio.charset.StandardCharsets.US_ASCII).startsWith("age-encryption.org/v1\n-> scrypt "));
        assertFalse(new String(bytes, java.nio.charset.StandardCharsets.ISO_8859_1).contains(generated), "encrypted");
        assertTrue(hatchFast(vault, "export " + file, MASTER).errors.getFirst().contains("exists already"), "never overwrites");

        // wrong passphrase: nothing imported, the master is not even asked
        assertTrue(hatch("import-csv " + file + " --yes", "wrong passphrase").errors.getFirst().startsWith("Wrong passphrase"));

        // the same vault: the deleted generated entry comes back as a generated one
        hatch("rm github --yes", MASTER);
        ScriptedTerminal restored = hatch("import-csv " + file + " --yes", EXPORT_PASSPHRASE, MASTER);
        assertTrue(restored.output.contains("Imported 1 entry (1 restored as generated), skipped 1 duplicate(s)."),
                restored.output.toString());
        assertFalse(restored.output.stream().anyMatch(line -> line.contains("plain text")), "no plain text file to delete");
        assertEquals(Entry.Kind.GENERATED, generatedEntry(vault, "github.com").kind());
        assertEquals(generated, hatch("get github.com --show", MASTER).secrets.getFirst());

        // another vault: the same passwords, saved (its data key cannot derive the token)
        try (SqliteVault other = SqliteVault.open(dir.resolve("other.db"), new FastTestKdf(), new SecureRandom())) {
            hatchFast(other, "init", MASTER, MASTER, ScriptedTerminal.GROUP, ScriptedTerminal.GROUP);
            ScriptedTerminal imported = hatchFast(other, "import-csv " + file + " --yes", EXPORT_PASSPHRASE, MASTER);
            assertTrue(imported.output.contains("Imported 2 entries."), imported.output.toString());
            assertEquals(generated, hatchFast(other, "get github.com --show", MASTER).secrets.getFirst());
            assertEquals("saved pw", hatchFast(other, "get shop --show", MASTER).secrets.getFirst());
            hatchFast(other, "list", MASTER); // unlock to look at the kinds
        }
    }

    private static Entry generatedEntry(VaultService target, String site) throws Exception {
        target.unlockVault(Secret.fromPassphrase(MASTER.toCharArray()));
        try {
            return target.entries().stream().filter(e -> e.draft().site().equals(site)).findFirst().orElseThrow();
        } finally {
            target.lockVault();
        }
    }

    @Test
    void theCompleteExportIsTheDefaultAndHatchImportReadsItBack() throws Exception {
        init();
        String generated = hatch("add github.com --user alice --show", MASTER).secrets.getFirst();
        hatch("new --kind card Visa --notes personal", MASTER);
        Path file = dir.resolve("all.json.age");
        ScriptedTerminal exported = hatchFast(vault, "export " + file, MASTER, EXPORT_PASSPHRASE, EXPORT_PASSPHRASE);
        assertTrue(exported.output.stream().anyMatch(line -> line.startsWith("Exported 2 entries")
                && line.contains("complete Bitwarden JSON encrypted with age") && line.contains("Attachments")),
                exported.output.toString());

        Path plain = dir.resolve("all-plain");
        hatch("export " + plain + " --plain --format json", "vault", MASTER);
        assertTrue(Files.readString(plain).startsWith("{\"encrypted\":false"));
        assertTrue(Files.readString(plain).contains(generated));
        assertTrue(hatch("export " + dir.resolve("x") + " --format xml", MASTER).errors.getFirst().contains("--format"));

        hatch("rm github --yes", MASTER);
        hatch("rm Visa --yes", MASTER);
        ScriptedTerminal dryRun = hatch("import " + file + " --dry-run", EXPORT_PASSPHRASE, MASTER);
        assertTrue(dryRun.output.contains("Format: Hatchlock (complete export)"), dryRun.output.toString());
        assertTrue(dryRun.output.stream().anyMatch(line -> line.contains("Visa") && line.contains("[card]")), dryRun.output.toString());
        ScriptedTerminal restored = hatch("import " + file + " --yes", EXPORT_PASSPHRASE, MASTER);
        assertTrue(restored.output.contains("Imported 2 entries (1 restored as generated)."), restored.output.toString());
        assertEquals(generated, hatch("get github.com --show", MASTER).secrets.getFirst());
        assertTrue(hatch("list", MASTER).output.stream().anyMatch(line -> line.contains("Visa")));

        // the old command reads it too, and the token import still takes two arguments
        ScriptedTerminal again = hatch("import-csv " + plain + " --dry-run", MASTER);
        assertTrue(again.output.contains("Dry run: 0 entries would be imported. Nothing changed."), again.output.toString());
        assertTrue(hatch("import " + plain + " --user x", MASTER).errors.getFirst().contains("hatch import <site> <token>"));
    }

    @Test
    void aSelectionExportsOnlyTheChosenEntriesAndAnotherVaultImportsExactlyThose() throws Exception {
        init();
        String github = hatch("add github.com --user alice --show", MASTER).secrets.getFirst();
        hatch("add gitlab.example --stored --user bob", MASTER, "gitlab pw", "gitlab pw");
        hatch("add shop.example --stored --user jane", MASTER, "shop pw", "shop pw");
        hatch("new --kind card Visa --notes personal", MASTER);
        hatch("tag add shop --tag family", MASTER);
        hatch("tag add Visa --tag family", MASTER);
        hatch("favorite gitlab on", MASTER);
        hatch("reprompt Visa on", MASTER);

        // --select: every word; the entries are shown and confirmed first
        Path git = dir.resolve("git.json.age");
        ScriptedTerminal declined = hatchFast(vault, "export " + git + " --select git", MASTER, "n");
        assertTrue(declined.output.contains("The export holds these 2 entries:"), declined.output.toString());
        assertTrue(declined.output.contains("  github.com  (alice)"), declined.output.toString());
        assertTrue(declined.output.contains("  gitlab.example  (bob)"), declined.output.toString());
        assertTrue(declined.output.contains("Nothing exported."));
        assertFalse(Files.exists(git));
        ScriptedTerminal exported = hatchFast(vault, "export " + git + " --select git", MASTER, "y", EXPORT_PASSPHRASE, EXPORT_PASSPHRASE);
        assertTrue(exported.output.stream().anyMatch(line -> line.startsWith("Exported 2 entries")
                && line.contains("selected entries, complete Bitwarden JSON encrypted with age")), exported.output.toString());
        assertTrue(exported.output.stream().anyMatch(line -> line.contains("not a backup")), exported.output.toString());
        if (git.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(git)));
        }
        assertTrue(hatchFast(vault, "export " + git + " --select git --yes", MASTER).errors.getFirst().contains("exists already"),
                "never overwrites");

        // --tag (with a re-prompt entry: the master is asked again) and --favorites
        Path family = dir.resolve("family.json.age");
        ScriptedTerminal tagged = hatchFast(vault, "export " + family + " --tag Family --yes", MASTER, EXPORT_PASSPHRASE,
                EXPORT_PASSPHRASE, MASTER);
        assertTrue(tagged.output.stream().anyMatch(line -> line.startsWith("Exported 2 entries")), tagged.output.toString());
        Path favorites = dir.resolve("favorites.json.age");
        ScriptedTerminal favs = hatchFast(vault, "export " + favorites + " --favorites --yes", MASTER, EXPORT_PASSPHRASE, EXPORT_PASSPHRASE);
        assertTrue(favs.output.contains("The export holds this entry:"), favs.output.toString());
        assertTrue(hatchFast(vault, "export " + dir.resolve("none.age") + " --tag nothing", MASTER).output
                .contains("No entry matches this selection. Nothing exported. See the entries with: hatch list"));

        // always encrypted and complete; words only after --select
        assertTrue(hatch("export " + dir.resolve("p.json") + " --select git --plain", MASTER).errors.getFirst()
                .startsWith("A selection is always exported encrypted"));
        assertTrue(hatch("export " + dir.resolve("p.csv") + " --tag family --format csv", MASTER).errors.getFirst()
                .startsWith("A selection is always the complete export"));
        assertTrue(hatch("export " + dir.resolve("w.age") + " github", MASTER).errors.getFirst().startsWith("Usage: hatch export"));
        assertTrue(hatch("export " + dir.resolve("w.age") + " --select", MASTER).errors.getFirst().startsWith("--select needs"));
        assertFalse(Files.exists(dir.resolve("p.json")));

        // another vault gets exactly these entries
        try (SqliteVault other = SqliteVault.open(dir.resolve("other.db"), new FastTestKdf(), new SecureRandom())) {
            hatchFast(other, "init", MASTER, MASTER, ScriptedTerminal.GROUP, ScriptedTerminal.GROUP);
            ScriptedTerminal imported = hatchFast(other, "import " + git + " --yes", EXPORT_PASSPHRASE, MASTER);
            assertTrue(imported.output.contains("Imported 2 entries."), imported.output.toString());
            assertEquals(github, hatchFast(other, "get github.com --show", MASTER).secrets.getFirst());
            assertEquals("gitlab pw", hatchFast(other, "get gitlab --show", MASTER).secrets.getFirst());
            List<String> listed = hatchFast(other, "list", MASTER).output;
            assertTrue(listed.stream().noneMatch(line -> line.contains("shop") || line.contains("Visa")), listed.toString());
            ScriptedTerminal second = hatchFast(other, "import " + family + " --yes", EXPORT_PASSPHRASE, MASTER);
            assertTrue(second.output.contains("Imported 2 entries."), second.output.toString());
            assertEquals(4, hatchFast(other, "list", MASTER).output.size() - 1, "a header and four entries");
        }
    }

    @Test
    void hatchImportOpensAPasswordProtectedBitwardenExport() throws Exception {
        init();
        Path file = dir.resolve("bitwarden_encrypted_export.json");
        Files.write(file, app.hatchlock.importer.BitwardenEncryptedTest.bytes(
                app.hatchlock.importer.BitwardenEncryptedTest.pbkdf2Export("bitwarden pw", 5000)));
        ScriptedTerminal wrong = hatch("import " + file + " --yes", "wrong");
        assertTrue(wrong.errors.getFirst().contains("Wrong password"), wrong.errors.toString());
        ScriptedTerminal imported = hatch("import " + file + " --yes", "bitwarden pw", MASTER);
        assertTrue(imported.output.contains("This is an encrypted Bitwarden export (password protected)."));
        assertTrue(imported.output.contains("Format: Bitwarden JSON"), imported.output.toString());
        assertTrue(imported.output.contains("Imported 1 entry."), imported.output.toString());
        assertEquals("pässwörd 😀", hatch("get Encrypted --show", MASTER).secrets.getFirst());
    }

    @Test
    void exportPlainIsTheSameAsExportCsv() throws Exception {
        init();
        hatch("add shop.example --stored --user jane", MASTER, "saved pw", "saved pw");
        Path file = dir.resolve("plain.csv");
        assertTrue(hatch("export " + file + " --plain", "wrong name").output.contains("Nothing exported."));
        hatch("export " + file + " --plain", "vault", MASTER);
        assertTrue(Files.readString(file).startsWith(app.hatchlock.importer.CsvExport.HEADER));
        assertTrue(Files.readString(file).contains("\"saved pw\""));
    }

    // ---- master passphrase ----

    private static final String NEW_MASTER = "a brand new master passphrase";

    @Test
    void masterChangesThePassphraseButNoPassword() {
        init();
        String password = hatch("add github.com --show", MASTER).secrets.getFirst();
        assertEquals("Wrong master passphrase.", hatch("master", MASTER + "x").errors.getFirst());
        assertEquals("The passphrases do not match.", hatch("master", MASTER, NEW_MASTER, NEW_MASTER + "x").errors.getFirst());
        assertTrue(hatch("master", MASTER, "short", "short").errors.getFirst().contains("at least 12 characters"));

        ScriptedTerminal changed = hatch("master", MASTER, NEW_MASTER, NEW_MASTER);
        assertTrue(changed.output.contains("Master passphrase changed. No password changed."), changed.output.toString());
        assertTrue(changed.output.contains("Choose the new master passphrase - several random words are best; if you forget"
                + " it, only the recovery code brings you back in. For a suggestion: hatch passphrase"), changed.output.toString());
        assertEquals("Wrong master passphrase.", hatch("list", MASTER).errors.getFirst());
        assertEquals(password, hatch("get github --show", NEW_MASTER).secrets.getFirst());
    }

    @Test
    void masterRefusesTheSamePassphraseAndChangesNothing() {
        init();
        ScriptedTerminal same = hatch("master", MASTER, MASTER, MASTER); // the helper checks: exit code FAILED
        assertEquals(List.of("The new master passphrase is the same as the current one."), same.errors);
        assertFalse(same.output.toString().contains("Changing the master passphrase"), same.output.toString());
        assertEquals("The vault is empty.", hatch("list", MASTER).output.getFirst());
    }

    @Test
    void masterTreatsUnicodeNormalisationVariantsAsTheSamePassphrase() {
        String composed = "café au lait sous la pluie"; // é as one code point (NFC)
        String decomposed = "café au lait sous la pluie"; // e + combining acute (NFD)
        hatch("init", composed, composed, ScriptedTerminal.GROUP, ScriptedTerminal.GROUP);
        ScriptedTerminal same = hatch("master", composed, decomposed, decomposed);
        assertEquals(List.of("The new master passphrase is the same as the current one."), same.errors);
        assertEquals("The vault is empty.", hatch("list", decomposed).output.getFirst());
    }

    @Test
    void masterOfAKeyFileVaultNeedsTheKeyFile() {
        Path key = dir.resolve("vault.key");
        hatch("keyfile new " + key);
        hatch("init --keyfile " + key, MASTER, MASTER, ScriptedTerminal.GROUP, ScriptedTerminal.GROUP);
        assertEquals("This vault is protected with a key file. Add --keyfile <file>.", hatch("master", MASTER).errors.getFirst());
        hatch("master --keyfile " + key, MASTER, NEW_MASTER, NEW_MASTER);
        assertTrue(vault.requiresKeyFile());
        assertEquals("The vault is empty.", hatch("list --keyfile " + key, NEW_MASTER).output.getFirst());
    }

    @Test
    void masterNeedsAVault() {
        assertEquals("There is no vault \"vault\" yet. Create it with: hatch init", hatch("master").errors.getFirst());
    }

    // ---- review fixes: validation before the master, duplicates, search, import, clipboard ----

    @Test
    void invalidPolicyOptionsFailBeforeTheMasterIsAskedFor() {
        init();
        hatch("add github.com", MASTER);
        // no terminal input: an error about the master prompt ("Input ended") would mean it was asked for
        assertTrue(hatch("add x --length 4").errors.getFirst().startsWith("Length must be between"));
        assertTrue(hatch("add x --classes q").errors.getFirst().contains("q"));
        assertEquals("--length must be between 8 and 128.", hatch("rotate github --length 4").errors.getFirst());
        assertEquals("--length must be between 8 and 128.", hatch("rotate github --length 200").errors.getFirst());
        assertTrue(hatch("rotate github --classes q").errors.getFirst().contains("q"));
        assertTrue(hatch("rotate github --length 8 --classes d").errors.getFirst().startsWith("Policy is too weak"));
        assertEquals("Use either --show or --copy.", hatch("get github --show --copy").errors.getFirst());
    }

    @Test
    void addWarnsAboutAnEntryForTheSameAccount() {
        init();
        hatch("add github.com --user alice", MASTER);
        ScriptedTerminal declined = hatch("add GitHub.com --user ALICE", MASTER, "n");
        assertTrue(declined.output.contains("The vault already has an entry for github.com  ·  alice."),
                "names the existing entry, not what was typed: " + declined.output);
        assertTrue(declined.output.contains("Nothing changed."));
        assertEquals(2, hatch("list", MASTER).output.size(), "header + 1");

        assertTrue(hatch("add github.com --user alice", MASTER, "y").errors.isEmpty());
        assertTrue(hatch("add github.com --user alice --yes", MASTER).errors.isEmpty(), "--yes: no question");
        assertEquals(4, hatch("list", MASTER).output.size(), "header + 3");
        assertTrue(hatch("add github.com --user other", MASTER).errors.isEmpty(), "another account: no question");

        ScriptedTerminal stored = hatch("add github.com --user alice --stored", MASTER, "n");
        assertTrue(stored.output.contains("The vault already has 3 entries for github.com  ·  alice."), stored.output.toString());
        assertTrue(stored.output.contains("Nothing changed."), "asked before the password");
        assertTrue(hatch("add github.com --user alice --stored --yes", MASTER, "pw", "pw").errors.isEmpty());
    }

    @Test
    void severalSearchWordsMustAllMatch() {
        init();
        hatch("add github.com --user alice", MASTER);
        hatch("add gitlab.com --user alice", MASTER);
        hatch("add github.com --user work --notes office", MASTER);
        assertEquals(3, hatch("list git alice", MASTER).output.size(), "header + 2");
        ScriptedTerminal office = hatch("list hub office", MASTER);
        assertEquals(2, office.output.size(), office.output.toString());
        assertTrue(office.output.get(1).contains("work"));
        assertEquals("No entry matches \"lab work\".", hatch("list lab work", MASTER).output.getFirst());
        assertTrue(hatch("get github work --show", MASTER).output.contains("github.com  ·  work"), "no choice needed");
    }

    @Test
    void importAsksForTheMasterOnlyOnce() {
        init();
        app.hatchlock.PasswordManager manager = new app.hatchlock.PasswordManager(new FastTestKdf(), new SecureRandom());
        String token;
        String expected;
        try (app.hatchlock.crypto.Secret master = app.hatchlock.crypto.Secret.fromPassphrase(MASTER.toCharArray());
             app.hatchlock.PasswordManager.GeneratedPassword generated = manager.generate(master, PasswordPolicy.DEFAULT,
                     app.hatchlock.crypto.KdfParameters.MINIMUM, 1).getFirst()) {
            token = app.hatchlock.token.TokenCodec.encode(generated.token());
            expected = new String(generated.password().characters());
        }
        ScriptedTerminal imported = hatch("import foreign.example " + token, MASTER); // a second prompt would end the input
        assertTrue(imported.errors.isEmpty(), imported.errors.toString());
        assertEquals(expected, hatch("get foreign --show", MASTER).secrets.getFirst());
        assertEquals("Wrong master passphrase.", hatch("import again.example " + token, MASTER + "x").errors.getFirst());
    }

    /** A clipboard in memory; {@code replacement} simulates the user copying something else meanwhile. */
    private static class FakeClipboard implements Clipboard {
        String content = "";
        String replacement;
        int clears;

        @Override
        public void write(char[] text) {
            content = new String(text);
        }

        @Override
        public char[] read() {
            if (replacement != null) {
                content = replacement;
            }
            return content.toCharArray();
        }

        @Override
        public void clear() {
            clears++;
            content = "";
        }
    }

    private ScriptedTerminal hatchWithClipboard(FakeClipboard clipboard, String commandLine, String... input) {
        ScriptedTerminal terminal = new ScriptedTerminal(input);
        new VaultCli(terminal, vault, new SecureRandom(), VaultHint.named("vault"), () -> clipboard, java.time.Duration.ZERO)
                .run(Arguments.parse(commandLine.split(" ")));
        return terminal;
    }

    @Test
    void copyPutsThePasswordOnTheClipboardAndClearsIt() {
        init();
        String password = hatch("add github.com --show", MASTER).secrets.getFirst();
        hatch("rotate github --yes", MASTER);

        FakeClipboard clipboard = new FakeClipboard() {
            @Override
            public void clear() {
                assertEquals(password, content, "it held the password until it was cleared");
                super.clear();
            }
        };
        ScriptedTerminal copied = hatchWithClipboard(clipboard, "get github --copy --previous 1", MASTER);
        assertTrue(copied.errors.isEmpty(), copied.errors.toString());
        assertTrue(copied.secrets.isEmpty(), "not printed");
        assertTrue(copied.output.contains("Clipboard cleared."), copied.output.toString());
        assertEquals(1, clipboard.clears);
        assertEquals("", clipboard.content);
        assertEquals(VaultService.State.LOCKED, vault.state());

        FakeClipboard changed = new FakeClipboard();
        changed.replacement = "something the user copied";
        ScriptedTerminal kept = hatchWithClipboard(changed, "get github --copy", MASTER);
        assertTrue(kept.output.contains("The clipboard has changed meanwhile - left as it is."), kept.output.toString());
        assertEquals(0, changed.clears);
        assertEquals("something the user copied", changed.content);
    }

    @Test
    void anUnreadableClipboardIsClearedAnyway() {
        init();
        hatch("add github.com", MASTER);
        FakeClipboard unreadable = new FakeClipboard() {
            @Override
            public char[] read() {
                return null; // e.g. the clipboard tool failed
            }
        };
        ScriptedTerminal copied = hatchWithClipboard(unreadable, "get github --copy", MASTER);
        assertEquals(1, unreadable.clears);
        assertEquals("", unreadable.content);
        assertTrue(copied.output.getLast().startsWith("Clipboard cleared without checking it first"), copied.output.toString());
    }

    @Test
    void dataCannotSendEscapeSequencesToTheTerminal() throws Exception {
        init();
        hatch("add x --user alice", MASTER);
        vault.unlockVault(Secret.fromPassphrase(MASTER.toCharArray()));
        Entry entry = vault.entries().getFirst();
        vault.update(entry.id(), new EntryDraft("evil\u001b]0;owned\u0007.example", "", "alice\u009b2J", ""));
        vault.lockVault();

        String listed = String.join("\n", hatch("list", MASTER).output);
        assertTrue(listed.contains("evil?]0;owned?.example") && listed.contains("alice?2J"), listed);
        String shown = String.join("\n", hatch("get evil", MASTER).output);
        assertTrue(shown.contains("evil?]0;owned?.example  ·  alice?2J"), shown);
        assertFalse((listed + shown).chars().anyMatch(c -> c < 0x20 && c != '\n' || c >= 0x7F && c <= 0x9F));

        assertEquals("a?b?c?d\ne", Printable.keepingLineBreaks("a\u001bb\rc\u0085d\ne"));
        assertEquals("a?b", Printable.of("a\nb"));
    }

    /** Invisible formatting characters could make one site look like another. */
    @Test
    void invisibleFormattingCharactersAreReplaced() {
        assertEquals("?moc.evil", Printable.of("‮moc.evil"), "bidi override");
        assertEquals("a?b?c?d?e", Printable.of("a⁦b⁩c​d﻿e"), "isolates, zero width, BOM");
        assertEquals("a?b?c", Printable.keepingLineBreaks("a b c"), "line and paragraph separator");
        assertEquals("tag?", Printable.of("tag󠁁"), "a supplementary tag character, as one placeholder");
        assertEquals("grüße, 日本, 😀", Printable.of("grüße, 日本, 😀"), "everything else stays");

        char[] secret = "p‮w󠁁d".toCharArray();
        Printable.replaceInPlace(secret);
        assertEquals("p?w??d", new String(secret));
    }

    /** Entries that look the same in the list are told apart by kind, password and date. */
    @Test
    void thePickerShowsWhatTellsEntriesApart() {
        init();
        hatch("add github.com --user alice --length 20", MASTER);
        hatch("add github.com --user alice --yes --stored", MASTER, "a saved password", "a saved password");
        ScriptedTerminal picked = hatch("get github", MASTER, "2");
        String today = java.time.format.DateTimeFormatter.ofPattern("yyyy-MM-dd").withZone(java.time.ZoneId.systemDefault())
                .format(java.time.Instant.now());
        List<String> lines = picked.output.stream().filter(line -> line.matches(" [12]  .*")).toList();
        assertEquals(2, lines.size(), picked.output.toString());
        assertTrue(lines.stream().anyMatch(line -> line.contains("github.com  ·  alice   generated 20 · luds")
                && line.endsWith("updated " + today)), lines.toString());
        assertTrue(lines.stream().anyMatch(line -> line.contains("github.com  ·  alice   saved password, updated " + today)),
                lines.toString());
    }

    @Test
    void hintsNameTheVaultAndHowToSelectIt() throws Exception {
        VaultDirectory folder = new VaultDirectory(dir);
        VaultHint missing = new VaultHint(folder, "work", false);
        assertEquals("There is no vault \"work\" in " + folder.path() + " yet. Create it with: hatch init --vault "
                + folder.fileOf("work"), missing.noVaultMessage());
        Files.createFile(folder.fileOf("job"));
        assertEquals("There is no vault \"work\" in " + folder.path() + " yet. Create it with: hatch init --vault "
                + folder.fileOf("work") + "\nVaults there: job. Open one with e.g.: hatch list --vault " + folder.fileOf("job"),
                missing.noVaultMessage());
        assertTrue(new VaultHint(folder, "work", true).noVaultMessage().endsWith("hatch list --vault job"));
        assertEquals(" --vault work", new VaultHint(folder, "work", true).option());
        assertEquals("", new VaultHint(folder, "vault", true).option());

        ScriptedTerminal terminal = new ScriptedTerminal(MASTER, MASTER, ScriptedTerminal.GROUP, ScriptedTerminal.GROUP);
        new VaultCli(terminal, vault, new SecureRandom(), new VaultHint(folder, "vault", false)).run(
                Arguments.parse(new String[]{"init"}));
        assertEquals("Add an entry with: hatch add <site> --user <name> --vault " + folder.fileOf("vault"), terminal.output.getLast());
    }

    @Test
    void copyWithoutAClipboardToolFailsBeforeTheMaster() {
        init();
        ScriptedTerminal terminal = new ScriptedTerminal(); // no input: the master is never asked for
        int exit = new VaultCli(terminal, vault, new SecureRandom(), VaultHint.named("vault"), () -> {
            throw new IllegalStateException("No clipboard tool found.");
        }, java.time.Duration.ZERO).run(Arguments.parse(new String[]{"get", "github", "--copy"}));
        assertEquals(VaultCli.FAILED, exit);
        assertEquals("No clipboard tool found.", terminal.errors.getFirst());
    }

    @Test
    void newKeyFileNeedsNoVault() {
        Path key = dir.resolve("first.key");
        ScriptedTerminal terminal = new ScriptedTerminal();
        assertTrue(NewKeyFile.isRequested(Arguments.parse(new String[]{"keyfile", "new", key.toString()})));
        assertFalse(NewKeyFile.isRequested(Arguments.parse(new String[]{"keyfile", "on", key.toString()})));
        assertEquals(VaultCli.OK, NewKeyFile.run(terminal, new SecureRandom(), Arguments.parse(new String[]{"keyfile", "new", key.toString()})));
        assertTrue(Files.isRegularFile(key));
        assertEquals(VaultCli.FAILED, NewKeyFile.run(terminal, new SecureRandom(), Arguments.parse(new String[]{"keyfile", "new", key.toString()})));
        assertTrue(terminal.errors.getFirst().contains("already exists"));
        assertEquals(VaultService.State.UNINITIALIZED, vault.state());
    }

    @Test
    void keyFileStatusDoesNotOverpromise() {
        init();
        String text = String.join(" ", hatch("keyfile").output);
        assertTrue(text.contains("Copies and backups made before you added it still open with the master"), text);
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
        assertThrows(IllegalArgumentException.class, () -> Arguments.parse(new String[]{"--cli"}), "the old flag is gone");
        assertThrows(IllegalArgumentException.class, () -> Arguments.parse(new String[]{"get", "--bogus"}));
        assertThrows(IllegalArgumentException.class, () -> Arguments.parse(new String[]{"add", "x", "--user"}));
        assertThrows(IllegalArgumentException.class, () -> Arguments.parse(new String[]{"add", "x", "--length", "abc"}).intValue("--length", 1));
    }
}
