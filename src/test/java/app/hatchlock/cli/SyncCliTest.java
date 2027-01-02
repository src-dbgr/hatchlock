package app.hatchlock.cli;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.vault.EntryDraft;
import app.hatchlock.vault.SqliteVault;
import app.hatchlock.vault.SwitchableVault;
import app.hatchlock.vault.TestVaults;
import app.hatchlock.vault.VaultDirectory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** {@code hatch sync} (concept folder-sync 9.4). Every command opens the vault anew, as a process does. */
class SyncCliTest {

    private static final String MASTER = "a long master passphrase";
    private static final String NEXT = "a new master passphrase";
    private static final SecureRandom RANDOM = new SecureRandom();

    @TempDir
    Path dir;
    private Path cloud;

    private record Run(int code, ScriptedTerminal terminal) {
        String text() {
            return String.join("\n", terminal.output);
        }

        String errors() {
            return String.join("\n", terminal.errors);
        }

        Run ok() {
            assertEquals(VaultCli.OK, code, () -> errors() + "\n" + text());
            return this;
        }

        Run failed(String why) {
            assertEquals(VaultCli.FAILED, code, this::text);
            assertTrue(errors().contains(why), this::errors);
            return this;
        }

        Run says(String what) {
            assertTrue(text().contains(what), this::text);
            return this;
        }
    }

    @BeforeEach
    void aVaultOnTheMac() throws Exception {
        cloud = Files.createDirectories(dir.resolve("cloud"));
        Files.createDirectories(folder("mac").path());
        try (SqliteVault vault = SqliteVault.open(folder("mac").fileOf("vault"), new FastTestKdf(), RANDOM)) {
            TestVaults.create(vault, master());
            vault.add(new EntryDraft("a.example", "", "user", "first"), PasswordPolicy.DEFAULT);
        }
    }

    private static Secret master() {
        return Secret.fromPassphrase(MASTER.toCharArray());
    }

    private VaultDirectory folder(String computer) {
        return new VaultDirectory(dir.resolve(computer));
    }

    /** One {@code hatch sync …}; the master passphrase is typed first. */
    private Run sync(String computer, List<String> typed, String... words) {
        return sync(computer, true, typed, words);
    }

    private Run sync(String computer, String... words) {
        return sync(computer, List.of(), words);
    }

    private Run sync(String computer, boolean interactive, List<String> typed, String... words) {
        return sync(computer, MASTER, interactive, typed, words);
    }

    private Run sync(String computer, String master, boolean interactive, List<String> typed, String... words) {
        ScriptedTerminal terminal = new ScriptedTerminal(Stream.concat(Stream.of(master), typed.stream()).toArray(String[]::new));
        try (SqliteVault vault = SqliteVault.open(folder(computer).fileOf("vault"), new FastTestKdf(), RANDOM, interactive)) {
            int code = new VaultCli(terminal, vault, RANDOM, new VaultHint(folder(computer), "vault", false))
                    .interactive(interactive).run(arguments(words));
            return new Run(code, terminal);
        }
    }

    private static Arguments arguments(String... words) {
        return Arguments.parse(Stream.concat(Stream.of("sync"), Arrays.stream(words)).toArray(String[]::new));
    }

    private Run join(String computer, String master, List<String> typed, String... words) {
        ScriptedTerminal terminal = new ScriptedTerminal(Stream.concat(Stream.of(master), typed.stream()).toArray(String[]::new));
        VaultDirectory directory = folder(computer);
        try (SwitchableVault vault = SwitchableVault.withoutBackgroundSync(directory, "vault", new FastTestKdf(), RANDOM)) {
            int code = SyncCli.join(terminal, true, new VaultHint(directory, "vault", false), vault, arguments(
                    Stream.concat(Stream.of("join", cloud.resolve("family").toString(), "--label", computer),
                            Arrays.stream(words)).toArray(String[]::new)));
            return new Run(code, terminal);
        }
    }

    private void twoComputers() {
        sync("mac", "enable", cloud.toString(), "family", "--label", "mac", "--yes").ok();
        join("pc", MASTER, List.of()).ok();
    }

    private void edit(String computer, String notes) throws Exception {
        Thread.sleep(3); // a later "updated"
        try (SqliteVault vault = SqliteVault.open(folder(computer).fileOf("vault"), new FastTestKdf(), RANDOM)) {
            vault.unlockVault(master());
            vault.update(vault.entries().getFirst().id(), new EntryDraft("a.example", "", "user", notes));
        }
    }

    private List<String> notes(String computer) throws Exception {
        try (SqliteVault vault = SqliteVault.open(folder(computer).fileOf("vault"), new FastTestKdf(), RANDOM)) {
            vault.unlockVault(master());
            return vault.entries().stream().map(entry -> entry.draft().notes()).sorted().toList();
        }
    }

    private List<Path> files() throws Exception {
        try (Stream<Path> files = Files.list(cloud.resolve("family"))) {
            return files.filter(file -> file.toString().endsWith(".hlsync")).sorted().toList();
        }
    }

    // ---- set up, sync, look

    @Test
    void enableAsksForTheNameAndSaysWhatTheFolderWillHoldBeforeItAsks() throws Exception {
        Run refused = sync("mac", List.of("MacBook", "n"), "enable", cloud.toString(), "family").ok();
        refused.says("complete encrypted copies").says("Nothing changed.");
        try (Stream<Path> made = Files.list(cloud)) {
            assertEquals(List.of(), made.toList());
        }
        sync("mac", List.of("MacBook", "y"), "enable", cloud.toString(), "family").ok()
                .says("This computer now syncs the vault").says("up to date");
        assertEquals(1, files().size());
        sync("mac", "status").ok().says("This computer: MacBook").says(cloud.toRealPath().resolve("family").toString());
        sync("mac", "enable", cloud.toString(), "family", "--label", "x", "--yes").ok().says("Nothing was set up anew");
        assertEquals(1, files().size(), "no second id");
    }

    @Test
    void editsGoFromOneComputerToTheOtherAndBack() throws Exception {
        twoComputers();
        assertEquals(List.of("first"), notes("pc"));
        assertEquals(2, files().size(), "the new computer's file is out when join returns");
        sync("mac", "now").ok().says("1 other computer syncs this vault");
        sync("mac", "devices").ok().says("\"mac\"").says("(this computer)").says("\"pc\"").says("not confirmed here").says("latest state from").says("by its clock");

        edit("pc", "by pc");
        sync("pc", "status").ok().says("may not be in the folder yet");
        sync("pc", "now").ok();
        sync("mac", "now").ok().says("0 new, 1 changed, 0 deleted entry.");
        assertEquals(List.of("by pc"), notes("mac"));
    }

    @Test
    void anEntryChangedOnBothIsListedWithBothVersionsKept() throws Exception {
        twoComputers();
        sync("mac", "conflicts").ok().says("No entry was changed on two computers");
        edit("pc", "by pc");
        edit("mac", "by mac");
        sync("pc", "now").ok();
        sync("mac", "now").ok().says("1 entry was changed on two computers. No change was lost");
        sync("mac", "conflicts").ok().says("a.example (user)").says("the other version is the entry itself");
        assertEquals(List.of("by mac", "by pc"), notes("mac"));
    }

    @Test
    void whatSyncsNeedsATerminalAndChangesNothingWithoutOne() throws Exception {
        for (String[] words : List.of(new String[]{"now"}, new String[]{"leave", "--yes"},
                new String[]{"enable", cloud.toString(), "--label", "mac", "--yes"})) {
            sync("mac", false, List.of(), words).failed("needs a terminal");
        }
        try (Stream<Path> made = Files.list(cloud)) {
            assertEquals(List.of(), made.toList());
        }
        sync("mac", false, List.of(), "status").ok().says("does not sync the vault");
    }

    @Test
    void wrongUsageIsSaidBeforeThePassphraseIsAskedFor() {
        for (String[] words : List.of(new String[]{"nonsense"}, new String[]{"enable"}, new String[]{"now", "x"},
                new String[]{"now", "--at-once"}, new String[]{"ignore"}, new String[]{"ignore", "x", "--yes"}, new String[]{"rekeyed", "x"},
                new String[]{"rekeyed", "--yes"}, new String[]{"now", "--new-keyfile", "x"}, new String[]{"status", "--label", "x"}, new String[]{"now", "--file", "x"})) {
            Run run = sync("mac", words);
            assertEquals(VaultCli.USAGE, run.code(), String.join(" ", words));
            assertEquals(List.of(), run.terminal().prompts);
        }
    }

    @Test
    void aMissingFolderIsAProblemAndNotASuccess() throws Exception {
        sync("mac", "now").failed("does not sync the vault");
        sync("mac", "enable", dir.resolve("nowhere").toString(), "--label", "mac", "--yes").failed("nowhere");
        sync("mac", "enable", cloud.toString(), "family", "--label", "", "--yes").failed("1 to 48 bytes");
        twoComputers();
        Files.move(cloud, dir.resolve("gone"));
        Run again = sync("mac", "enable", cloud.toString(), "family", "--label", "mac", "--yes").failed("Cannot use the folder");
        assertFalse(again.errors().contains("hatch sync leave"), again.errors());
        Run run = sync("mac", "now").failed("The sync folder cannot be opened");
        assertFalse(run.text().contains("up to date"), run.text());
    }

    @Test
    void aFileThatIsNotTakenInIsNamedAndNothingIsCalledUpToDate() throws Exception {
        twoComputers();
        Path pc = files().stream().filter(file -> !file.getFileName().toString().startsWith(deviceOf("mac"))).findFirst().orElseThrow();
        byte[] content = Files.readAllBytes(pc);
        content[content.length - 1] ^= 1;
        Files.write(pc, content);
        Run run = sync("mac", "now").failed("not everything there could be taken in").says("Files that need a look:").says(pc.getFileName() + ": damaged");
        assertFalse(run.text().contains("up to date"), run.text());
    }

    @Test
    void junkInTheFolderDoesNotMakeASyncIncomplete() throws Exception {
        twoComputers();
        Files.writeString(cloud.resolve("family").resolve("notes.txt"), "nothing of ours");
        sync("mac", "now").ok().says("not a file of Hatchlock").says("up to date");
    }

    @Test
    void somethingElseUnderAComputersNameDoesNotHideItsEdit() throws Exception {
        twoComputers();
        sync("mac", "now").ok();
        Path pc = cloud.resolve("family").resolve(deviceOf("pc") + ".hlsync");
        Files.delete(pc);
        Files.writeString(pc, "junk");
        sync("mac", "now").failed("not everything there could be taken in").says(pc.getFileName() + ": not a file of Hatchlock");
    }

    // ---- the folder of the others

    @Test
    void enableNeverMakesASecondFolderForAVaultThatSyncs() throws Exception {
        twoComputers();
        edit("pc", "by pc");
        // without a name the present one counts, not that of the vault here
        sync("pc", "enable", cloud.toString(), "--label", "pc", "--yes").ok().says("Nothing was set up anew");
        sync("pc", "enable", cloud.toString(), "other", "--label", "pc", "--yes").failed("already syncs through").failed("hatch sync leave");
        Path second = Files.createDirectories(dir.resolve("second"));
        sync("pc", "enable", second.toString(), "--label", "pc", "--yes").failed("already syncs through");
        sync("mac", "now").ok();
        assertEquals(List.of("by pc"), notes("mac"));
        onlyOneFolder();
    }

    @Test
    void enableAfterALeaveFindsTheFolderOfTheOthersOrSaysThatItIsNot() throws Exception {
        twoComputers();
        sync("pc", "now").ok();
        sync("pc", "leave", "--yes").ok();
        sync("pc", "enable", cloud.toString(), "--label", "pc", "--yes").failed("or this one did before: \"mac\"");
        sync("pc", "enable", cloud.resolve("family").toString(), "--label", "pc", "--yes").failed("is itself the folder");
        onlyOneFolder();
        sync("pc", List.of("n"), "enable", cloud.toString(), "typo", "--label", "pc").ok().says("no change reaches them")
                .says("Nothing changed.");
        onlyOneFolder();
        edit("pc", "by pc");
        sync("pc", "enable", cloud.toString(), "family", "--label", "pc", "--yes").ok();
        sync("mac", "now").ok();
        assertEquals(List.of("by pc"), notes("mac"));
    }

    private void onlyOneFolder() throws Exception {
        try (Stream<Path> made = Files.walk(cloud).filter(Files::isDirectory)) {
            assertEquals(2, made.count(), "the sync folder and the vault's in it");
        }
    }

    private String deviceOf(String label) {
        return sync("mac", "devices").terminal().output.stream().filter(line -> line.contains('"' + label + '"'))
                .findFirst().orElseThrow().substring(0, 8);
    }

    // ---- leave

    @Test
    void leaveBringsTheLastEditToTheOthersAndKeepsTheVault() throws Exception {
        twoComputers();
        edit("pc", "last words");
        sync("pc", List.of("n"), "leave").ok().says("Nothing changed.");
        sync("pc", "status").ok().says("This computer: pc");
        sync("pc", List.of("y"), "leave").ok().says("no longer syncs");
        sync("pc", "status").ok().says("does not sync the vault");
        assertEquals(List.of("last words"), notes("pc"));
        sync("mac", "now").ok();
        assertEquals(List.of("last words"), notes("mac"));
        assertFalse(sync("mac", "devices").ok().text().contains("\"pc\""));
    }

    @Test
    void leaveWithoutTheFolderFailsAndAtOnceWorks() throws Exception {
        twoComputers();
        Files.move(cloud, dir.resolve("gone"));
        sync("pc", "leave", "--yes").failed("still syncs the vault").failed("--at-once");
        sync("pc", "status").ok().says("This computer: pc");
        sync("pc", "leave", "--at-once", "--yes").ok().says("may miss the last changes").says("no longer syncs");
        sync("pc", "status").ok().says("does not sync the vault");
        assertEquals(List.of("first"), notes("pc"));
    }

    // ---- remove another computer

    @Test
    void removeTakesTheLastChangesInFirstAndTheOtherComputerStops() throws Exception {
        twoComputers();
        edit("pc", "by pc");
        sync("pc", "now").ok();
        sync("mac", List.of("n"), "devices", "remove", "pc").ok().says("re-key").says("Nothing changed.");
        sync("mac", List.of("y"), "devices", "remove", "pc").ok().says("Removed \"pc\"");
        assertEquals(List.of("by pc"), notes("mac"));
        assertFalse(sync("mac", "devices").ok().text().contains("\"pc\""));
        Run learns = sync("pc", "devices", "remove", "mac", "--yes", "--at-once").failed("was removed from the sync");
        assertEquals(1, learns.terminal().errors.size());
        sync("pc", "now").failed("was removed from the sync on another computer");
        sync("pc", "status").ok().says("was removed from the sync on another computer");
        Run refused = sync("pc", "devices", "remove", "mac", "--yes", "--at-once").failed("was removed from the sync");
        assertEquals(1, refused.terminal().errors.size());
        sync("pc", "leave", "--at-once", "--yes").ok();
        sync("mac", "devices", "remove", "mac", "--yes").failed("No other computer");
    }

    @Test
    void removeStopsIfTheLastChangesCannotBeTakenInUnlessToldOtherwise() throws Exception {
        twoComputers();
        sync("mac", "now").ok();
        String pc = deviceOf("pc");
        Path file = cloud.resolve("family").resolve(pc + ".hlsync");
        byte[] content = Files.readAllBytes(file);
        content[content.length - 1] ^= 1;
        Files.write(file, content);
        sync("mac", "devices", "remove", pc, "--yes").failed("Nothing was removed");
        sync("mac", "devices").ok().says("\"pc\"");
        sync("mac", "devices", "remove", pc, "--yes", "--at-once").ok().says("could not be taken in: what it holds is then ignored")
                .says("Removed \"pc\"");
        sync("mac", "now").ok().says("up to date"); // its file stays there, and nobody reads it
        assertFalse(sync("mac", "devices").ok().text().contains("\"pc\""));
        assertEquals(VaultCli.USAGE, sync("mac", "devices", "rm", "pc").code());
        sync("mac", "devices", "remove", pc, "--yes").failed("No other computer");
        sync("mac", false, List.of(), "devices", "remove", pc).failed("needs a terminal");
    }

    @Test
    void anAbsentFileMayStillBeOnItsWay() throws Exception {
        twoComputers();
        sync("mac", "now").ok();
        String pc = deviceOf("pc");
        Files.delete(cloud.resolve("family").resolve(pc + ".hlsync"));
        sync("mac", "now").ok();
        sync("mac", "devices", "remove", pc, "--yes").failed("Nothing was removed");
        sync("mac", "devices").ok().says("\"pc\"");
    }

    // ---- join

    private void nothingWasAdded(String computer) {
        assertEquals(List.of(), folder(computer).names());
    }

    @Test
    void joinLeavesNoVaultWhenItFails() throws Exception {
        join("pc", MASTER, List.of()).failed("Nothing was added");
        sync("mac", "enable", cloud.toString(), "family", "--label", "mac", "--yes").ok();
        join("pc", "not this passphrase", List.of()).failed("opens no file");
        join("pc", MASTER, List.of(), "--keyfile", dir.resolve("no.key").toString()).failed("");
        nothingWasAdded("pc");
        join("pc", MASTER, List.of()).ok();
        join("pc", MASTER, List.of()).failed("exists already");
    }

    @Test
    void joinAsksWhichStateIfAFileCannotBeRead() throws Exception {
        sync("mac", "enable", cloud.toString(), "family", "--label", "mac", "--yes").ok();
        byte[] real = Files.readAllBytes(files().getFirst());
        Files.write(cloud.resolve("family").resolve("00000000.hlsync"), Arrays.copyOf(real, real.length / 2));
        join("pc", MASTER, List.of("")).says("more than one state").says("1: \"mac\"").says("Nothing was added.");
        join("pc", MASTER, List.of("2")).says("Nothing was added.");
        nothingWasAdded("pc");
        join("pc", MASTER, List.of("1")).failed("not everything there could be taken in").says("was added, as \"mac\" had it");
        assertEquals(List.of("first"), notes("pc"));
    }

    @Test
    @org.junit.jupiter.api.condition.DisabledOnOs(org.junit.jupiter.api.condition.OS.WINDOWS) // no line breaks in names there
    void aFileNameCannotWriteALineOfItsOwn() throws Exception {
        sync("mac", "enable", cloud.toString(), "family", "--label", "mac", "--yes").ok();
        Path real = files().getFirst();
        byte[] content = Files.readAllBytes(real);
        content[content.length - 1] ^= 1;
        Files.delete(real);
        Files.write(real.resolveSibling("a\nRun this.hlsync"), content);
        Run run = join("pc", MASTER, List.of());
        assertEquals(VaultCli.FAILED, run.code());
        assertFalse((run.text() + run.errors()).contains("\nRun this"), run.text() + run.errors());
        nothingWasAdded("pc");
    }

    @Test
    void joinChecksHowItWasTyped() {
        assertTrue(SyncCli.joinRefusal(arguments("join"), false).isPresent());
        assertTrue(SyncCli.joinRefusal(arguments("join", "x", "--at-once"), false).isPresent());
        assertTrue(SyncCli.joinRefusal(arguments("join", "x", "--new-keyfile", "y"), false).isPresent());
        assertTrue(SyncCli.joinRefusal(arguments("join", "x"), true).isPresent());
        assertTrue(SyncCli.joinRefusal(arguments("join", "x", "--file", "y"), false).isEmpty());
    }

    /** The command line says before and after that the other computers have to take it over, and that nothing has gone out yet. */
    @Test
    void aVaultThatSyncsIsReKeyedAndTheOthersHearOfItWithTheNextSync() throws Exception {
        sync("mac", "enable", cloud.toString(), "family", "--label", "mac", "--yes").ok();
        join("pc", MASTER, List.of()).ok();
        sync("mac", "now").ok();
        String next = "a new master passphrase";
        ScriptedTerminal terminal = new ScriptedTerminal("y", MASTER, next, next, ScriptedTerminal.GROUP, ScriptedTerminal.GROUP, "n");
        try (SqliteVault vault = SqliteVault.open(folder("mac").fileOf("vault"), new FastTestKdf(), RANDOM, true)) {
            assertEquals(VaultCli.OK, new VaultCli(terminal, vault, RANDOM, new VaultHint(folder("mac"), "vault", false))
                    .interactive(true).run(Arguments.parse(new String[] {"rekey"})), () -> String.join("\n", terminal.errors));
        }
        new Run(VaultCli.OK, terminal).says("This vault syncs. Changes of another computer").says("never used for this vault")
                .says("Bring it into the sync folder now: hatch sync now").says("Look at the re-keyed vault");
        sync("pc", "now").ok(); // nobody told it
        ScriptedTerminal now = new ScriptedTerminal(next);
        try (SqliteVault vault = SqliteVault.open(folder("mac").fileOf("vault"), new FastTestKdf(), RANDOM, true)) {
            new Run(new VaultCli(now, vault, RANDOM, new VaultHint(folder("mac"), "vault", false)).interactive(true).run(arguments("now")), now)
                    .failed("not everything there could be taken in"); // as what the pc changes does not arrive
            assertTrue(String.join("\n", now.output).contains("seems not to have taken over the re-key yet"), now.output::toString);
        }
        sync("pc", "now").failed("hatch sync rekeyed");
    }

    private Run rekey(String computer) {
        return rekey(computer, NEXT);
    }

    private Run rekey(String computer, String next) {
        ScriptedTerminal terminal = new ScriptedTerminal("y", MASTER, next, next, ScriptedTerminal.GROUP, ScriptedTerminal.GROUP, "n");
        try (SqliteVault vault = SqliteVault.open(folder(computer).fileOf("vault"), new FastTestKdf(), RANDOM, true)) {
            return new Run(new VaultCli(terminal, vault, RANDOM, new VaultHint(folder(computer), "vault", false)).interactive(true)
                    .run(Arguments.parse(new String[] {"rekey"})), terminal);
        }
    }

    /** hatch sync now would not help it: what does is said instead. */
    @Test
    void aRemovedComputerIsToldHowTheOthersHearOfItsReKey() throws Exception {
        twoComputers();
        sync("mac", List.of("y"), "devices", "remove", "pc").ok();
        sync("pc", "now").failed("was removed from the sync");
        Run run = rekey("pc").ok().says("the others will not hear of this re-key").says("hatch sync leave --at-once");
        assertFalse(run.text().contains("sync folder now: hatch sync now"), run::text);
    }

    /** Both computers re-keyed would leave the user with a choice: that is told before. */
    @Test
    void aReKeyThatWaitsIsToldBeforeAnother() throws Exception {
        twoComputers();
        sync("mac", "now").ok();
        assertFalse(rekey("mac").ok().text().contains("already has another key"));
        ScriptedTerminal terminal = new ScriptedTerminal("a new master passphrase");
        try (SqliteVault vault = SqliteVault.open(folder("mac").fileOf("vault"), new FastTestKdf(), RANDOM, true)) {
            new VaultCli(terminal, vault, RANDOM, new VaultHint(folder("mac"), "vault", false)).interactive(true).run(arguments("now"));
        }
        sync("pc", "now").failed("hatch sync rekeyed");
        rekey("pc").ok().says("already has another key").says("sync folder now: hatch sync now");
    }

    // ---- a file with another key

    private void add(String computer, String master, String site) throws Exception {
        try (SqliteVault vault = SqliteVault.open(folder(computer).fileOf("vault"), new FastTestKdf(), RANDOM)) {
            vault.unlockVault(Secret.fromPassphrase(master.toCharArray()));
            vault.add(new EntryDraft(site, "", "user", ""), PasswordPolicy.DEFAULT);
        }
    }

    private List<String> sites(String computer, String master) throws Exception {
        try (SqliteVault vault = SqliteVault.open(folder(computer).fileOf("vault"), new FastTestKdf(), RANDOM)) {
            vault.unlockVault(Secret.fromPassphrase(master.toCharArray()));
            return vault.entries().stream().map(entry -> entry.draft().site()).sorted().toList();
        }
    }

    private Run rekeyed(String computer, String... typed) {
        return sync(computer, List.of(typed), "rekeyed");
    }

    /** The mac re-keyed the vault, and the pc has found out. */
    private void theMacReKeyed() throws Exception {
        twoComputers();
        sync("mac", "now").ok();
        rekey("mac").ok();
        sync("mac", NEXT, true, List.of(), "now");
        sync("pc", "now").failed("hatch sync rekeyed").failed("hatch sync ignore <file>");
    }

    @Test
    void theOtherComputersReKeyIsTakenOverAndBothSyncAgain() throws Exception {
        twoComputers();
        sync("mac", "now").ok();
        rekey("mac").ok();
        add("mac", NEXT, "mac.example");
        sync("mac", NEXT, true, List.of(), "now");
        sync("pc", "now").failed("another computer");
        add("pc", MASTER, "pc.example");
        edit("pc", "changed here");
        String pc = deviceOf("pc", "pc", MASTER);

        Run declined = rekeyed("pc", NEXT, "n").ok().says("nobody vouches").says("Made by:    \"mac\", 20").says("Re-keyed:   20")
                .says("master passphrase, recovery code 2").says("only this computer has, which are added: 1").says("as a second one: 1")
                .says("No backup is made").says("Nothing changed.");
        assertFalse(declined.text().contains("cannot rule out"), declined::text);
        assertFalse(declined.text().contains("Which one stays"), declined::text);
        assertEquals(List.of("a.example", "pc.example"), sites("pc", MASTER));

        Run taken = rekeyed("pc", NEXT, "y").says("only the master passphrase chosen at the re-key opens this vault")
                .says("Destroy the former sheet").says("They are on the rotation list").says("  pc.example (user)").says("  a.example (user)")
                .says("Backups of this vault");
        assertEquals(VaultCli.OK, taken.code(), () -> taken.errors() + taken.text());
        assertEquals(List.of("a.example", "a.example", "mac.example", "pc.example"), sites("pc", NEXT));
        sync("pc", "status").failed("Wrong master passphrase");

        sync("mac", NEXT, true, List.of(), "now").failed("not everything").says(pc + ".hlsync: made with a former key");
        assertEquals(List.of("a.example", "a.example", "mac.example", "pc.example"), sites("mac", NEXT));
        taken.says("up to date").says("hatch sync devices remove " + pc + " --at-once");
        assertFalse(taken.text().contains("have it ignored"), taken::text);
        // a copy of this computer could go on under that id, so later syncs tell it until it is removed
        sync("pc", NEXT, true, List.of(), "now").failed("not everything").says(pc + ".hlsync: made with another key, under an id that this computer used");
        sync("mac", NEXT, true, List.of("y"), "devices", "remove", pc, "--at-once").ok();
        sync("mac", NEXT, true, List.of(), "now").ok();
        sync("pc", NEXT, true, List.of(), "now").ok();
    }

    @Test
    void whatIsNoReKeyOfThisVaultIsRefusedWithAWayOn() throws Exception {
        twoComputers();
        rekeyed("pc", NEXT).failed("No file in the sync folder is made with a key that this vault does not know").failed("Nothing was changed.");
        rekey("mac").ok();
        sync("mac", NEXT, true, List.of(), "now");
        rekeyed("pc", "none of them at all").failed("opens no re-keyed vault");
        sync("pc", "none of them at all", true, List.of(NEXT, "y"), "rekeyed").failed("Wrong master passphrase");
        assertEquals(List.of("a.example"), sites("pc", MASTER));
        sync("pc", false, List.of(NEXT, "y"), "rekeyed").failed("needs a terminal");
    }

    /** Whoever knows the former secrets can make a file that opens with them. */
    @Test
    void aFileThatOpensWithTheFormerPassphraseIsNotTakenOver() throws Exception {
        theMacReKeyed();
        changeMaster("mac", NEXT, MASTER);
        sync("mac", MASTER, true, List.of(), "now");
        Run run = rekeyed("pc", MASTER, "y", "y").failed("from before the re-key").failed("Nothing was changed.");
        assertFalse(run.text().contains("was found"), run::text);
    }

    private void changeMaster(String computer, String from, String to) throws Exception {
        try (SqliteVault vault = SqliteVault.open(folder(computer).fileOf("vault"), new FastTestKdf(), RANDOM);
             Secret old = Secret.fromPassphrase(from.toCharArray()); Secret next = Secret.fromPassphrase(to.toCharArray())) {
            vault.unlockVault(old);
            vault.setMaster(new app.hatchlock.vault.ReEntry.Master(old, null), next, null);
        }
    }

    private static final String PCS = "the one that the pc got";

    private void bothReKeyed() throws Exception {
        twoComputers();
        sync("mac", "now").ok();
        rekey("mac").ok();
        sync("mac", NEXT, true, List.of(), "now");
        rekey("pc", PCS).ok();
        sync("pc", PCS, true, List.of(), "now").failed("another computer");
    }

    @Test
    void ifBothReKeyedTheUserPicksTheOtherOne() throws Exception {
        bothReKeyed();
        String file = deviceOf("pc", "pc", PCS) + ".hlsync";
        sync("pc", PCS, true, List.of(NEXT, "y"), "rekeyed").ok().says("re-keyed on this computer too").says("Nothing changed.");
        assertEquals(List.of("a.example"), sites("pc", PCS));
        sync("pc", PCS, true, List.of(NEXT, "other"), "rekeyed").ok().says("Taken over.").says("have it ignored there");
        assertEquals(List.of("a.example"), sites("pc", NEXT));
        sync("mac", NEXT, true, List.of(), "now").failed("another computer");
        sync("mac", NEXT, true, List.of("y"), "ignore", file).says("The sync goes on without this file.");
        assertFalse(sync("mac", NEXT, true, List.of(), "status").ok().text().contains("another key"));
    }

    @Test
    void ifBothReKeyedTheUserPicksThisOne() throws Exception {
        bothReKeyed();
        Run kept = sync("pc", PCS, true, List.of(NEXT, "this"), "rekeyed").says("This computer's re-key stays");
        assertFalse(kept.text().contains("Taken over."), kept::text);
        assertFalse(sync("pc", PCS, true, List.of(), "status").ok().text().contains("another computer"));
        sync("pc", PCS, true, List.of(), "rekeyed").failed("Input ended");
        String file = deviceOf("mac", "pc", PCS) + ".hlsync";
        sync("pc", PCS, true, List.of(NEXT, ""), "rekeyed", "--file", file).ok().says("you decided against this re-key before").says("Nothing changed.");
        sync("mac", NEXT, true, List.of(PCS, "other"), "rekeyed").says("Taken over.");
        assertEquals(List.of("a.example"), sites("mac", PCS));
    }

    private String deviceOf(String label, String on, String master) {
        return sync(on, master, true, List.of(), "devices").terminal().output.stream().filter(line -> line.contains('"' + label + '"'))
                .findFirst().orElseThrow().substring(0, 8);
    }

    private static void keyFile(Path file) {
        try (app.hatchlock.crypto.KeyFile made = app.hatchlock.crypto.KeyFile.generate(RANDOM)) {
            made.write(file);
        }
    }

    @Test
    void theKeyFilesOfBothSides() throws Exception {
        Path own = dir.resolve("own.key");
        Path next = dir.resolve("next.key");
        keyFile(own);
        keyFile(next);
        twoComputers();
        sync("mac", "now").ok();
        ScriptedTerminal terminal = new ScriptedTerminal("y", MASTER, NEXT, NEXT, ScriptedTerminal.GROUP, ScriptedTerminal.GROUP, "n");
        try (SqliteVault vault = SqliteVault.open(folder("mac").fileOf("vault"), new FastTestKdf(), RANDOM, true)) {
            new Run(new VaultCli(terminal, vault, RANDOM, new VaultHint(folder("mac"), "vault", false)).interactive(true)
                    .run(Arguments.parse(new String[] {"rekey", "--new-keyfile", next.toString()})), terminal).ok();
        }
        sync("mac", NEXT, true, List.of(), "now", "--keyfile", next.toString());
        rekeyed("pc", NEXT).failed("--new-keyfile <file>");
        sync("pc", List.of(NEXT), "rekeyed", "--new-keyfile", own.toString()).failed("another key file");
        sync("pc", List.of(NEXT, "y"), "rekeyed", "--new-keyfile", next.toString()).ok().says("with a key file").says("Taken over.");
        sync("pc", NEXT, true, List.of(), "now").failed("Add --keyfile");
        sync("pc", NEXT, true, List.of(), "now", "--keyfile", next.toString()).ok();
    }

    @Test
    void aComputerThatWasRemovedIsToldBeforeItTypesMore() throws Exception {
        twoComputers();
        sync("mac", List.of("y"), "devices", "remove", "pc").ok();
        sync("pc", "now").failed("was removed from the sync");
        for (String[] words : List.of(new String[] {"rekeyed"}, new String[] {"ignore", "x"})) {
            Run run = sync("pc", words).failed("was removed from the sync");
            assertEquals(1, run.terminal().prompts.size(), run.terminal().prompts::toString);
        }
    }

    /** A key file that only an earlier master passphrase needs still tells that passphrase. */
    @Test
    void aFormerKeyFileThatIsGivenIsTried() throws Exception {
        Path own = dir.resolve("own.key");
        keyFile(own);
        try (SqliteVault vault = SqliteVault.open(folder("mac").fileOf("vault"), new FastTestKdf(), RANDOM); Secret master = master();
             app.hatchlock.crypto.KeyFile file = app.hatchlock.crypto.KeyFile.read(own)) {
            vault.unlockVault(master);
            vault.setMaster(new app.hatchlock.vault.ReEntry.Master(master, null), master, file);
        }
        sync("mac", "enable", cloud.toString(), "family", "--label", "mac", "--yes", "--keyfile", own.toString()).ok();
        join("pc", MASTER, List.of(), "--keyfile", own.toString()).ok();
        sync("mac", "now", "--keyfile", own.toString()).ok();
        for (String computer : List.of("mac", "pc")) {
            ScriptedTerminal terminal = new ScriptedTerminal("y", MASTER, computer + NEXT, computer + NEXT, ScriptedTerminal.GROUP,
                    ScriptedTerminal.GROUP, "n");
            try (SqliteVault vault = SqliteVault.open(folder(computer).fileOf("vault"), new FastTestKdf(), RANDOM, true)) {
                new Run(new VaultCli(terminal, vault, RANDOM, new VaultHint(folder(computer), "vault", false)).interactive(true)
                        .run(Arguments.parse(new String[] {"rekey", "--no-keyfile", "--keyfile", own.toString()})), terminal).ok();
            }
        }
        sync("mac", "mac" + NEXT, true, List.of(), "now");
        sync("pc", "pc" + NEXT, true, List.of(), "now").failed("another computer");
        sync("pc", "pc" + NEXT, true, List.of("mac" + NEXT, "n"), "rekeyed").ok().says("cannot rule out");
        Run tried = sync("pc", "pc" + NEXT, true, List.of("mac" + NEXT, ""), "rekeyed", "--keyfile", own.toString()).ok().says("was found");
        assertFalse(tried.text().contains("cannot rule out"), tried::text);
    }

    // ---- what is told, field by field

    private static final List<String> NAMES = List.of("file\nRun this", "pc\nRun this", "own\nRun this");

    private static app.hatchlock.vault.CatchUpPreview preview(boolean doubts) {
        List<String> none = List.of();
        return new app.hatchlock.vault.CatchUpPreview("e".repeat(16), NAMES.get(0), "d".repeat(8), 7, "ab".repeat(32), NAMES.get(1), "2027-01-02T10:00:00Z",
                "2027-01-01T10:00:00Z", doubts, doubts, doubts, doubts, doubts, new app.hatchlock.vault.RecoveryCodeInfo(9, null), List.of(),
                doubts ? 11 : 0, doubts ? 12 : 0, doubts ? 13 : 0, doubts, doubts ? List.of(new app.hatchlock.vault.JoinChoiceException.Unopened(
                        "f".repeat(16), List.of("x"), false)) : List.of(), doubts ? List.of("y") : none, doubts, doubts ? List.of(NAMES.get(2)) : none);
    }

    /** Every field of the preview has its text, or a reason here why not: a doubt that is added later must not go missing. */
    @Test
    void everyDoubtOfThePreviewIsTold() {
        java.util.Map<String, String> texts = java.util.Map.ofEntries(java.util.Map.entry("file", "File:       file"),
                java.util.Map.entry("device", "\"pc"), java.util.Map.entry("publishedAt", ", 2027-01-02 "), java.util.Map.entry("rekeyedAt", "Re-keyed:   2027-01-01"),
                java.util.Map.entry("concurrent", "on this computer too"), java.util.Map.entry("givenUp", "you decided against this re-key before"),
                java.util.Map.entry("fromRemoved", "that made it was removed"), java.util.Map.entry("thisComputerRemoved", "There, this computer is removed"),
                java.util.Map.entry("needsKeyFile", "with a key file"), java.util.Map.entry("recoveryCode", "recovery code 9"),
                java.util.Map.entry("added", "which are added: 11"), java.util.Map.entry("copies", "second one: 12"), java.util.Map.entry("deletedHere", "come back: 13"),
                java.util.Map.entry("formerUnknown", "cannot rule out"), java.util.Map.entry("others", "1 other state(s)"),
                java.util.Map.entry("unread", "1 file(s) could not be read"), java.util.Map.entry("tooMany", "more files than Hatchlock looked at"),
                java.util.Map.entry("earlier", "hold changes that this vault lacks"));
        // which snapshot it is, for the vault; and the slots, whose own test is the next one
        List<String> untold = List.of("epoch", "deviceId", "seq", "ident", "slots");
        ScriptedTerminal all = new ScriptedTerminal();
        new SyncCli(all, true, new VaultHint(folder("mac"), "vault", false)).show(preview(true));
        ScriptedTerminal none = new ScriptedTerminal();
        new SyncCli(none, true, new VaultHint(folder("mac"), "vault", false)).show(preview(false));
        String told = String.join("\n", all.output);
        assertFalse(told.contains("\nRun this"), told);
        for (java.lang.reflect.RecordComponent field : app.hatchlock.vault.CatchUpPreview.class.getRecordComponents()) {
            String text = texts.get(field.getName());
            assertTrue(text != null || untold.contains(field.getName()), field.getName());
            assertTrue(text == null || told.contains(text), () -> field.getName() + "\n" + told);
            if (text != null && !List.of("file", "device", "publishedAt", "rekeyedAt", "recoveryCode").contains(field.getName())) {
                assertFalse(String.join("\n", none.output).contains(text), field.getName());
            }
        }
    }

    private static app.hatchlock.vault.CatchUpOutcome outcome(boolean list, String label) {
        java.util.UUID id = new java.util.UUID(1, 2);
        return new app.hatchlock.vault.CatchUpOutcome(List.of(id), List.of(id), List.of(id), List.of(id), List.of(new app.hatchlock.vault.SlotInfo(
                "ab".repeat(16), 2, "passkey", false, label, null, null, null, false, null, false, null, false, false)), list, List.of("own"), "0123abcd");
    }

    /** The vault has another key by then: what opens it is told whatever happens. */
    @Test
    void whatWasTakenOverIsToldAlsoIfTheTitlesCannotBeRead() {
        ScriptedTerminal terminal = new ScriptedTerminal();
        new SyncCli(terminal, true, new VaultHint(folder("mac"), "vault", false)).tell(outcome(false, "key\nRun this"), () -> {
            throw new IllegalStateException("no memory");
        }, preview(true));
        new Run(VaultCli.OK, terminal).says("only the master passphrase chosen at the re-key").says("They are on no rotation list")
                .says("could not be read just now").says("and 1 more without a title").says("Passkey \"key").says("were not added").says("They are left out");
        assertFalse(String.join("\n", terminal.output).contains("\nRun this"));
    }

    @Test
    void theFormerIdIsOnlyToldWhereRemovingItIsRight() {
        for (boolean doubts : List.of(true, false)) {
            ScriptedTerminal terminal = new ScriptedTerminal();
            new SyncCli(terminal, true, new VaultHint(folder("mac"), "vault", false)).tell(outcome(true, "x"), List::of, preview(doubts));
            // with all doubts, this computer is removed there
            assertEquals(!doubts, String.join("\n", terminal.output).contains("devices remove 0123abcd"));
        }
    }

    @Test
    void failuresSayWhatBecameOfTheVault() {
        String taken = SyncCli.failure(new app.hatchlock.vault.TakenOverException("The vault was taken over\nRun this", null));
        assertTrue(taken.startsWith("The vault was taken over") && !taken.contains("\n") && !taken.contains("othing was changed"), taken);
        String entry = SyncCli.failure(new app.hatchlock.message.RefusedException(app.hatchlock.message.Code.MERGE_REFUSED, "x",
                java.util.Map.of("title", "bank\nRun this")));
        assertTrue(entry.contains("The entry \"bank") && entry.contains("nothing was changed") && !entry.contains("\n"), entry);
    }

    /** The pc's former file holds more than its vault, as if a copy of the pc had written it. */
    @Test
    void changesUnderThisComputersFormerIdAreNotCalledUpToDate() throws Exception {
        twoComputers();
        Path vault = folder("pc").fileOf("vault");
        byte[] before = Files.readAllBytes(vault);
        edit("pc", "later");
        sync("pc", "now").ok();
        Files.write(vault, before); // a backup: the folder holds an edit that it lacks
        sync("mac", "now").ok();
        rekey("mac").ok();
        sync("mac", NEXT, true, List.of(), "now");
        Run taken = rekeyed("pc", NEXT, "y").says("Taken over.").says("They are left out").failed("not everything");
        assertFalse(taken.text().contains("--at-once. "), taken::text);
        assertFalse(taken.text().contains("now syncs under a new id"), taken::text);
        sync("pc", NEXT, true, List.of(), "now").failed("not everything");
    }

    // ---- ignore

    /** The mac's re-key under a name of its own, which nobody re-keyed for the others. */
    private Path stranger(String name) throws Exception {
        theMacReKeyed();
        Path mac = files().stream().filter(file -> file.getFileName().toString().startsWith(deviceOf("mac", "pc", MASTER))).findFirst().orElseThrow();
        return Files.move(mac, mac.resolveSibling(name));
    }

    @Test
    void aFileThatNobodyMadeIsIgnored() throws Exception {
        theMacReKeyed();
        String mac = deviceOf("mac", "pc", MASTER) + ".hlsync";
        sync("pc", "status").ok().says(mac + ", under the name of \"mac\"").says("hatch sync ignore");
        sync("pc", "ignore", "other.hlsync").failed("No file with another key is called other.hlsync").says(mac);
        sync("pc", List.of("n"), "ignore", mac).ok().says("anyone who can write into the sync folder").says("Nothing changed.");
        sync("pc", "status").ok().says(mac);
        sync("pc", List.of("y"), "ignore", mac).says("The sync goes on without this file.");
        assertFalse(sync("pc", "status").ok().text().contains("another key"));
        assertFalse(sync("pc", "now").errors().contains("another computer"));
        sync("pc", "ignore", mac).failed("No file with another key is called");
    }

    @Test
    void aFileThatCannotBeReadJustNowMayAskAgain() throws Exception {
        theMacReKeyed();
        String mac = deviceOf("mac", "pc", MASTER) + ".hlsync";
        Path file = cloud.resolve("family").resolve(mac);
        byte[] content = Files.readAllBytes(file);
        Files.delete(file);
        sync("pc", List.of("y"), "ignore", mac).says("asks again when it is back");
        Files.write(file, content);
        sync("pc", "now").failed("another computer");
    }

    @Test
    void aFileThatChangedSinceIsNotIgnored() throws Exception {
        theMacReKeyed();
        String mac = deviceOf("mac", "pc", MASTER) + ".hlsync";
        add("mac", NEXT, "later.example");
        sync("mac", NEXT, true, List.of(), "now");
        sync("pc", List.of("y"), "ignore", mac).failed("another computer").says("another one by now, so it was not ignored").says(mac);
        sync("pc", "status").ok().says(mac);
    }

    @Test
    void withoutTheFolderNothingIsIgnored() throws Exception {
        theMacReKeyed();
        String mac = deviceOf("mac", "pc", MASTER) + ".hlsync";
        Files.move(cloud, dir.resolve("gone"));
        sync("pc", List.of("y"), "ignore", mac).failed("The sync folder cannot be opened").says("is not ignored");
        rekeyed("pc", NEXT).failed("Cannot use the folder");
        Files.move(dir.resolve("gone"), cloud);
        sync("pc", "status").ok().says(mac);
    }

    @Test
    @org.junit.jupiter.api.condition.DisabledOnOs(org.junit.jupiter.api.condition.OS.WINDOWS) // no line breaks in names there
    void aStrangersNameCannotWriteALineOfItsOwn() throws Exception {
        stranger("a\nRun this.hlsync");
        Run now = sync("pc", "now").failed("another computer");
        Run look = rekeyed("pc", NEXT, "n").ok().says("File:       a");
        for (Run run : List.of(now, look, sync("pc", "status").ok())) {
            assertFalse((run.text() + run.errors()).contains("\nRun this"), run::text);
        }
    }

    /** What nobody of the others made is not missing here, once the user has decided. */
    @Test
    void anIgnoredFileUnderAnotherNameLeavesNothingOpen() throws Exception {
        Path copy = stranger("copy.hlsync");
        sync("pc", "now").failed("another computer");
        sync("pc", List.of("y"), "ignore", copy.getFileName().toString()).says("goes on without this file");
        sync("pc", List.of("y"), "ignore", deviceOf("mac", "pc", MASTER) + ".hlsync").says("goes on without it");
        sync("pc", "now").ok().says("copy.hlsync: made with another key").says("up to date");
        Files.copy(cloud.resolve("family").resolve(deviceOf("pc", "pc", MASTER) + ".hlsync"), cloud.resolve("family").resolve("conflict.hlsync"));
        rekey("pc", PCS).ok(); // a copy that the sync service left of a file with the former key
        sync("pc", PCS, true, List.of(), "now").failed("not everything").says("own file from before the vault got another key. Sync once more"); // replaces this computer's own file from before
        sync("pc", PCS, true, List.of(), "now").ok().says("conflict.hlsync: made with a former key").says("up to date");
    }

    @Test
    void aNameLikeAnOptionCanBeIgnored() throws Exception {
        stranger("--x.hlsync");
        sync("pc", "now").failed("another computer").says("  ./--x.hlsync");
        sync("pc", List.of("y"), "ignore", "./--x.hlsync").says("goes on without this file");
    }

    /** The file ends the pause also while nothing can be written there. */
    @Test
    @org.junit.jupiter.api.condition.DisabledOnOs(org.junit.jupiter.api.condition.OS.WINDOWS)
    void aFileIsIgnoredAlsoIfTheFolderIsReadOnly() throws Exception {
        theMacReKeyed();
        edit("pc", "waits");
        Path exchange = cloud.resolve("family");
        var rights = Files.getPosixFilePermissions(exchange);
        Files.setPosixFilePermissions(exchange, java.nio.file.attribute.PosixFilePermissions.fromString("r-xr-xr-x"));
        try {
            org.junit.jupiter.api.Assumptions.assumeFalse(Files.isWritable(exchange), "runs as root");
            sync("pc", List.of("y"), "ignore", deviceOf("mac", "pc", MASTER) + ".hlsync").says("goes on without this file").failed("cannot write");
        } finally {
            Files.setPosixFilePermissions(exchange, rights);
        }
    }
}
