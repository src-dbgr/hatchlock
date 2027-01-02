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
        ScriptedTerminal terminal = new ScriptedTerminal(Stream.concat(Stream.of(MASTER), typed.stream()).toArray(String[]::new));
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
                new String[]{"now", "--at-once"}, new String[]{"status", "--label", "x"}, new String[]{"now", "--file", "x"})) {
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
        sync("pc", "now").failed("take it over in the app");
    }

    private Run rekey(String computer) {
        String next = "a new master passphrase";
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
        sync("pc", "now").failed("take it over in the app");
        rekey("pc").ok().says("already has another key").says("sync folder now: hatch sync now");
    }
}
