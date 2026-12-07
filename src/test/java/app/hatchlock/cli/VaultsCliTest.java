package app.hatchlock.cli;

import app.hatchlock.vault.TestVaults;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.vault.SqliteVault;
import app.hatchlock.vault.VaultDirectory;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;

import static org.junit.jupiter.api.Assertions.*;

class VaultsCliTest {

    @TempDir
    Path dir;

    private void createVault(String name) {
        try (SqliteVault vault = SqliteVault.open(dir.resolve(name + ".db"), new FastTestKdf(), new SecureRandom());
             Secret master = Secret.fromPassphrase("a long master passphrase".toCharArray())) {
            TestVaults.create(vault, master);
        }
    }

    /** Runs "hatch vaults <args>" with the given terminal input. */
    private ScriptedTerminal vaults(String commandLine, String... input) {
        ScriptedTerminal terminal = new ScriptedTerminal(input);
        int exit = new VaultsCli(terminal, new VaultDirectory(dir), false)
                .run(Arguments.parse(("vaults " + commandLine).strip().split(" ")));
        int expected = terminal.errors.isEmpty() ? VaultCli.OK
                : terminal.errors.getFirst().startsWith("Usage:") ? VaultCli.USAGE : VaultCli.FAILED;
        assertEquals(expected, exit, terminal.errors.toString());
        return terminal;
    }

    @Test
    void listsTheVaults() {
        Path folder = dir.toAbsolutePath().normalize();
        assertTrue(vaults("").output.contains("  (none yet - start the app or run: hatch init --vault " + folder.resolve("vault.db") + ")"),
                "outside the default folder, following the hint must not act on the default folder");
        createVault("vault");
        createVault("work");
        ScriptedTerminal list = vaults("");
        assertTrue(list.output.contains("Manage them with: hatch vaults rename <from> <to> | delete <name> | backup <name> [<folder>]"
                + " | restore <file> [<name>]"
                + ", each with --vault " + folder.resolve("work.db")), list.output.toString());
        assertEquals("Vaults in " + dir.toAbsolutePath().normalize() + ":", list.output.getFirst());
        assertTrue(list.output.contains("  vault"));
        assertTrue(list.output.contains("  work"));
        assertTrue(list.output.contains("Use one with --vault, e.g. hatch list --vault " + dir.toAbsolutePath().normalize().resolve("work.db")),
                "outside the default folder the hint needs the path: " + list.output);

        ScriptedTerminal inDefault = new ScriptedTerminal();
        new VaultsCli(inDefault, new VaultDirectory(dir), true).run(Arguments.parse(new String[]{"vaults"}));
        assertTrue(inDefault.output.contains("Use one with --vault, e.g. hatch list --vault work"));
        assertTrue(inDefault.output.contains("Manage them with: hatch vaults rename <from> <to> | delete <name> | backup <name> [<folder>]"
                + " | restore <file> [<name>]"));

        ScriptedTerminal emptyDefault = new ScriptedTerminal();
        new VaultsCli(emptyDefault, new VaultDirectory(dir.resolve("empty")), true).run(Arguments.parse(new String[]{"vaults"}));
        assertTrue(emptyDefault.output.contains("  (none yet - start the app or run: hatch init)"));
        assertTrue(emptyDefault.output.stream().noneMatch(line -> line.contains("before the rename")), emptyDefault.output.toString());
    }

    @Test
    void pointsToTheFolderOfTheOriginalNameWhenTheNewOneIsUsed() throws Exception {
        Path home = dir.resolve("home");
        Path current = Files.createDirectories(home.resolve(".hatchlock"));
        ScriptedTerminal withoutOld = new ScriptedTerminal();
        new VaultsCli(withoutOld, new VaultDirectory(current), true).run(Arguments.parse(new String[]{"vaults"}));
        assertTrue(withoutOld.output.stream().noneMatch(line -> line.contains("before the rename")), withoutOld.output.toString());

        Path old = Files.createDirectories(home.resolve(".seed-perm-pw-mgr"));
        ScriptedTerminal withOld = new ScriptedTerminal();
        assertEquals(VaultCli.OK, new VaultsCli(withOld, new VaultDirectory(current), true).run(Arguments.parse(new String[]{"vaults"})));
        assertTrue(withOld.errors.isEmpty(), withOld.errors.toString());
        String note = withOld.output.getLast();
        assertTrue(note.startsWith("Vaults from before the rename to Hatchlock may be in " + old.toAbsolutePath().normalize()), note);
        assertTrue(note.contains("--vault " + old.toAbsolutePath().normalize() + java.io.File.separator + "<name>.db"), note);

        ScriptedTerminal outsideDefault = new ScriptedTerminal();
        new VaultsCli(outsideDefault, new VaultDirectory(current), false).run(Arguments.parse(new String[]{"vaults"}));
        assertTrue(outsideDefault.output.stream().noneMatch(line -> line.contains("before the rename")), "only for the default folder");
    }

    @Test
    void anUnfinishedTransactionIsExplained() throws Exception {
        createVault("work");
        Files.writeString(dir.resolve("work.db-journal"), "hot");
        ScriptedTerminal terminal = new ScriptedTerminal();
        assertEquals(VaultCli.FAILED, new VaultsCli(terminal, new VaultDirectory(dir), false)
                .run(Arguments.parse(new String[]{"vaults", "rename", "work", "job"})));
        assertEquals("The vault \"work\" has an unfinished transaction (it was interrupted, e.g. by a crash). "
                + "Open and unlock it once so that it is completed, then try again.", terminal.errors.getFirst());
        assertTrue(Files.exists(dir.resolve("work.db")), "not moved");
    }

    /** Following the advice of the message clears the journal, and the rename works. */
    @Test
    void unlockingOnceCompletesAnUnfinishedTransaction() throws Exception {
        createVault("work");
        Path journal = dir.resolve("work.db-journal");
        Files.writeString(journal, "hot");
        assertEquals(VaultCli.FAILED, new VaultsCli(new ScriptedTerminal(), new VaultDirectory(dir), false)
                .run(Arguments.parse(new String[]{"vaults", "rename", "work", "job"})));

        try (SqliteVault vault = SqliteVault.open(dir.resolve("work.db"), new FastTestKdf(), new SecureRandom());
             Secret master = Secret.fromPassphrase("a long master passphrase".toCharArray())) {
            vault.unlockVault(master);
        }
        assertFalse(Files.exists(journal), "rolled back and removed");
        vaults("rename work job");
        assertTrue(Files.exists(dir.resolve("job.db")));
    }

    /** SQLite ignores an empty or zeroed journal, so it must not block a rename or delete for good. */
    @Test
    void anEmptyJournalIsNoUnfinishedTransaction() throws Exception {
        createVault("work");
        Files.createFile(dir.resolve("work.db-journal"));
        vaults("rename work job");
        assertTrue(Files.exists(dir.resolve("job.db")));

        Files.write(dir.resolve("job.db-journal"), new byte[512]);
        vaults("delete job --yes");
        assertFalse(Files.exists(dir.resolve("job.db")));
    }

    /** A rename refused because the source is in use leaves nothing behind for the new name. */
    @Test
    void aRefusedRenameLeavesNoLockFileForTheNewName() throws Exception {
        createVault("work");
        try (var held = app.hatchlock.vault.VaultLock.acquire(dir.resolve("work.db"))) {
            ScriptedTerminal terminal = new ScriptedTerminal();
            assertEquals(VaultCli.FAILED, new VaultsCli(terminal, new VaultDirectory(dir), false)
                    .run(Arguments.parse(new String[]{"vaults", "rename", "work", "job"})));
        }
        assertFalse(Files.exists(dir.resolve("job.db.lock")));
    }

    @Test
    void renamesAVault() {
        createVault("work");
        createVault("vault");
        assertEquals("Renamed work to job. Open it with --vault " + dir.toAbsolutePath().normalize().resolve("job.db") + ".",
                vaults("rename work job").output.getFirst(), "outside the default folder the hint needs the path");
        assertTrue(Files.exists(dir.resolve("job.db")));
        assertFalse(Files.exists(dir.resolve("work.db")));
        assertEquals("There is no vault named work", vaults("rename work x").errors.getFirst());
        assertEquals("A vault named vault exists already", vaults("rename job vault").errors.getFirst());
        assertFalse(vaults("rename job Bad").errors.isEmpty());
        assertTrue(vaults("rename job").errors.getFirst().startsWith("Usage: hatch vaults rename"));

        try (SqliteVault open = SqliteVault.open(dir.resolve("job.db"), new FastTestKdf(), new SecureRandom())) {
            assertNotNull(open);
            assertEquals("The vault is open in another instance (browser app or command line). Quit it first.",
                    vaults("rename job other").errors.getFirst());
        }
    }

    @Test
    void deleteMovesToTheTrashAfterConfirmation() throws Exception {
        createVault("old");
        ScriptedTerminal refused = vaults("delete old", "vault");
        assertTrue(refused.output.contains("Nothing changed."));
        assertTrue(Files.exists(dir.resolve("old.db")));

        ScriptedTerminal deleted = vaults("delete old", "old");
        assertTrue(deleted.output.getLast().startsWith("Moved old to " + dir.toAbsolutePath().normalize().resolve(".trash")),
                deleted.output.toString());
        assertFalse(Files.exists(dir.resolve("old.db")));
        try (var trash = Files.list(dir.resolve(".trash"))) {
            assertEquals(1, trash.count());
        }

        createVault("other");
        vaults("delete other --yes");
        assertFalse(Files.exists(dir.resolve("other.db")));
        assertEquals("There is no vault named nothing", vaults("delete nothing --yes").errors.getFirst());

        createVault("busy");
        try (SqliteVault open = SqliteVault.open(dir.resolve("busy.db"), new FastTestKdf(), new SecureRandom())) {
            assertNotNull(open);
            assertFalse(vaults("delete busy --yes").errors.isEmpty());
        }
        assertTrue(Files.exists(dir.resolve("busy.db")));
    }

    @Test
    void backupWritesAPrivateCopy() throws Exception {
        createVault("vault");
        ScriptedTerminal backup = vaults("backup vault");
        Path backups = dir.toAbsolutePath().normalize().resolve("backups");
        assertTrue(backup.output.getFirst().startsWith("Backup written to " + backups.resolve("vault-")), backup.output.toString());
        Path file;
        try (var files = Files.list(backups)) {
            file = files.findFirst().orElseThrow();
        }
        if (file.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
            assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(backups)));
        }
        try (SqliteVault copy = SqliteVault.open(file, new FastTestKdf(), new SecureRandom());
             Secret master = Secret.fromPassphrase("a long master passphrase".toCharArray())) {
            copy.unlockVault(master);
        }

        Path elsewhere = dir.resolve("usb");
        vaults("backup vault " + elsewhere);
        try (var files = Files.list(elsewhere)) {
            assertEquals(1, files.count());
        }
        assertEquals("There is no vault named missing", vaults("backup missing").errors.getFirst());
        assertTrue(vaults("unknown").errors.getFirst().startsWith("Usage: hatch vaults"));
    }

    @Test
    void restoreTakesABackupInUnderANewNameAndLeavesTheFile() throws Exception {
        createVault("vault");
        Path backup = new VaultDirectory(dir).backup("vault", dir.resolve("backups"));
        byte[] before = Files.readAllBytes(backup);
        ScriptedTerminal restored = vaults("restore " + backup + " old");
        assertTrue(restored.output.getFirst().startsWith("Restored " + backup + " as the vault \"old\""), restored.output.toString());
        assertTrue(Files.isRegularFile(dir.resolve("old.db")));
        assertArrayEquals(before, Files.readAllBytes(backup));

        ScriptedTerminal again = new ScriptedTerminal();
        assertEquals(VaultCli.FAILED, new VaultsCli(again, new VaultDirectory(dir), false)
                .run(Arguments.parse(new String[]{"vaults", "restore", backup.toString(), "old"})));
        assertEquals("A vault named old exists already", again.errors.getFirst().replace("\"", ""));

        // without a name: the backup's name without its time, "vault", which exists here
        String name = VaultDirectory.suggestedName(backup).orElseThrow();
        assertEquals("vault", name);
        ScriptedTerminal clash = new ScriptedTerminal();
        assertEquals(VaultCli.FAILED, new VaultsCli(clash, new VaultDirectory(dir), false)
                .run(Arguments.parse(new String[]{"vaults", "restore", backup.toString()})));
        assertTrue(clash.errors.getFirst().startsWith("A vault \"" + name + "\" exists already. Choose another name"));
        new VaultDirectory(dir).delete("vault");
        ScriptedTerminal suggested = vaults("restore " + backup);
        assertTrue(suggested.output.getFirst().contains("as the vault \"vault\""), suggested.output.toString());
    }

    @Test
    void restoreRefusesAVaultOfANewerFormatWithItsExitCode() throws Exception {
        Path newer = app.hatchlock.vault.NewerFormats.copy(8, dir.resolve("elsewhere").resolve("new.db"));
        ScriptedTerminal terminal = new ScriptedTerminal();
        assertEquals(VaultCli.TOO_NEW, new VaultsCli(terminal, new VaultDirectory(dir), false)
                .run(Arguments.parse(new String[]{"vaults", "restore", newer.toString(), "new"})));
        assertTrue(terminal.errors.getFirst().contains("Install the latest Hatchlock"));
        assertFalse(Files.exists(dir.resolve("new.db")));
    }

    @Test
    void theListNamesPossibleConflictCopies() throws Exception {
        createVault("vault");
        assertTrue(vaults("").output.stream().noneMatch(line -> line.contains("conflict")), "none: nothing said");
        Files.copy(dir.resolve("vault.db"), dir.resolve("vault (conflicted copy 2026-12-24).db"));
        ScriptedTerminal list = vaults("");
        assertTrue(list.output.contains("Possible sync conflict copies in this folder (not vaults; Hatchlock does not change them):"));
        assertTrue(list.output.contains("  vault (conflicted copy 2026-12-24).db   (a copy of \"vault\"?)"), list.output.toString());
        assertTrue(list.output.stream().anyMatch(line -> line.contains("hatch vaults restore <file> <new name> --vault "
                + dir.toAbsolutePath().normalize().resolve("vault.db"))), list.output.toString());
    }
}
