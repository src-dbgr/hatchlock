package com.sam.key.cli;

import com.sam.key.FastTestKdf;
import com.sam.key.crypto.Secret;
import com.sam.key.vault.SqliteVault;
import com.sam.key.vault.VaultDirectory;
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
            vault.create(master);
        }
    }

    /** Runs "spm vaults <args>" with the given terminal input. */
    private ScriptedTerminal vaults(String commandLine, String... input) {
        ScriptedTerminal terminal = new ScriptedTerminal(input);
        int exit = new VaultsCli(terminal, new VaultDirectory(dir), false)
                .run(Arguments.parse(("vaults " + commandLine).strip().split(" ")));
        assertEquals(terminal.errors.isEmpty() ? VaultCli.OK : VaultCli.FAILED, exit, terminal.errors.toString());
        return terminal;
    }

    @Test
    void listsTheVaults() {
        assertTrue(vaults("").output.contains("  (none yet - start the app or run: spm init)"));
        createVault("vault");
        createVault("work");
        ScriptedTerminal list = vaults("");
        assertEquals("Vaults in " + dir.toAbsolutePath().normalize() + ":", list.output.getFirst());
        assertTrue(list.output.contains("  vault"));
        assertTrue(list.output.contains("  work"));
        assertTrue(list.output.contains("Use one with --vault, e.g. spm list --vault " + dir.toAbsolutePath().normalize().resolve("work.db")),
                "outside the default folder the hint needs the path: " + list.output);

        ScriptedTerminal inDefault = new ScriptedTerminal();
        new VaultsCli(inDefault, new VaultDirectory(dir), true).run(Arguments.parse(new String[]{"vaults"}));
        assertTrue(inDefault.output.contains("Use one with --vault, e.g. spm list --vault work"));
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
        assertTrue(vaults("rename job").errors.getFirst().startsWith("Usage: spm vaults rename"));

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
            copy.unlock(master);
        }

        Path elsewhere = dir.resolve("usb");
        vaults("backup vault " + elsewhere);
        try (var files = Files.list(elsewhere)) {
            assertEquals(1, files.count());
        }
        assertEquals("There is no vault named missing", vaults("backup missing").errors.getFirst());
        assertTrue(vaults("unknown").errors.getFirst().startsWith("Usage: spm vaults"));
    }
}
