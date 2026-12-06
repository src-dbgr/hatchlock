package app.hatchlock.web;

import app.hatchlock.vault.VaultLock;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

class InstanceDirectoryTest {

    private static final boolean POSIX = FileSystems.getDefault().supportedFileAttributeViews().contains("posix");

    @TempDir
    Path temp;

    @Test
    void theFolderOfEachSystem() {
        Path home = Path.of(System.getProperty("java.io.tmpdir")).toAbsolutePath().resolve("someone");
        assertEquals(new InstanceDirectory.Location(home, List.of(".local", "state", "hatchlock", "instances")),
                InstanceDirectory.location("Linux", home.toString(), Map.of("XDG_RUNTIME_DIR", "/run/user/1000",
                        "XDG_STATE_HOME", "/elsewhere")), "always ~/.local/state, whatever XDG says");
        assertEquals(new InstanceDirectory.Location(home, List.of("Library", "Application Support", "Hatchlock", "instances")),
                InstanceDirectory.location("Mac OS X", home.toString(), Map.of()), "from user.home, not a fixed /Users");
        Path localAppData = home.resolve("Local App Data").toAbsolutePath();
        assertEquals(new InstanceDirectory.Location(localAppData, List.of("Hatchlock", "instances")),
                InstanceDirectory.location("Windows 11", home.toString(), Map.of("LOCALAPPDATA", localAppData.toString())));
        assertEquals(new InstanceDirectory.Location(home.resolve("AppData").resolve("Local"), List.of("Hatchlock", "instances")),
                InstanceDirectory.location("Windows 11", home.toString(), Map.of()), "without %LOCALAPPDATA%");
        assertEquals(new InstanceDirectory.Location(home.resolve("AppData").resolve("Local"), List.of("Hatchlock", "instances")),
                InstanceDirectory.location("Windows 11", home.toString(), Map.of("LOCALAPPDATA", "relative")),
                "a relative %LOCALAPPDATA% is not used");
    }

    @Test
    void theTestsRunWithAHomeOfTheirOwn() {
        // pom.xml: nothing a test does may reach the real user's instance folder
        assertTrue(Path.of(System.getProperty("user.home")).endsWith(Path.of("target", "test-home")),
                System.getProperty("user.home"));
    }

    @Test
    void createsEveryMissingFolderOwnerOnly() throws Exception {
        Path home = Files.createDirectory(temp.resolve("home"));
        InstanceDirectory local = new InstanceDirectory(home, List.of(".local", "state", "hatchlock", "instances"),
                PrivateFiles.forCurrentUser());
        assertEquals(Optional.empty(), local.existing(), "nothing created by looking");
        assertFalse(Files.exists(home.resolve(".local")));

        assertEquals(home.resolve(".local/state/hatchlock/instances"), local.create());
        assertEquals(Optional.of(local.path()), local.existing());
        if (POSIX) {
            for (String folder : List.of(".local", ".local/state", ".local/state/hatchlock", ".local/state/hatchlock/instances")) {
                assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(home.resolve(folder))), folder);
            }
        }
        assertEquals(local.path(), local.create(), "again: nothing to do");
    }

    @Test
    void theModeDoesNotDependOnTheUmaskAndIsRestoredForItsOwnFolder() throws Exception {
        assumeTrue(POSIX);
        Path home = Files.createDirectory(temp.resolve("home"));
        Files.createDirectories(home.resolve("state/hatchlock/instances"));
        Files.setPosixFilePermissions(home.resolve("state/hatchlock/instances"), PosixFilePermissions.fromString("rwxrwxrwx"));
        Files.setPosixFilePermissions(home.resolve("state"), PosixFilePermissions.fromString("rwxr-xr-x"));
        InstanceDirectory local = new InstanceDirectory(home, List.of("state", "hatchlock", "instances"), PrivateFiles.forCurrentUser());
        local.create();
        assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(local.path())), "made private again");
        assertEquals("rwxr-xr-x", PosixFilePermissions.toString(Files.getPosixFilePermissions(home.resolve("state"))),
                "a folder that is not the app's own keeps its mode");
    }

    /** A dotfiles setup that links {@code ~/.local/state} into a synced folder: refused, web mode does not start. */
    @Test
    void aSymbolicLinkOnTheWayIsRefused() throws Exception {
        assumeTrue(POSIX, "symbolic links need a privilege on Windows");
        Path home = Files.createDirectory(temp.resolve("home"));
        Path synced = Files.createDirectories(temp.resolve("Dropbox/state"));
        Files.createDirectory(home.resolve(".local"));
        Files.createSymbolicLink(home.resolve(".local/state"), synced);
        InstanceDirectory local = new InstanceDirectory(home, List.of(".local", "state", "hatchlock", "instances"),
                PrivateFiles.forCurrentUser());
        InstanceDirectory.NotPrivateException refused = assertThrows(InstanceDirectory.NotPrivateException.class, local::create);
        assertTrue(refused.getMessage().contains(home.resolve(".local/state").toString()), refused.getMessage());
        assertThrows(InstanceDirectory.NotPrivateException.class, local::existing);
        try (var files = Files.list(synced)) {
            assertEquals(0, files.count(), "nothing written into the synced folder");
        }

        Path folder = Files.createDirectory(temp.resolve("vaults"));
        assertThrows(InstanceFile.NotPrivateException.class, () -> InstanceFile.publish(local, folder, 1234, "A".repeat(43)));
        assertFalse(VaultLock.isHeld(folder.resolve(InstanceFile.NAME)), "the folder's lock is released again");
        try (VaultLock running = VaultLock.acquire(folder.resolve(InstanceFile.NAME))) {
            assertNotNull(running);
            assertEquals(InstanceFile.Status.UNTRUSTED, InstanceFile.find(local, folder).status(),
                    "a starter uses nothing from it either");
        }
    }

    @Test
    void theLastFolderAsALinkIsRefusedToo() throws Exception {
        assumeTrue(POSIX, "symbolic links need a privilege on Windows");
        Path home = Files.createDirectory(temp.resolve("home"));
        Files.createDirectories(home.resolve("hatchlock"));
        Files.createSymbolicLink(home.resolve("hatchlock/instances"), Files.createDirectory(temp.resolve("other")));
        InstanceDirectory local = new InstanceDirectory(home, List.of("hatchlock", "instances"), PrivateFiles.forCurrentUser());
        assertThrows(InstanceDirectory.NotPrivateException.class, local::create);
    }

    /** A folder on the way owned by someone else (here: everything is someone else's from the check's view). */
    @Test
    void aFolderOfAnotherUserIsRefused() throws Exception {
        assumeTrue(POSIX);
        Path home = Files.createDirectory(temp.resolve("home"));
        Files.createDirectories(home.resolve(".local/state"));
        UserPrincipal root = FileSystems.getDefault().getUserPrincipalLookupService().lookupPrincipalByName("root");
        assumeTrue(!root.getName().equals(System.getProperty("user.name")), "running as root");
        InstanceDirectory local = new InstanceDirectory(home, List.of(".local", "state", "hatchlock", "instances"),
                new PrivateFiles.Posix(root));
        InstanceDirectory.NotPrivateException refused = assertThrows(InstanceDirectory.NotPrivateException.class, local::create);
        assertTrue(refused.getMessage().contains(home.resolve(".local").toString()), refused.getMessage());
        assertFalse(Files.exists(home.resolve(".local/state/hatchlock")), "nothing created below it");
    }

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void onWindowsTheFoldersAreOwnerOnly() throws Exception {
        Path base = Files.createDirectory(temp.resolve("Local"));
        PrivateFiles files = PrivateFiles.forCurrentUser();
        InstanceDirectory local = new InstanceDirectory(base, List.of("Hatchlock", "instances"), files);
        Path created = local.create();
        assertTrue(files.isPrivateFolder(created));
        byte[] user = WindowsSecurity.currentUser();
        assertTrue(WindowsSecurity.onlyTrustedMayWrite(WindowsSecurity.read(created), user));
        assertEquals(Optional.of(created), local.existing());
    }
}
