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
                new PrivateFiles.Posix(root, null));
        InstanceDirectory.NotPrivateException refused = assertThrows(InstanceDirectory.NotPrivateException.class, local::create);
        assertTrue(refused.getMessage().contains(home.resolve(".local").toString()), refused.getMessage());
        assertFalse(Files.exists(home.resolve(".local/state/hatchlock")), "nothing created below it");
    }

    /** Group or others could replace a folder's contents: refused on the way, root as owner is fine. */
    @Test
    void foldersOthersMayWriteAreRefused() throws Exception {
        assumeTrue(POSIX);
        Path home = Files.createDirectory(temp.resolve("home"));
        Files.createDirectories(home.resolve(".local/state"));
        // Write by others: refused whatever the group (group write alone depends on the runner's groups).
        Files.setPosixFilePermissions(home.resolve(".local"), PosixFilePermissions.fromString("rwxr-xrwx"));
        InstanceDirectory local = new InstanceDirectory(home, List.of(".local", "state", "hatchlock", "instances"),
                PrivateFiles.forCurrentUser());
        InstanceDirectory.NotPrivateException refused = assertThrows(InstanceDirectory.NotPrivateException.class, local::create);
        assertTrue(refused.getMessage().contains(home.resolve(".local").toString()), refused.getMessage());

        Files.setPosixFilePermissions(home.resolve(".local"), PosixFilePermissions.fromString("rwxr-xr-x"));
        Files.setPosixFilePermissions(home, PosixFilePermissions.fromString("rwxrwxrwx"));
        assertThrows(InstanceDirectory.NotPrivateException.class, local::create, "the home folder itself");
        Files.setPosixFilePermissions(home, PosixFilePermissions.fromString("rwx------"));
        assertEquals(local.path(), local.create());
    }

    /**
     * Debian, Ubuntu and Fedora give each user a private group of the same name and the umask 002,
     * so {@code ~/.local} is often 775: group write is accepted for such a group only; write by
     * others never.
     */
    @Test
    void groupWriteIsAcceptedForTheUsersPrivateGroupOnly() {
        assertTrue(PrivateFiles.Posix.nobodyElseMayWrite(attributes("alice", "alice", "rwxrwxr-x")), "umask 002");
        assertFalse(PrivateFiles.Posix.nobodyElseMayWrite(attributes("alice", "staff", "rwxrwxr-x")), "a shared group");
        assertTrue(PrivateFiles.Posix.nobodyElseMayWrite(attributes("alice", "staff", "rwxr-xr-x")), "umask 022");
        assertFalse(PrivateFiles.Posix.nobodyElseMayWrite(attributes("alice", "alice", "rwxrwxrwx")), "others may write");
        assertFalse(PrivateFiles.Posix.nobodyElseMayWrite(attributes("alice", "alice", "rwxr-x-w-")), "others may write");
    }

    /** The same on disk: a 775 folder on the way, as umask 002 creates it. */
    @Test
    void aUmask002FolderOnTheWay() throws Exception {
        assumeTrue(POSIX);
        Path home = Files.createDirectory(temp.resolve("home"));
        Files.createDirectories(home.resolve(".local/state"));
        Files.setPosixFilePermissions(home.resolve(".local"), PosixFilePermissions.fromString("rwxrwxr-x"));
        Files.setPosixFilePermissions(home.resolve(".local/state"), PosixFilePermissions.fromString("rwxrwxr-x"));
        var attributes = Files.readAttributes(home.resolve(".local"), java.nio.file.attribute.PosixFileAttributes.class);
        boolean privateGroup = attributes.group().getName().equals(attributes.owner().getName());
        InstanceDirectory local = new InstanceDirectory(home, List.of(".local", "state", "hatchlock", "instances"),
                PrivateFiles.forCurrentUser());
        if (privateGroup) {
            assertEquals(local.path(), local.create(), "the user's private group may write");
            assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(local.path())),
                    "instances itself stays owner-only");
        } else {
            assertThrows(InstanceDirectory.NotPrivateException.class, local::create,
                    "group " + attributes.group().getName() + " is shared: refused");
        }
    }

    private static java.nio.file.attribute.PosixFileAttributes attributes(String owner, String group, String mode) {
        java.nio.file.attribute.UserPrincipal ownerPrincipal = () -> owner;
        java.nio.file.attribute.GroupPrincipal groupPrincipal = () -> group;
        return new java.nio.file.attribute.PosixFileAttributes() {
            public java.nio.file.attribute.UserPrincipal owner() { return ownerPrincipal; }
            public java.nio.file.attribute.GroupPrincipal group() { return groupPrincipal; }
            public java.util.Set<java.nio.file.attribute.PosixFilePermission> permissions() {
                return PosixFilePermissions.fromString(mode);
            }
            public java.nio.file.attribute.FileTime lastModifiedTime() { return null; }
            public java.nio.file.attribute.FileTime lastAccessTime() { return null; }
            public java.nio.file.attribute.FileTime creationTime() { return null; }
            public boolean isRegularFile() { return false; }
            public boolean isDirectory() { return true; }
            public boolean isSymbolicLink() { return false; }
            public boolean isOther() { return false; }
            public long size() { return 0; }
            public Object fileKey() { return null; }
        };
    }

    /**
     * An elevated run of the same user creates instances owned by Administrators; a later normal
     * run accepts it and applies its protected DACL again (instead of refusing it for good).
     */
    @Test
    @EnabledOnOs(OS.WINDOWS)
    void onWindowsAFolderAnElevatedRunCreatedIsAccepted() throws Exception {
        Path base = Files.createDirectory(temp.resolve("Local"));
        PrivateFiles files = PrivateFiles.forCurrentUser();
        InstanceDirectory local = new InstanceDirectory(base, List.of("Hatchlock", "instances"), files);
        Path folder = local.create();
        Path file = folder.resolve("x.instance");
        files.createPrivateFile(file);
        Files.writeString(file, "proto=1\n");
        UserPrincipal administrators = folder.getFileSystem().getUserPrincipalLookupService().lookupPrincipalByName("Administrators");
        try {
            Files.setOwner(folder, administrators);
            Files.setOwner(file, administrators);
        } catch (java.io.IOException e) {
            org.junit.jupiter.api.Assumptions.abort("cannot assign Administrators as owner here: " + e.getMessage());
        }
        var view = Files.getFileAttributeView(folder, java.nio.file.attribute.AclFileAttributeView.class);
        var acl = new java.util.ArrayList<>(view.getAcl());
        acl.add(java.nio.file.attribute.AclEntry.newBuilder().setType(java.nio.file.attribute.AclEntryType.ALLOW)
                .setPrincipal(administrators)
                .setPermissions(java.util.EnumSet.allOf(java.nio.file.attribute.AclEntryPermission.class)).build());
        view.setAcl(acl);
        assertTrue(files.isPrivateFolder(folder, true), "owned by Administrators");
        assertTrue(files.isRestricted(folder), "an entry for Administrators");
        assertEquals(Optional.of(folder), local.existing());
        assertTrue(files.isTrustworthyFile(file), "a file owned by Administrators");
        assertEquals(folder, local.create(), "a normal run applies its DACL again");
    }

    /** Folders above "instances" may belong to root (here played by the user): root is no attacker. */
    @Test
    void rootMayOwnTheFoldersAboveButNotInstances() throws Exception {
        assumeTrue(POSIX);
        Path home = Files.createDirectory(temp.resolve("home"));
        var lookup = FileSystems.getDefault().getUserPrincipalLookupService();
        UserPrincipal me = lookup.lookupPrincipalByName(System.getProperty("user.name"));
        UserPrincipal someoneElse = lookup.lookupPrincipalByName("root");
        assumeTrue(!someoneElse.equals(me), "running as root");
        InstanceDirectory local = new InstanceDirectory(home, List.of(".local", "state", "hatchlock", "instances"),
                new PrivateFiles.Posix(someoneElse, me));
        InstanceDirectory.NotPrivateException refused = assertThrows(InstanceDirectory.NotPrivateException.class, local::create);
        assertTrue(refused.getMessage().contains("instances"), "accepted up to instances: " + refused.getMessage());
    }

    /** A starter changes nothing: it refuses an instances folder that is not owner-only. */
    @Test
    void aStarterRefusesAnInstanceFolderThatIsNotOwnerOnly() throws Exception {
        assumeTrue(POSIX);
        Path home = Files.createDirectory(temp.resolve("home"));
        InstanceDirectory local = new InstanceDirectory(home, List.of("hatchlock", "instances"), PrivateFiles.forCurrentUser());
        Path folder = local.create();
        Files.setPosixFilePermissions(folder, PosixFilePermissions.fromString("rwxr-xr-x"));
        assertThrows(InstanceDirectory.NotPrivateException.class, local::existing);
        assertEquals("rwxr-xr-x", PosixFilePermissions.toString(Files.getPosixFilePermissions(folder)), "unchanged by looking");
        local.create();
        assertEquals(Optional.of(folder), local.existing(), "a start makes it owner-only again");
    }

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void onWindowsAJunctionOnTheWayIsRefused() throws Exception {
        Path base = Files.createDirectory(temp.resolve("Local"));
        Path elsewhere = Files.createDirectory(temp.resolve("Synced"));
        Process mklink = new ProcessBuilder(Path.of(System.getenv("SystemRoot"), "System32", "cmd.exe").toString(), "/c", "mklink", "/J", base.resolve("Hatchlock").toString(), elsewhere.toString())
                .redirectErrorStream(true).start();
        mklink.getInputStream().readAllBytes();
        assumeTrue(mklink.waitFor() == 0, "mklink /J failed");
        InstanceDirectory local = new InstanceDirectory(base, List.of("Hatchlock", "instances"), PrivateFiles.forCurrentUser());
        assertThrows(InstanceDirectory.NotPrivateException.class, local::create);
        try (var files = Files.list(elsewhere)) {
            assertEquals(0, files.count(), "nothing written through the junction");
        }
    }

    /**
     * An instances folder with an inheritable entry for everybody: a starter refuses it, a start
     * replaces its DACL by a protected owner-only one, so a new token file never inherits access.
     */
    @Test
    @EnabledOnOs(OS.WINDOWS)
    void onWindowsInheritableEntriesOnInstancesAreReplaced() throws Exception {
        Path base = Files.createDirectory(temp.resolve("Local"));
        PrivateFiles files = PrivateFiles.forCurrentUser();
        InstanceDirectory local = new InstanceDirectory(base, List.of("Hatchlock", "instances"), files);
        Path folder = local.create();
        var view = Files.getFileAttributeView(folder, java.nio.file.attribute.AclFileAttributeView.class);
        UserPrincipal everyone = folder.getFileSystem().getUserPrincipalLookupService().lookupPrincipalByName("Everyone");
        var acl = new java.util.ArrayList<>(view.getAcl());
        acl.add(java.nio.file.attribute.AclEntry.newBuilder().setType(java.nio.file.attribute.AclEntryType.ALLOW)
                .setPrincipal(everyone)
                .setFlags(java.nio.file.attribute.AclEntryFlag.FILE_INHERIT, java.nio.file.attribute.AclEntryFlag.INHERIT_ONLY)
                .setPermissions(java.nio.file.attribute.AclEntryPermission.READ_DATA,
                        java.nio.file.attribute.AclEntryPermission.WRITE_DATA).build());
        view.setAcl(acl);
        assertFalse(files.isRestricted(folder), "an inherit-only entry counts for the folder of token files");
        assertThrows(InstanceDirectory.NotPrivateException.class, local::existing);

        local.create();
        assertTrue(files.isRestricted(folder));
        Path file = folder.resolve("x.instance");
        Files.createFile(file); // without the app's own DACL: what it inherits
        byte[] user = WindowsSecurity.currentUser();
        assertTrue(WindowsSecurity.onlyTrustedHaveAccess(WindowsSecurity.read(file), List.of(user, WindowsSecurity.defaultOwner())),
                "a new file inherits access for the user only");
    }

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void onWindowsTheFoldersAreOwnerOnly() throws Exception {
        Path base = Files.createDirectory(temp.resolve("Local"));
        PrivateFiles files = PrivateFiles.forCurrentUser();
        InstanceDirectory local = new InstanceDirectory(base, List.of("Hatchlock", "instances"), files);
        Path created = local.create();
        assertTrue(files.isPrivateFolder(created, true));
        assertTrue(files.isRestricted(created));
        byte[] user = WindowsSecurity.currentUser();
        assertTrue(WindowsSecurity.onlyTrustedMayWrite(WindowsSecurity.read(created), user));
        assertEquals(Optional.of(created), local.existing());
    }
}
