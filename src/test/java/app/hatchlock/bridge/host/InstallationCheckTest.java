package app.hatchlock.bridge.host;

import app.hatchlock.bridge.host.InstallationCheck.Info;
import app.hatchlock.bridge.host.InstallationCheck.Kind;
import app.hatchlock.web.WindowsSecurity;
import app.hatchlock.web.WindowsSecurity.Ace;
import app.hatchlock.web.WindowsSecurity.Descriptor;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * The installation check (concept 10.2, review R2 and N1): the decisions on a made-up file tree for Linux, macOS
 * and Windows on every system; the real file system on Linux and macOS, and Windows access lists on Windows.
 */
class InstallationCheckTest {

    /** A file tree in memory: path to info, folders listing their children. */
    static final class Tree implements InstallationCheck.Probe {
        final Map<Path, Info> infos = new HashMap<>();

        Tree put(String path, Info info) {
            infos.put(p(path), info);
            return this;
        }

        @Override
        public Info info(Path path) {
            return infos.getOrDefault(path, Info.posix(Kind.MISSING, null, null, 0));
        }

        @Override
        public List<Path> children(Path folder) {
            List<Path> children = new ArrayList<>();
            for (Path path : infos.keySet()) {
                if (folder.equals(path.getParent())) {
                    children.add(path);
                }
            }
            return children;
        }
    }

    /**
     * The root of the file system the test runs on ({@code /}, or the current drive on Windows): the made-up trees
     * are built below it, so that absolute paths are absolute on every system.
     */
    static final Path ROOT = Path.of("/").toAbsolutePath();

    /** A made-up absolute path such as {@code /opt/hatchlock} below {@link #ROOT}; a real absolute path as it is. */
    static Path p(String path) {
        if (Path.of(path).isAbsolute()) {
            return Path.of(path);
        }
        return path.equals("/") ? ROOT : ROOT.resolve(path.substring(1));
    }

    static Info dir(String owner, String group, int mode) {
        return Info.posix(Kind.FOLDER, owner, group, mode);
    }

    static Info file(String owner, String group, int mode) {
        return Info.posix(Kind.FILE, owner, group, mode);
    }

    /** A Linux tree: / and /opt of root, the installation /opt/hatchlock. */
    static Tree linux() {
        return new Tree()
                .put("/", dir("root", "root", 0755))
                .put("/opt", dir("root", "root", 0755))
                .put("/opt/hatchlock", dir("root", "root", 0755))
                .put("/opt/hatchlock/bin", dir("root", "root", 0755))
                .put("/opt/hatchlock/bin/Hatchlock", file("root", "root", 0755))
                .put("/opt/hatchlock/bin/hatchlock-bridge", file("root", "root", 0755))
                .put("/opt/hatchlock/lib", dir("root", "root", 0755))
                .put("/opt/hatchlock/lib/app", dir("root", "root", 0755))
                .put("/opt/hatchlock/lib/app/hatchlock.jar", file("root", "root", 0644))
                .put("/opt/hatchlock/lib/app/hatchlock-bridge.cfg", file("root", "root", 0644));
    }

    static final Installation OPT = Installation.ofLauncher(Installation.Os.LINUX,
            p("/opt/hatchlock/bin/hatchlock-bridge")).orElseThrow();

    static Optional<InstallationCheck.Refusal> check(Installation.Os os, Tree tree, Installation installation) {
        return new InstallationCheck(os, "me", null, p("/Users/me"), tree).check(installation);
    }

    static void assertRefused(Optional<InstallationCheck.Refusal> refusal, String path, String reason) {
        assertTrue(refusal.isPresent(), "refused: " + path);
        assertEquals(p(path), refusal.get().path());
        assertTrue(refusal.get().reason().contains(reason), refusal.get().reason());
    }

    @Test
    void aRootOwnedInstallationPasses() {
        assertEquals(Optional.empty(), check(Installation.Os.LINUX, linux(), OPT));
    }

    @Test
    void theUsersOwnUnpackedFolderPasses() {
        Tree tree = new Tree()
                .put("/", dir("root", "root", 0755))
                .put("/home", dir("root", "root", 0755))
                .put("/home/me", dir("me", "me", 0750))
                .put("/home/me/.local", dir("me", "me", 0775)) // the user's private group may write (umask 002)
                .put("/home/me/.local/opt", dir("me", "me", 0755))
                .put("/home/me/.local/opt/hatchlock", dir("me", "me", 0755))
                .put("/home/me/.local/opt/hatchlock/bin", dir("me", "me", 0755))
                .put("/home/me/.local/opt/hatchlock/bin/hatchlock-bridge", file("me", "me", 0775));
        Installation home = Installation.ofLauncher(Installation.Os.LINUX,
                p("/home/me/.local/opt/hatchlock/bin/hatchlock-bridge")).orElseThrow();
        assertEquals(Optional.empty(), check(Installation.Os.LINUX, tree, home));
    }

    @Test
    void anyEntryOthersCouldChangeIsRefused() {
        assertRefused(check(Installation.Os.LINUX, linux().put("/opt/hatchlock/lib/app/hatchlock.jar",
                file("root", "root", 0646)), OPT), "/opt/hatchlock/lib/app/hatchlock.jar", "writable by everyone");
        assertRefused(check(Installation.Os.LINUX, linux().put("/opt/hatchlock/lib/app/hatchlock-bridge.cfg",
                file("root", "users", 0664)), OPT), "/opt/hatchlock/lib/app/hatchlock-bridge.cfg", "group users");
        assertRefused(check(Installation.Os.LINUX, linux().put("/opt/hatchlock/lib",
                dir("bob", "bob", 0755)), OPT), "/opt/hatchlock/lib", "owned by bob");
        assertRefused(check(Installation.Os.LINUX, linux().put("/opt/hatchlock/bin/hatchlock-bridge",
                file("root", "wheel", 0775)), OPT), "/opt/hatchlock/bin/hatchlock-bridge", "group wheel");
        assertRefused(check(Installation.Os.LINUX, linux().put("/opt/hatchlock/lib/runtime-pipe",
                Info.posix(Kind.OTHER, "root", "root", 0644)), OPT), "/opt/hatchlock/lib/runtime-pipe", "special file");
    }

    @Test
    void onLinuxOnlyTheUsersPrivateGroupIsTrusted() {
        // review N1: no group counts as administrators on Linux, not even root's
        assertRefused(check(Installation.Os.LINUX, linux().put("/opt", dir("root", "root", 0775)), OPT), "/opt",
                "rename");
        assertRefused(check(Installation.Os.LINUX, linux().put("/opt/hatchlock/lib/app/hatchlock.jar",
                file("root", "root", 0664)), OPT), "/opt/hatchlock/lib/app/hatchlock.jar", "group root");
        // a group named as another user is that user's private group, not ours
        assertRefused(check(Installation.Os.LINUX, linux().put("/opt/hatchlock/lib",
                dir("root", "bob", 0775)), OPT), "/opt/hatchlock/lib", "group bob");
    }

    @Test
    void aLinuxAccessControlListMakesTheGroupBitsUntrustworthy() {
        // with a POSIX ACL the group bits are the mask: g:devs:rwx shows as group write of the private group
        Tree tree = new Tree()
                .put("/", dir("root", "root", 0755))
                .put("/home", dir("root", "root", 0755))
                .put("/home/me", dir("me", "me", 0750))
                .put("/home/me/opt", dir("me", "me", 0775))
                .put("/home/me/opt/hatchlock", dir("me", "me", 0755))
                .put("/home/me/opt/hatchlock/bin", dir("me", "me", 0755))
                .put("/home/me/opt/hatchlock/bin/hatchlock-bridge", file("me", "me", 0775));
        Installation home = Installation.ofLauncher(Installation.Os.LINUX,
                p("/home/me/opt/hatchlock/bin/hatchlock-bridge")).orElseThrow();
        assertEquals(Optional.empty(), check(Installation.Os.LINUX, tree, home));
        tree.put("/home/me/opt/hatchlock/bin/hatchlock-bridge", file("me", "me", 0775).withAccessControlList(true));
        assertRefused(check(Installation.Os.LINUX, tree, home), "/home/me/opt/hatchlock/bin/hatchlock-bridge",
                "access control list");
        tree.put("/home/me/opt/hatchlock/bin/hatchlock-bridge", file("me", "me", 0755).withAccessControlList(true));
        assertEquals(Optional.empty(), check(Installation.Os.LINUX, tree, home), "no group write: the mask grants none");
        tree.put("/home/me/opt", dir("me", "me", 0775).withAccessControlList(true));
        assertRefused(check(Installation.Os.LINUX, tree, home), "/home/me/opt", "rename");
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    void thePosixProbeAsksForAnAccessControlListOnlyWhereTheGroupMayWrite(@TempDir Path temp) throws IOException {
        Path file = Files.createFile(temp.resolve("f"));
        List<Path> asked = new ArrayList<>();
        InstallationCheck.PosixProbe probe = new InstallationCheck.PosixProbe(path -> {
            asked.add(path);
            return true;
        });
        Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-r--r--"));
        assertFalse(probe.info(file).accessControlList());
        assertEquals(List.of(), asked);
        Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-rw-r--"));
        assertTrue(probe.info(file).accessControlList());
        assertEquals(List.of(file), asked);
    }

    @Test
    @EnabledOnOs(OS.LINUX)
    void readsARealLinuxAccessControlList(@TempDir Path temp) throws Exception {
        Path file = Files.createFile(temp.resolve("f"));
        assertFalse(LinuxAcl.present(file), "a new file has no ACL");
        Path tool = Path.of("/usr/bin/setfacl");
        assumeTrue(Files.isExecutable(tool), "no setfacl on this system");
        Process setfacl;
        try {
            setfacl = new ProcessBuilder(tool.toString(), "-m", "u:root:rw", file.toString()).redirectErrorStream(true).start();
        } catch (IOException e) {
            assumeTrue(false, "no setfacl on this system");
            return;
        }
        assumeTrue(setfacl.waitFor() == 0, "the file system has no ACLs");
        assertTrue(LinuxAcl.present(file));
    }

    @Test
    void linksInsideMustStayInside() {
        Tree inside = linux().put("/opt/hatchlock/lib/legal",
                Info.posix(Kind.LINK, "root", "root", 0777).withLinkTarget(p("/opt/hatchlock/lib/app")));
        assertEquals(Optional.empty(), check(Installation.Os.LINUX, inside, OPT));
        Tree outside = linux().put("/opt/hatchlock/lib/libjli.so",
                Info.posix(Kind.LINK, "root", "root", 0777).withLinkTarget(p("/tmp/libjli.so")));
        assertRefused(check(Installation.Os.LINUX, outside, OPT), "/opt/hatchlock/lib/libjli.so", "leaves");
        Tree dangling = linux().put("/opt/hatchlock/lib/x", Info.posix(Kind.LINK, "root", "root", 0777));
        assertRefused(check(Installation.Os.LINUX, dangling, OPT), "/opt/hatchlock/lib/x", "leaves");
    }

    @Test
    void foldersAboveCountOnlyIfTheyLetOthersReplaceThePath() {
        // a sticky folder that everyone may write (/tmp): others can add files, never rename the installation
        Tree sticky = linux().put("/opt", dir("root", "root", 01777));
        assertEquals(Optional.empty(), check(Installation.Os.LINUX, sticky, OPT));
        assertRefused(check(Installation.Os.LINUX, linux().put("/opt", dir("root", "root", 0777)), OPT),
                "/opt", "rename");
        assertRefused(check(Installation.Os.LINUX, linux().put("/opt", dir("root", "staff", 0775)), OPT),
                "/opt", "rename");
        assertRefused(check(Installation.Os.LINUX, linux().put("/opt", dir("bob", "bob", 0755)), OPT),
                "/opt", "owned by bob");
        assertRefused(check(Installation.Os.LINUX, linux().put("/opt", Info.posix(Kind.LINK, "root", "root", 0777)),
                OPT), "/opt", "link");
        assertRefused(check(Installation.Os.LINUX, linux().put("/opt/hatchlock",
                Info.posix(Kind.LINK, "root", "root", 0777)), OPT), "/opt/hatchlock", "link");
    }

    @Test
    void theRelayMustExist() {
        Tree tree = linux();
        tree.infos.remove(p("/opt/hatchlock/bin/hatchlock-bridge"));
        assertRefused(check(Installation.Os.LINUX, tree, OPT), "/opt/hatchlock/bin/hatchlock-bridge", "missing");
    }

    /** A macOS tree with the app in /Applications (root:admin 775, as macOS ships it). */
    static Tree mac(String applications) {
        Tree tree = new Tree()
                .put("/", dir("root", "wheel", 0755))
                .put("/Applications", dir("root", "admin", 0775))
                .put("/Users", dir("root", "admin", 0755))
                .put("/Users/me", dir("me", "staff", 0750))
                .put("/Users/me/Applications", dir("me", "staff", 0700))
                .put("/Users/me/Downloads", dir("me", "staff", 0700));
        String top = applications + "/Hatchlock.app";
        return tree.put(top, dir("me", "admin", 0755))
                .put(top + "/Contents", dir("me", "admin", 0755))
                .put(top + "/Contents/MacOS", dir("me", "admin", 0755))
                .put(top + "/Contents/MacOS/hatchlock-bridge", file("me", "admin", 0755));
    }

    static Installation macApp(String applications) {
        return Installation.ofLauncher(Installation.Os.MAC,
                p(applications + "/Hatchlock.app/Contents/MacOS/hatchlock-bridge")).orElseThrow();
    }

    @Test
    void macOsAcceptsApplicationsAndItsAdminGroup() {
        assertEquals(Optional.empty(), check(Installation.Os.MAC, mac("/Applications"), macApp("/Applications")));
        assertEquals(Optional.empty(), check(Installation.Os.MAC, mac("/Users/me/Applications"),
                macApp("/Users/me/Applications")));
        // admin is trusted on macOS only
        assertRefused(check(Installation.Os.LINUX, linux().put("/opt", dir("root", "admin", 0775)), OPT), "/opt",
                "rename");
    }

    @Test
    void macOsRefusesEveryOtherPlaceAndTheSharedStaffGroup() {
        assertRefused(check(Installation.Os.MAC, mac("/Users/me/Downloads"), macApp("/Users/me/Downloads")),
                "/Users/me/Downloads/Hatchlock.app", "not in /Applications");
        Tree staff = mac("/Applications").put("/Applications/Hatchlock.app/Contents/MacOS",
                dir("me", "staff", 0775));
        assertRefused(check(Installation.Os.MAC, staff, macApp("/Applications")),
                "/Applications/Hatchlock.app/Contents/MacOS", "group staff");
    }

    // ---- Windows ----

    /** S-1-5-21-1-2-3-1001, the user. */
    static final byte[] USER = {1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, (byte) 0xe9, 3, 0, 0};
    /** S-1-5-11, Authenticated Users. */
    static final byte[] AUTHENTICATED_USERS = {1, 1, 0, 0, 0, 0, 0, 5, 11, 0, 0, 0};
    /** S-1-5-32-545, Users. */
    static final byte[] USERS = {1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x21, 2, 0, 0};
    static final int FULL = 0x001f_01ff;
    static final int MODIFY = 0x0013_01bf;
    static final int READ_EXECUTE = 0x0012_00a9;
    static final int APPEND = 0x0000_0004;
    static final int CONTAINER_INHERIT = 0x02;
    static final int INHERIT_ONLY = 0x08;

    static Ace allow(byte[] sid, int mask) {
        return new Ace(WindowsSecurity.ACCESS_ALLOWED_ACE_TYPE, 0, mask, sid);
    }

    static Ace allow(byte[] sid, int mask, int flags) {
        return new Ace(WindowsSecurity.ACCESS_ALLOWED_ACE_TYPE, flags, mask, sid);
    }

    static Info win(Kind kind, byte[] owner, Ace... aces) {
        return Info.windows(kind, new Descriptor(owner, List.of(aces)));
    }

    /** {@code C:\} as Windows ships it: Authenticated Users may create folders, and Modify below (inherit only). */
    static Info driveRoot() {
        return win(Kind.FOLDER, InstallationCheck.TRUSTED_INSTALLER, allow(WindowsSecurity.SYSTEM, FULL),
                allow(WindowsSecurity.ADMINISTRATORS, FULL), allow(USERS, READ_EXECUTE),
                allow(AUTHENTICATED_USERS, APPEND), allow(AUTHENTICATED_USERS, MODIFY, CONTAINER_INHERIT | INHERIT_ONLY));
    }

    static Tree windows(Info installationFolder) {
        // POSIX-shaped paths stand for C:\ ... here; only the descriptors decide
        Tree tree = new Tree().put("/", driveRoot()).put("/Hatchlock", installationFolder);
        Info file = win(Kind.FILE, USER, allow(USER, FULL), allow(WindowsSecurity.SYSTEM, FULL));
        return tree.put("/Hatchlock/Hatchlock.exe", file).put("/Hatchlock/hatchlock-bridge.exe", file);
    }

    static final Installation C_HATCHLOCK = new Installation(Installation.Os.WINDOWS, p("/Hatchlock"),
            p("/Hatchlock/hatchlock-bridge.exe"), p("/Hatchlock/Hatchlock.exe"));

    static Optional<InstallationCheck.Refusal> checkWindows(Tree tree) {
        return new InstallationCheck(Installation.Os.WINDOWS, null, USER, p("/Users/me"), tree).check(C_HATCHLOCK);
    }

    @Test
    void aZipUnpackedDirectlyUnderTheDriveIsRefused() {
        // the folder inherits "Authenticated Users: Modify" from C:\ (the entry is no longer inherit-only there)
        Info inherited = win(Kind.FOLDER, USER, allow(USER, FULL), allow(WindowsSecurity.SYSTEM, FULL),
                allow(AUTHENTICATED_USERS, MODIFY, 0x10 /* INHERITED_ACE */));
        assertRefused(checkWindows(windows(inherited)), "/Hatchlock", "lets others change it");
    }

    @Test
    void thePermissionsOfTheDriveDoNotRefuseAPrivateFolderUnderIt() {
        // N1: creating folders in C:\ (Authenticated Users) does not let anyone replace C:\Hatchlock
        Info privateFolder = win(Kind.FOLDER, USER, allow(USER, FULL), allow(WindowsSecurity.SYSTEM, FULL),
                allow(WindowsSecurity.ADMINISTRATORS, FULL), allow(InstallationCheck.TRUSTED_INSTALLER, FULL));
        assertEquals(Optional.empty(), checkWindows(windows(privateFolder)));
    }

    @Test
    void windowsFoldersAboveCountOnlyForRightsThatReplaceThePath() {
        Descriptor child = new Descriptor(USER, List.of(allow(USER, FULL)));
        for (int right : new int[] {InstallationCheck.DELETE, InstallationCheck.WRITE_DAC, InstallationCheck.WRITE_OWNER,
                InstallationCheck.FILE_DELETE_CHILD, InstallationCheck.GENERIC_ALL, InstallationCheck.MAXIMUM_ALLOWED}) {
            Descriptor folder = new Descriptor(WindowsSecurity.SYSTEM, List.of(allow(AUTHENTICATED_USERS, right)));
            assertTrue(InstallationCheck.windowsAbove(folder, child, USER).isPresent(), Integer.toHexString(right));
        }
        for (int right : new int[] {APPEND, 0x0002 /* create files */, READ_EXECUTE, 0x0100 /* write attributes */}) {
            Descriptor folder = new Descriptor(WindowsSecurity.SYSTEM, List.of(allow(AUTHENTICATED_USERS, right)));
            assertEquals(Optional.empty(), InstallationCheck.windowsAbove(folder, child, USER), Integer.toHexString(right));
        }
        Descriptor inheritOnly = new Descriptor(WindowsSecurity.SYSTEM,
                List.of(allow(AUTHENTICATED_USERS, FULL, CONTAINER_INHERIT | INHERIT_ONLY)));
        assertEquals(Optional.empty(), InstallationCheck.windowsAbove(inheritOnly, child, USER));
        Descriptor otherOwner = new Descriptor(AUTHENTICATED_USERS, List.of());
        assertTrue(InstallationCheck.windowsAbove(otherOwner, child, USER).isPresent());
    }

    @Test
    void windowsInstallationEntriesAllowNoWriteOfAnyKindToOthers() {
        int[] writes = {0x0002, 0x0004, 0x0010, 0x0040, 0x0100, 0x0001_0000, 0x0004_0000, 0x0008_0000, 0x0200_0000,
                0x1000_0000, 0x4000_0000};
        for (int right : writes) {
            Descriptor d = new Descriptor(USER, List.of(allow(USER, FULL), allow(USERS, READ_EXECUTE | right)));
            assertTrue(InstallationCheck.windowsInstalled(d, USER).isPresent(), Integer.toHexString(right));
        }
        Descriptor programFiles = new Descriptor(InstallationCheck.TRUSTED_INSTALLER, List.of(
                allow(InstallationCheck.TRUSTED_INSTALLER, FULL), allow(WindowsSecurity.SYSTEM, FULL),
                allow(WindowsSecurity.ADMINISTRATORS, FULL), allow(USERS, READ_EXECUTE)));
        assertEquals(Optional.empty(), InstallationCheck.windowsInstalled(programFiles, USER));
        assertTrue(InstallationCheck.windowsInstalled(new Descriptor(USER, null), USER).isPresent(), "NULL DACL");
        Descriptor objectAce = new Descriptor(USER, List.of(new Ace(5 /* allowed object */, 0, READ_EXECUTE, null)));
        assertTrue(InstallationCheck.windowsInstalled(objectAce, USER).isPresent(), "not understood: refused");
        Descriptor denied = new Descriptor(USER, List.of(new Ace(WindowsSecurity.ACCESS_DENIED_ACE_TYPE, 0, FULL,
                AUTHENTICATED_USERS)));
        assertEquals(Optional.empty(), InstallationCheck.windowsInstalled(denied, USER));
        assertTrue(InstallationCheck.windowsInstalled(new Descriptor(USERS, List.of()), USER).isPresent(),
                "owned by another account");
    }

    @Test
    void theTrustedInstallerSidIsTheRealOne() {
        // S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464
        byte[] sid = InstallationCheck.TRUSTED_INSTALLER;
        assertEquals(6, sid[1]);
        java.nio.ByteBuffer b = java.nio.ByteBuffer.wrap(sid, 8, 24).order(java.nio.ByteOrder.LITTLE_ENDIAN);
        long[] expected = {80, 956008885L, 3418522649L, 1831038044L, 1853292631L, 2271478464L};
        for (long sub : expected) {
            assertEquals(sub, Integer.toUnsignedLong(b.getInt()));
        }
    }

    // ---- real file systems ----

    @Test
    @DisabledOnOs(OS.WINDOWS)
    void checksARealInstallationOnLinuxAndMacOs(@TempDir Path temp) throws IOException {
        Path base = temp.toRealPath();
        Path top = Files.createDirectories(base.resolve("hatchlock"));
        Path bin = Files.createDirectories(top.resolve("bin"));
        Path relay = Files.createFile(bin.resolve("hatchlock-bridge"));
        Files.createFile(bin.resolve("Hatchlock"));
        Path app = Files.createDirectories(top.resolve("lib").resolve("app"));
        Files.writeString(app.resolve("hatchlock.jar"), "jar");
        Files.createSymbolicLink(top.resolve("lib").resolve("link"), Path.of("app/hatchlock.jar"));
        for (Path p : List.of(top, bin, top.resolve("lib"), app)) {
            Files.setPosixFilePermissions(p, PosixFilePermissions.fromString("rwxr-xr-x"));
        }
        Files.setPosixFilePermissions(relay, PosixFilePermissions.fromString("rwxr-xr-x"));
        InstallationCheck check = new InstallationCheck(Installation.Os.LINUX, System.getProperty("user.name"), null,
                base, new InstallationCheck.PosixProbe(path -> false));
        // the folders above the temporary folder belong to the machine: this test needs them to pass
        assumeTrue(check.checkAbove(top).isEmpty(), "the temporary folder's parents let others replace it");
        Installation installation = Installation.ofLauncher(Installation.Os.LINUX, relay).orElseThrow();
        assertEquals(Optional.empty(), check.check(installation));

        Files.setPosixFilePermissions(app.resolve("hatchlock.jar"), PosixFilePermissions.fromString("rw-rw-rw-"));
        assertRefused(check.check(installation), app.resolve("hatchlock.jar").toString(), "writable by everyone");
        Files.setPosixFilePermissions(app.resolve("hatchlock.jar"), PosixFilePermissions.fromString("rw-r--r--"));

        Files.createSymbolicLink(top.resolve("lib").resolve("escape"), base);
        assertRefused(check.check(installation), top.resolve("lib").resolve("escape").toString(), "leaves");
        Files.delete(top.resolve("lib").resolve("escape"));

        Path moved = Files.createDirectories(base.resolve("shared"));
        Files.setPosixFilePermissions(moved, PosixFilePermissions.fromString("rwxrwxrwx"));
        Path inShared = Files.move(top, moved.resolve("hatchlock"));
        Installation sharedInstallation = Installation.ofLauncher(Installation.Os.LINUX,
                inShared.resolve("bin").resolve("hatchlock-bridge")).orElseThrow();
        assertRefused(check.check(sharedInstallation), moved.toString(), "rename");
    }

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void checksARealInstallationOnWindows(@TempDir Path temp) throws IOException {
        Path top = Files.createDirectories(temp.toRealPath().resolve("Hatchlock"));
        Path relay = Files.writeString(top.resolve("hatchlock-bridge.exe"), "exe");
        Files.writeString(top.resolve("Hatchlock.exe"), "exe");
        InstallationCheck check = new InstallationCheck(Installation.Os.WINDOWS, null, WindowsSecurity.currentUser(),
                temp, new InstallationCheck.WindowsProbe());
        Installation installation = Installation.ofLauncher(Installation.Os.WINDOWS, relay).orElseThrow();
        assumeTrue(check.checkAbove(top).isEmpty(), "the temporary folder's parents let others replace it");
        Optional<InstallationCheck.Refusal> before = check.check(installation);
        assumeTrue(before.isEmpty(), "the temporary folder lets others change it: " + before);

        AclFileAttributeView view = Files.getFileAttributeView(relay, AclFileAttributeView.class);
        List<AclEntry> acl = new ArrayList<>(view.getAcl());
        acl.add(AclEntry.newBuilder().setType(AclEntryType.ALLOW)
                .setPrincipal(relay.getFileSystem().getUserPrincipalLookupService().lookupPrincipalByName("Everyone"))
                .setPermissions(EnumSet.of(AclEntryPermission.WRITE_DATA)).build());
        view.setAcl(acl);
        assertRefused(check.check(installation), relay.toString(), "lets others change it");
    }
}
