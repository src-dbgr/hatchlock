package app.hatchlock.web;

import app.hatchlock.web.WindowsSecurity.Ace;
import app.hatchlock.web.WindowsSecurity.Descriptor;
import org.junit.jupiter.api.Test;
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
import java.nio.file.attribute.UserPrincipal;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.abort;

/**
 * The Windows owner and ACL check of instance files. The decision is tested on every system with
 * hand-made entries; reading real descriptors (and planting files) runs on Windows (CI: windows-latest).
 */
class WindowsSecurityTest {

    /** S-1-5-21-1-2-3-1001, a user. */
    private static final byte[] USER = {1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, (byte) 0xe9, 3, 0, 0};
    /** S-1-5-21-1-2-3-1002, another user. */
    private static final byte[] OTHER = {1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, (byte) 0xea, 3, 0, 0};
    /** S-1-1-0, Everyone. */
    private static final byte[] EVERYONE = {1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0};

    private static final int FULL = 0x001f_01ff;
    private static final int READ = 0x0012_0089; // FILE_GENERIC_READ
    private static final int READ_EXECUTE = 0x0012_00a9;

    private static Ace allow(byte[] sid, int mask) {
        return new Ace(WindowsSecurity.ACCESS_ALLOWED_ACE_TYPE, 0, mask, sid);
    }

    private static boolean onlyTrusted(Ace... aces) {
        return WindowsSecurity.onlyTrustedMayWrite(new Descriptor(USER, List.of(aces)), USER);
    }

    @Test
    void theUserSystemAndAdministratorsMayWrite() {
        assertTrue(onlyTrusted(allow(USER, FULL), allow(WindowsSecurity.SYSTEM, FULL), allow(WindowsSecurity.ADMINISTRATORS, FULL)));
        assertTrue(onlyTrusted(), "an empty DACL: nobody may do anything");
        assertTrue(onlyTrusted(allow(USER, FULL), allow(EVERYONE, READ), allow(OTHER, READ_EXECUTE)), "others may read");
    }

    @Test
    void anyWriteRightForAnybodyElseIsRefused() {
        int[] writeRights = {
                0x0000_0002, // WRITE_DATA
                0x0000_0004, // APPEND_DATA
                0x0000_0010, // WRITE_EA
                0x0000_0040, // DELETE_CHILD
                0x0000_0100, // WRITE_ATTRIBUTES
                0x0001_0000, // DELETE
                0x0004_0000, // WRITE_DAC
                0x0008_0000, // WRITE_OWNER
                0x0100_0000, // ACCESS_SYSTEM_SECURITY
                0x0200_0000, // MAXIMUM_ALLOWED
                0x1000_0000, // GENERIC_ALL
                0x2000_0000, // GENERIC_EXECUTE: generic bits are never mapped here, so they count as write
                0x4000_0000, // GENERIC_WRITE
                0x8000_0000, // GENERIC_READ
                0x0000_0200, // an unassigned specific bit
        };
        for (int right : writeRights) {
            assertFalse(onlyTrusted(allow(USER, FULL), allow(OTHER, READ | right)), Integer.toHexString(right));
            assertFalse(onlyTrusted(allow(EVERYONE, right)), Integer.toHexString(right));
        }
    }

    @Test
    void inheritOnlyAndDenyEntriesAreSkipped() {
        assertTrue(onlyTrusted(allow(USER, FULL),
                new Ace(WindowsSecurity.ACCESS_ALLOWED_ACE_TYPE, WindowsSecurity.INHERIT_ONLY_ACE | 0x03, FULL, EVERYONE)));
        assertFalse(onlyTrusted(new Ace(WindowsSecurity.ACCESS_ALLOWED_ACE_TYPE, 0x03, FULL, EVERYONE)),
                "inheritable and effective");
        for (int deny : new int[]{1, 6, 10, 12}) {
            assertTrue(onlyTrusted(allow(USER, FULL), new Ace(deny, 0, FULL, deny == 1 ? EVERYONE : null)), "deny type " + deny);
        }
    }

    @Test
    void entriesThatAreNotUnderstoodAreRefused() {
        for (int type : new int[]{4, 5, 9, 11, 0x11, 0x13, 0x7f}) { // compound, object, callback, label, unknown
            assertFalse(onlyTrusted(allow(USER, FULL), new Ace(type, 0, READ, null)), "type " + type);
        }
        assertFalse(onlyTrusted(allow(null, FULL)), "an allow entry without a readable SID");
        assertFalse(WindowsSecurity.onlyTrustedMayWrite(new Descriptor(USER, null), USER), "a NULL DACL: full access for everyone");
    }

    /** The folder of token files: inherit-only entries count, and nobody else may even read. */
    @Test
    void theStrictCheckOfTheInstanceFolder() {
        List<byte[]> owners = List.of(USER);
        assertTrue(WindowsSecurity.onlyTrustedHaveAccess(new Descriptor(USER, List.of(
                new Ace(WindowsSecurity.ACCESS_ALLOWED_ACE_TYPE, 0x03, FULL, USER),
                new Ace(WindowsSecurity.ACCESS_DENIED_ACE_TYPE, 0, FULL, EVERYONE))), owners));
        assertFalse(WindowsSecurity.onlyTrustedHaveAccess(new Descriptor(USER, List.of(allow(USER, FULL), allow(EVERYONE, READ))),
                owners), "reading counts");
        assertFalse(WindowsSecurity.onlyTrustedHaveAccess(new Descriptor(USER, List.of(allow(USER, FULL),
                new Ace(WindowsSecurity.ACCESS_ALLOWED_ACE_TYPE, WindowsSecurity.INHERIT_ONLY_ACE | 0x01, FULL, EVERYONE))), owners),
                "inherit-only counts: new files would get it");
        assertFalse(WindowsSecurity.onlyTrustedHaveAccess(new Descriptor(USER, List.of(allow(WindowsSecurity.SYSTEM, FULL))), owners),
                "only the given owners");
        assertFalse(WindowsSecurity.onlyTrustedHaveAccess(new Descriptor(USER, List.of(new Ace(5, 0, READ, null))), owners));
        assertFalse(WindowsSecurity.onlyTrustedHaveAccess(new Descriptor(USER, null), owners));
    }

    @Test
    void ownersThatCanBeTrusted() {
        assertTrue(WindowsSecurity.isUserSystemOrAdministrators(USER, USER));
        assertTrue(WindowsSecurity.isUserSystemOrAdministrators(WindowsSecurity.SYSTEM, USER));
        assertTrue(WindowsSecurity.isUserSystemOrAdministrators(WindowsSecurity.ADMINISTRATORS, USER));
        assertFalse(WindowsSecurity.isUserSystemOrAdministrators(OTHER, USER));
        assertFalse(WindowsSecurity.isUserSystemOrAdministrators(EVERYONE, USER));
    }

    // ---- Windows ----

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void aFileWrittenByTheAppIsTrusted(@TempDir Path dir) throws Exception {
        PrivateFiles files = PrivateFiles.forCurrentUser();
        Path file = dir.resolve("x.instance");
        files.createPrivateFile(file);
        Files.writeString(file, "proto=1\n");
        Descriptor descriptor = WindowsSecurity.read(file);
        byte[] user = WindowsSecurity.currentUser();
        assertTrue(WindowsSecurity.isUserSystemOrAdministrators(descriptor.owner(), user));
        assertTrue(WindowsSecurity.onlyTrustedMayWrite(descriptor, user), descriptor.aces().toString());
        assertTrue(files.isTrustworthyFile(file));
    }

    /** A file whose ACL lets someone else write it: never used, whoever owns it. */
    @Test
    @EnabledOnOs(OS.WINDOWS)
    void aFileOthersMayWriteIsRefused(@TempDir Path dir) throws Exception {
        PrivateFiles files = PrivateFiles.forCurrentUser();
        Path file = dir.resolve("x.instance");
        files.createPrivateFile(file);
        AclFileAttributeView view = Files.getFileAttributeView(file, AclFileAttributeView.class);
        UserPrincipal users = principal(file, "Users");
        List<AclEntry> acl = new ArrayList<>(view.getAcl());
        acl.add(AclEntry.newBuilder().setType(AclEntryType.ALLOW).setPrincipal(users)
                .setPermissions(EnumSet.of(AclEntryPermission.READ_DATA, AclEntryPermission.APPEND_DATA)).build());
        view.setAcl(acl);
        assertFalse(files.isTrustworthyFile(file), "Users may append");

        acl.removeLast();
        acl.add(AclEntry.newBuilder().setType(AclEntryType.ALLOW).setPrincipal(users)
                .setPermissions(EnumSet.of(AclEntryPermission.READ_DATA, AclEntryPermission.READ_ATTRIBUTES)).build());
        view.setAcl(acl);
        assertTrue(files.isTrustworthyFile(file), "Users may only read");
    }

    /** The JDK reads with FILE_SHARE_WRITE|DELETE: a vault folder others may write is no place to read the old file from. */
    @Test
    @EnabledOnOs(OS.WINDOWS)
    void aVaultFolderOthersMayWriteIsNotSafe(@TempDir Path dir) throws Exception {
        PrivateFiles files = PrivateFiles.forCurrentUser();
        Path folder = Files.createDirectory(dir.resolve("vaults"));
        assertTrue(files.isSafeVaultFolder(folder), "a folder in the user's temp folder");
        AclFileAttributeView view = Files.getFileAttributeView(folder, AclFileAttributeView.class);
        List<AclEntry> acl = new ArrayList<>(view.getAcl());
        acl.add(AclEntry.newBuilder().setType(AclEntryType.ALLOW).setPrincipal(principal(folder, "Users"))
                .setPermissions(EnumSet.of(AclEntryPermission.READ_DATA, AclEntryPermission.WRITE_DATA)).build());
        view.setAcl(acl);
        assertFalse(files.isSafeVaultFolder(folder));
    }

    /** A planted file owned by someone else (needs SeRestorePrivilege to make: an administrator's test). */
    @Test
    @EnabledOnOs(OS.WINDOWS)
    void aFileOfAnotherOwnerIsRefused(@TempDir Path dir) throws Exception {
        PrivateFiles files = PrivateFiles.forCurrentUser();
        Path file = dir.resolve("x.instance");
        files.createPrivateFile(file);
        try {
            Files.setOwner(file, principal(file, "Users"));
        } catch (IOException e) {
            abort("cannot give a file away without SeRestorePrivilege: " + e.getMessage());
        }
        assertFalse(files.isTrustworthyFile(file));
    }

    private static UserPrincipal principal(Path file, String name) throws IOException {
        try {
            return file.getFileSystem().getUserPrincipalLookupService().lookupPrincipalByName(name);
        } catch (IOException e) {
            abort("no principal " + name + " (a localised Windows?)");
            throw e;
        }
    }
}
