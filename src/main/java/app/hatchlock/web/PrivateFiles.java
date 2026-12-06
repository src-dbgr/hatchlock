package app.hatchlock.web;

import java.io.IOException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

/**
 * Files and folders that only the current user may use, and the checks that a file or folder
 * found on disk is one: on Linux and macOS through owner and mode, on Windows through owner and
 * access control list ({@link WindowsSecurity}). Every check fails closed: an error reading the
 * owner or the permissions is a refusal.
 */
abstract class PrivateFiles {

    static final int MAX_SIZE = 1024;

    /** For the current user on this system. */
    static PrivateFiles forCurrentUser() throws IOException {
        if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            return new Posix(FileSystems.getDefault().getUserPrincipalLookupService()
                    .lookupPrincipalByName(System.getProperty("user.name")));
        }
        return new Windows(WindowsSecurity.currentUser());
    }

    /**
     * Whether an existing folder may hold private files of this user: a folder (not a link,
     * junction or anything else) owned by the user (on Windows also SYSTEM or Administrators,
     * which own folders the installer created).
     */
    abstract boolean isPrivateFolder(Path folder) throws IOException;

    /** Creates a folder that only the user can use; its parent exists. */
    abstract void createPrivateFolder(Path folder) throws IOException;

    /** Makes an existing folder of the user owner-only again (POSIX: mode 700), whatever it was. */
    abstract void restrict(Path folder) throws IOException;

    /** Creates an empty file only the user can read and write. */
    abstract void createPrivateFile(Path file) throws IOException;

    /**
     * Whether a file may be trusted: a regular file (not a link), at most {@link #MAX_SIZE}
     * bytes, owned by the user, and writable by nobody else (POSIX: mode 600; Windows: no entry
     * that grants write to anybody but the user, SYSTEM and Administrators).
     */
    final boolean isTrustworthyFile(Path file) {
        try {
            if (!Files.exists(file, LinkOption.NOFOLLOW_LINKS)) {
                return false;
            }
            BasicFileAttributes basic = Files.readAttributes(file, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            return basic.isRegularFile() && basic.size() <= MAX_SIZE && isPrivateRegularFile(file);
        } catch (IOException | RuntimeException e) {
            return false;
        }
    }

    abstract boolean isPrivateRegularFile(Path file) throws IOException;

    static final class Posix extends PrivateFiles {
        private static final Set<PosixFilePermission> OWNER_ONLY_FOLDER = PosixFilePermissions.fromString("rwx------");
        private static final Set<PosixFilePermission> OWNER_ONLY_FILE = PosixFilePermissions.fromString("rw-------");

        private final UserPrincipal user;

        Posix(UserPrincipal user) {
            this.user = user;
        }

        @Override
        boolean isPrivateFolder(Path folder) throws IOException {
            PosixFileAttributes attributes = Files.readAttributes(folder, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            return attributes.isDirectory() && attributes.owner().equals(user);
        }

        @Override
        void createPrivateFolder(Path folder) throws IOException {
            // the mode is given at creation (never wider than 700, whatever the umask), and set
            // again afterwards, since the umask can only take bits away
            Files.createDirectory(folder, PosixFilePermissions.asFileAttribute(OWNER_ONLY_FOLDER));
            Files.setPosixFilePermissions(folder, OWNER_ONLY_FOLDER);
        }

        @Override
        void restrict(Path folder) throws IOException {
            if (!Files.getPosixFilePermissions(folder, LinkOption.NOFOLLOW_LINKS).equals(OWNER_ONLY_FOLDER)) {
                Files.setPosixFilePermissions(folder, OWNER_ONLY_FOLDER);
            }
        }

        @Override
        void createPrivateFile(Path file) throws IOException {
            Files.createFile(file, PosixFilePermissions.asFileAttribute(OWNER_ONLY_FILE));
            Files.setPosixFilePermissions(file, OWNER_ONLY_FILE);
        }

        @Override
        boolean isPrivateRegularFile(Path file) throws IOException {
            PosixFileAttributes posix = Files.readAttributes(file, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            return posix.owner().equals(user) && posix.permissions().equals(OWNER_ONLY_FILE);
        }
    }

    static final class Windows extends PrivateFiles {
        private final byte[] user;

        Windows(byte[] user) {
            this.user = user.clone();
        }

        @Override
        boolean isPrivateFolder(Path folder) throws IOException {
            // a junction is neither a link nor a folder for the JDK ("other"): refused as well
            BasicFileAttributes basic = Files.readAttributes(folder, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            return basic.isDirectory() && !basic.isOther()
                    && WindowsSecurity.isUserSystemOrAdministrators(WindowsSecurity.read(folder).owner(), user);
        }

        @Override
        void createPrivateFolder(Path folder) throws IOException {
            Files.createDirectory(folder);
            ownerOnly(folder);
        }

        @Override
        void restrict(Path folder) throws IOException {
            if (!WindowsSecurity.onlyTrustedMayWrite(WindowsSecurity.read(folder), user)) {
                ownerOnly(folder);
            }
        }

        @Override
        void createPrivateFile(Path file) throws IOException {
            Files.createFile(file);
            ownerOnly(file);
        }

        /**
         * The owner must be the user. SYSTEM and Administrators are accepted as owner too: an
         * elevated administrator's files are owned by Administrators, and a user who is not an
         * administrator cannot make a file owned by either (nor by anybody else) without
         * {@code SeRestorePrivilege}, so planting stays impossible.
         */
        @Override
        boolean isPrivateRegularFile(Path file) throws IOException {
            WindowsSecurity.Descriptor descriptor = WindowsSecurity.read(file);
            return WindowsSecurity.isUserSystemOrAdministrators(descriptor.owner(), user)
                    && WindowsSecurity.onlyTrustedMayWrite(descriptor, user);
        }

        /**
         * Only the owner and the user (the same one, unless an elevated administrator's files are
         * owned by Administrators), instead of the entries inherited from the folder.
         */
        private static void ownerOnly(Path path) throws IOException {
            AclFileAttributeView acl = Files.getFileAttributeView(path, AclFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
            if (acl == null) {
                throw new IOException("no access control list on " + path);
            }
            List<AclEntry> entries = new ArrayList<>();
            entries.add(fullControl(acl.getOwner()));
            try {
                UserPrincipal user = path.getFileSystem().getUserPrincipalLookupService()
                        .lookupPrincipalByName(System.getProperty("user.name"));
                if (!user.equals(acl.getOwner())) {
                    entries.add(fullControl(user));
                }
            } catch (IOException ignored) {
                // the owner alone
            }
            acl.setAcl(entries);
        }

        private static AclEntry fullControl(UserPrincipal principal) {
            return AclEntry.newBuilder()
                    .setType(AclEntryType.ALLOW)
                    .setPrincipal(principal)
                    .setPermissions(EnumSet.allOf(AclEntryPermission.class))
                    .build();
        }
    }
}
