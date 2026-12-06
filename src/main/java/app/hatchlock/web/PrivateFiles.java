package app.hatchlock.web;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import static java.nio.charset.StandardCharsets.US_ASCII;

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
            var lookup = FileSystems.getDefault().getUserPrincipalLookupService();
            UserPrincipal root;
            try {
                root = lookup.lookupPrincipalByName("root");
            } catch (IOException e) {
                root = null;
            }
            return new Posix(lookup.lookupPrincipalByName(System.getProperty("user.name")), root);
        }
        return new Windows(WindowsSecurity.currentUser(), WindowsSecurity.defaultOwner());
    }

    /**
     * Whether the base folder (home, {@code %LOCALAPPDATA%}) may hold the instance folders:
     * on Linux and macOS not writable by group or others.
     */
    abstract boolean isSafeBase(Path base) throws IOException;

    /**
     * Whether an existing folder may hold private files of this user: a real folder (not a link,
     * junction or anything else) owned by the user. {@code own} is the app's own last folder
     * ({@code instances}); a folder above it may also belong to root (Linux, macOS) or to SYSTEM
     * or Administrators (Windows, where the installer creates {@code Hatchlock}), and on Linux
     * and macOS must not be writable by group or others.
     */
    abstract boolean isPrivateFolder(Path folder, boolean own) throws IOException;

    /** Whether the app's own folder is owner-only: mode 700, or (Windows) a DACL for nobody else. */
    abstract boolean isRestricted(Path folder) throws IOException;

    /** Creates a folder that only the user can use; its parent exists. */
    abstract void createPrivateFolder(Path folder) throws IOException;

    /** Makes the app's own folder owner-only (again), whatever it was. */
    abstract void restrict(Path folder) throws IOException;

    /** Creates an empty file only the user can read and write. */
    abstract void createPrivateFile(Path file) throws IOException;

    abstract boolean isPrivateRegularFile(Path file) throws IOException;

    /** The outcome of {@link #read}. */
    record Contents(Optional<String> text, boolean untrusted) {
        static final Contents MISSING = new Contents(Optional.empty(), false);
        static final Contents UNTRUSTED = new Contents(Optional.empty(), true);
    }

    /**
     * Reads a file if it may be trusted: a regular file (not a link), at most {@link #MAX_SIZE}
     * bytes, owned by the user, and writable by nobody else (POSIX: mode 600; Windows: no entry
     * that grants write to anybody but the user, SYSTEM and Administrators). It is opened without
     * following links, and its identity (file key, creation and modification time, size) must be
     * the same after reading as when it was checked, so a file swapped in between is refused.
     */
    final Contents read(Path file) {
        try {
            if (!Files.exists(file, LinkOption.NOFOLLOW_LINKS)) {
                return Contents.MISSING;
            }
            BasicFileAttributes before = Files.readAttributes(file, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            if (!before.isRegularFile() || before.size() > MAX_SIZE || !isPrivateRegularFile(file)) {
                return Contents.UNTRUSTED;
            }
            ByteBuffer buffer = ByteBuffer.allocate(MAX_SIZE + 1);
            Set<OpenOption> options = Set.of(StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS);
            try (SeekableByteChannel channel = Files.newByteChannel(file, options)) {
                while (buffer.hasRemaining() && channel.read(buffer) >= 0) {
                    // until the end or one byte beyond the limit
                }
            }
            BasicFileAttributes after = Files.readAttributes(file, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            if (buffer.position() > MAX_SIZE || !sameFile(before, after)) {
                return Contents.UNTRUSTED;
            }
            // The token is kept as a String (it is one in the server as well); the bytes need no wiping.
            return new Contents(Optional.of(new String(buffer.array(), 0, buffer.position(), US_ASCII)), false);
        } catch (IOException | RuntimeException e) {
            return Contents.UNTRUSTED; // also a link where a file was checked (no-follow open)
        }
    }

    private static boolean sameFile(BasicFileAttributes before, BasicFileAttributes after) {
        return after.isRegularFile() && Objects.equals(before.fileKey(), after.fileKey())
                && before.creationTime().equals(after.creationTime())
                && before.lastModifiedTime().equals(after.lastModifiedTime()) && before.size() == after.size();
    }

    /** Whether {@link #read} trusts the file (tests). */
    final boolean isTrustworthyFile(Path file) {
        Contents contents = read(file);
        return !contents.untrusted() && contents.text().isPresent();
    }

    static final class Posix extends PrivateFiles {
        private static final Set<PosixFilePermission> OWNER_ONLY_FOLDER = PosixFilePermissions.fromString("rwx------");
        private static final Set<PosixFilePermission> OWNER_ONLY_FILE = PosixFilePermissions.fromString("rw-------");
        private static final Set<PosixFilePermission> WRITE_BY_OTHERS =
                Set.of(PosixFilePermission.GROUP_WRITE, PosixFilePermission.OTHERS_WRITE);

        private final UserPrincipal user;
        private final UserPrincipal root;

        /** @param root the superuser, accepted as owner of the folders above {@code instances}; may be null */
        Posix(UserPrincipal user, UserPrincipal root) {
            this.user = user;
            this.root = root;
        }

        @Override
        boolean isSafeBase(Path base) throws IOException {
            return Files.getPosixFilePermissions(base).stream().noneMatch(WRITE_BY_OTHERS::contains);
        }

        @Override
        boolean isPrivateFolder(Path folder, boolean own) throws IOException {
            PosixFileAttributes attributes = Files.readAttributes(folder, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            if (!attributes.isDirectory()) {
                return false; // also a symbolic link
            }
            if (own) {
                return attributes.owner().equals(user); // its mode is restricted by the caller
            }
            return (attributes.owner().equals(user) || attributes.owner().equals(root))
                    && attributes.permissions().stream().noneMatch(WRITE_BY_OTHERS::contains);
        }

        @Override
        boolean isRestricted(Path folder) throws IOException {
            return Files.getPosixFilePermissions(folder, LinkOption.NOFOLLOW_LINKS).equals(OWNER_ONLY_FOLDER);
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
            if (!isRestricted(folder)) {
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
        /** The owner this process gives new files: the user, or Administrators when elevated. */
        private final byte[] defaultOwner;

        Windows(byte[] user, byte[] defaultOwner) {
            this.user = user.clone();
            this.defaultOwner = defaultOwner.clone();
        }

        private boolean isUserOrDefaultOwner(byte[] sid) {
            return Arrays.equals(sid, user) || Arrays.equals(sid, defaultOwner);
        }

        /** Who gets access to the app's own folder and files: the user and the default owner. */
        private List<byte[]> owners() {
            return Arrays.equals(user, defaultOwner) ? List.of(user) : List.of(user, defaultOwner);
        }

        @Override
        boolean isSafeBase(Path base) {
            return true; // %LOCALAPPDATA% is in the user's profile
        }

        @Override
        boolean isPrivateFolder(Path folder, boolean own) throws IOException {
            // a junction is neither a link nor a folder for the JDK ("other"): refused as well
            BasicFileAttributes basic = Files.readAttributes(folder, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            if (!basic.isDirectory() || basic.isOther() || basic.isSymbolicLink()) {
                return false;
            }
            byte[] owner = WindowsSecurity.read(folder).owner();
            return own ? isUserOrDefaultOwner(owner) : WindowsSecurity.isUserSystemOrAdministrators(owner, user)
                    || isUserOrDefaultOwner(owner);
        }

        @Override
        boolean isRestricted(Path folder) throws IOException {
            return WindowsSecurity.onlyTrustedHaveAccess(WindowsSecurity.read(folder), owners());
        }

        @Override
        void createPrivateFolder(Path folder) throws IOException {
            Files.createDirectory(folder);
            WindowsSecurity.setPrivate(folder, true, owners());
        }

        /**
         * Always sets the protected owner-only DACL again (cheap, idempotent): entries inherited
         * from above, or added to the folder later, never reach the token files in it.
         */
        @Override
        void restrict(Path folder) throws IOException {
            WindowsSecurity.setPrivate(folder, true, owners());
            if (!isRestricted(folder)) {
                throw new IOException("could not make " + folder + " private");
            }
        }

        /**
         * Created in the app's own folder, whose protected DACL it inherits (private from its
         * first moment); then given a protected DACL of its own.
         */
        @Override
        void createPrivateFile(Path file) throws IOException {
            Files.createFile(file);
            WindowsSecurity.setPrivate(file, false, owners());
        }

        /**
         * The owner must be the user, or the owner this process gives its own files (Administrators
         * for an elevated administrator). A user who is not an administrator cannot assign
         * Administrators, nor anybody else, without {@code SeRestorePrivilege}, so planting stays
         * impossible.
         */
        @Override
        boolean isPrivateRegularFile(Path file) throws IOException {
            WindowsSecurity.Descriptor descriptor = WindowsSecurity.read(file);
            return isUserOrDefaultOwner(descriptor.owner()) && WindowsSecurity.onlyTrustedMayWrite(descriptor, user);
        }
    }
}
