package app.hatchlock.bridge.host;

import app.hatchlock.message.Code;
import app.hatchlock.message.Coded;
import app.hatchlock.web.WindowsSecurity;

import java.io.IOException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.NoSuchFileException;
import java.nio.file.attribute.GroupPrincipal;
import java.nio.file.attribute.UserPrincipal;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.List;
import java.util.Optional;

/**
 * Whether others than the user and the administrators could change what the browser runs
 * (docs/concepts/browser-extension.md 10.2, review findings R2 and N1). The browser starts the relay as the user, so
 * whoever can replace the relay, its runtime, the jar, a launcher configuration or a folder above them gets code
 * running as the user. Two sets of paths are checked:
 * <ul>
 *   <li><b>The installation itself</b>: the top folder and everything in it. Each entry must belong to a trusted
 *       owner and nobody else may write: on Linux and macOS no write bit for others and none for a group that is
 *       not trusted; on Windows no allow entry for an untrusted principal that grants write data, append data,
 *       write extended attributes, write attributes, delete, delete child, change permissions, take ownership, or a
 *       generic or maximum-allowed right (inherited entries included). A symbolic link inside it may point only to
 *       an entry inside it; a junction or other reparse point is refused.</li>
 *   <li><b>The folders above the top folder</b>, up to the root: only rights that let someone replace or redirect
 *       the path below count. Each must be a real folder (no link, no junction) of a trusted owner; on Linux and
 *       macOS the folder that contains the next one down must not be writable by others or an untrusted group
 *       unless its sticky bit is set; on Windows no untrusted principal may have {@code DELETE},
 *       {@code WRITE_DAC} or {@code WRITE_OWNER} (or a generic or maximum-allowed right) on a folder of the path,
 *       nor {@code FILE_DELETE_CHILD} on the folder that contains it. Creating new files next to the path, as
 *       Authenticated Users may in {@code C:\} or anyone in a sticky {@code /tmp}, changes nothing.</li>
 * </ul>
 * "Trusted" is the user and root; on Windows the user, SYSTEM, Administrators and TrustedInstaller. A group is
 * trusted if it is the user's private group (its name is the user's name), and on macOS also {@code admin} (as on
 * {@code /Applications}); on Linux no other group counts, not even root's. On macOS the top
 * folder must be in {@code /Applications} or {@code ~/Applications}, so that Gatekeeper's path randomisation can
 * never leave a manifest pointing at a temporary copy.
 * <p>
 * On Linux an entry whose group write bit is accepted must have no POSIX access control list ({@code setfacl}):
 * with one, the group bits are only the ACL's mask and may stand for other users or groups ({@link LinuxAcl}).
 * Limits: the access control lists of macOS ({@code chmod +a}) are not visible through the JDK and are not checked;
 * an administrator can change anything (trusted).
 */
public final class InstallationCheck {

    /** {@code S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464}, NT SERVICE\TrustedInstaller. */
    static final byte[] TRUSTED_INSTALLER = {1, 6, 0, 0, 0, 0, 0, 5, 0x50, 0, 0, 0,
            (byte) 0xb5, (byte) 0x89, (byte) 0xfb, (byte) 0x38, (byte) 0x19, (byte) 0x84, (byte) 0xc2, (byte) 0xcb,
            (byte) 0x5c, (byte) 0x6c, (byte) 0x23, (byte) 0x6d, (byte) 0x57, (byte) 0x00, (byte) 0x77, (byte) 0x6e,
            (byte) 0xc0, (byte) 0x02, (byte) 0x64, (byte) 0x87};

    // Windows access rights
    static final int FILE_WRITE_DATA = 0x0002;
    static final int FILE_APPEND_DATA = 0x0004;
    static final int FILE_WRITE_EA = 0x0010;
    static final int FILE_DELETE_CHILD = 0x0040;
    static final int FILE_WRITE_ATTRIBUTES = 0x0100;
    static final int DELETE = 0x0001_0000;
    static final int WRITE_DAC = 0x0004_0000;
    static final int WRITE_OWNER = 0x0008_0000;
    static final int MAXIMUM_ALLOWED = 0x0200_0000;
    static final int GENERIC_ALL = 0x1000_0000;
    static final int GENERIC_WRITE = 0x4000_0000;

    /** Rights that change an entry of the installation. */
    static final int INSTALLATION_WRITE = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_DELETE_CHILD
            | FILE_WRITE_ATTRIBUTES | DELETE | WRITE_DAC | WRITE_OWNER | MAXIMUM_ALLOWED | GENERIC_ALL | GENERIC_WRITE;
    /** Rights on a folder above the installation that let someone rename or replace it. */
    static final int FOLDER_REPLACE = DELETE | WRITE_DAC | WRITE_OWNER | MAXIMUM_ALLOWED | GENERIC_ALL;
    /** Rights on the folder that contains a folder of the path that let someone remove that folder. */
    static final int PARENT_REPLACE = FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER | MAXIMUM_ALLOWED | GENERIC_ALL;

    static final int OTHERS_WRITE = 0002;
    static final int GROUP_WRITE = 0020;
    static final int STICKY = 01000;

    /** At most this many entries in an installation (a jpackage image has a few hundred). */
    static final int MAX_ENTRIES = 20_000;

    /**
     * Every {@code problem} of {@link Why}, as docs/API.md and the web app (VARIANTS in web/src/api/serverMessages.ts)
     * list them; a test checks all three agree.
     */
    public static final List<String> PROBLEMS = List.of("notAbsolute", "notInApplications", "relayMissing",
            "cannotCheck", "notRealFolder", "notRealFile", "missing", "link", "tooManyFiles", "specialFile", "linkLeaves",
            "owner", "everyoneWrites", "groupWrites", "acl", "othersRename", "noSecurityInfo", "otherAccount",
            "othersChange", "othersReplace", "othersRemove", "noAccessList", "unknownAccessEntry");

    /**
     * What is wrong with a path: a stable {@code problem} (docs/API.md, "Message codes", {@code INSTALLATION_PATH}),
     * the values it names, and the English text.
     *
     * @param problem e.g. {@code othersRename}
     * @param text    the English text after the path, e.g. "lets others rename what it contains"
     * @param data    further values of the text, e.g. {@code {"owner": "bob"}}
     */
    public record Why(String problem, String text, Map<String, Object> data) {
        public Why {
            if (!PROBLEMS.contains(problem)) {
                throw new IllegalArgumentException("Unknown problem: " + problem);
            }
            Objects.requireNonNull(text, "text");
            data = Map.copyOf(data);
        }

        static Optional<Why> of(String problem, String text) {
            return Optional.of(new Why(problem, text, Map.of()));
        }

        static Optional<Why> of(String problem, String text, String field, String value) {
            return Optional.of(new Why(problem, text, value == null ? Map.of() : Map.of(field, value)));
        }
    }

    /**
     * Why a check failed: the path and what is wrong with it. As a coded message ({@link Code#INSTALLATION_PATH}) its
     * data are the path, the {@code problem} and the values of {@link Why#data}.
     */
    public record Refusal(Path path, Why why) implements Coded {
        public Refusal {
            Objects.requireNonNull(path, "path");
            Objects.requireNonNull(why, "why");
        }

        /** What is wrong with the path, in English, e.g. "lets others change it". */
        public String reason() {
            return why.text();
        }

        /** For the user: the path and what is wrong with it, e.g. "C:\\Hatchlock lets others change it." */
        public String message() {
            return path + " " + why.text() + ".";
        }

        @Override
        public Code code() {
            return Code.INSTALLATION_PATH;
        }

        @Override
        public Map<String, Object> data() {
            Map<String, Object> data = new LinkedHashMap<>(why.data());
            data.put("path", path.toString());
            data.put("problem", why.problem());
            return data;
        }
    }

    /** What a check needs to know of a path, not following links. */
    public enum Kind { FILE, FOLDER, LINK, OTHER, MISSING }

    /**
     * One path: its kind; on Linux and macOS its owner's and group's names and its mode; on Windows its owner and
     * DACL; for a link, its target as a real path (null if it does not resolve).
     */
    public record Info(Kind kind, String owner, String group, int mode, WindowsSecurity.Descriptor descriptor,
                       Path linkTarget, boolean accessControlList) {
        public static Info posix(Kind kind, String owner, String group, int mode) {
            return new Info(kind, owner, group, mode, null, null, false);
        }

        public static Info windows(Kind kind, WindowsSecurity.Descriptor descriptor) {
            return new Info(kind, null, null, 0, descriptor, null, false);
        }

        public Info withLinkTarget(Path target) {
            return new Info(kind, owner, group, mode, descriptor, target, accessControlList);
        }

        /** Linux: the entry has a POSIX ACL, so its group bits are the ACL's mask ({@link LinuxAcl}). */
        public Info withAccessControlList(boolean present) {
            return new Info(kind, owner, group, mode, descriptor, linkTarget, present);
        }
    }

    /** Reads paths; replaced by a map in tests. */
    public interface Probe {
        Info info(Path path) throws IOException;

        List<Path> children(Path folder) throws IOException;
    }

    private final Installation.Os os;
    private final String user;
    private final byte[] userSid;
    private final Path home;
    private final Probe probe;

    /**
     * @param user    the user's name (Linux, macOS); null on Windows
     * @param userSid the user's SID (Windows); null elsewhere
     * @param home    the home folder (for {@code ~/Applications} on macOS)
     */
    public InstallationCheck(Installation.Os os, String user, byte[] userSid, Path home, Probe probe) {
        this.os = os;
        this.user = user;
        this.userSid = userSid == null ? null : userSid.clone();
        this.home = home;
        this.probe = probe;
    }

    /** The check for the current user on this system. */
    public static InstallationCheck forCurrentUser() throws IOException {
        Installation.Os os = Installation.Os.current();
        Path home = Path.of(System.getProperty("user.home"));
        if (os == Installation.Os.WINDOWS) {
            return new InstallationCheck(os, null, WindowsSecurity.currentUser(), home, new WindowsProbe());
        }
        return new InstallationCheck(os, System.getProperty("user.name"), null, home, PosixProbe.forThisSystem());
    }

    /** Checks an installation: empty if the browser may run its relay. */
    public Optional<Refusal> check(Installation installation) {
        try {
            Path top = installation.top();
            if (!top.isAbsolute() || !top.normalize().equals(top)) {
                return refuse(top, Why.of("notAbsolute", "is not an absolute path"));
            }
            if (os == Installation.Os.MAC && !inApplications(top)) {
                return refuse(top, Why.of("notInApplications", "is not in /Applications or ~/Applications"));
            }
            Optional<Refusal> above = checkAbove(top);
            if (above.isPresent()) {
                return above;
            }
            Optional<Refusal> inside = checkTree(top);
            if (inside.isPresent()) {
                return inside;
            }
            Info relay = probe.info(installation.relay());
            if (relay.kind() != Kind.FILE) {
                return refuse(installation.relay(), Why.of("relayMissing", "is missing (the relay)"));
            }
            return Optional.empty();
        } catch (IOException | RuntimeException e) {
            return refuse(installation.top(), cannotCheck(e));
        }
    }

    /**
     * Checks a written host manifest: the file and its folder as part of an installation (no write by others), the
     * folders above them by the rules for folders above an installation.
     */
    public Optional<Refusal> checkManifest(Path manifest) {
        try {
            Path folder = manifest.getParent();
            Optional<Refusal> above = checkAbove(folder);
            if (above.isPresent()) {
                return above;
            }
            for (Path path : List.of(folder, manifest)) {
                Info info = probe.info(path);
                Kind expected = path.equals(folder) ? Kind.FOLDER : Kind.FILE;
                if (info.kind() != expected) {
                    return refuse(path, expected == Kind.FOLDER ? Why.of("notRealFolder", "is not a real folder")
                            : Why.of("notRealFile", "is not a real file"));
                }
                Optional<Why> why = installed(info);
                if (why.isPresent()) {
                    return refuse(path, why);
                }
            }
            return Optional.empty();
        } catch (IOException | RuntimeException e) {
            return refuse(manifest, cannotCheck(e));
        }
    }

    private boolean inApplications(Path top) {
        Path parent = top.getParent();
        // the root of the path itself, not "/": the same decision whatever system the tests run on
        return parent != null && top.getRoot() != null && (parent.equals(top.getRoot().resolve("Applications"))
                || home != null && parent.equals(home.resolve("Applications")));
    }

    /** The folders above {@code start}, up to the root. */
    Optional<Refusal> checkAbove(Path start) throws IOException {
        Path child = start;
        Info childInfo = probe.info(start);
        if (childInfo.kind() == Kind.MISSING) {
            return refuse(start, Why.of("missing", "is missing"));
        }
        if (childInfo.kind() == Kind.LINK || childInfo.kind() == Kind.OTHER) {
            return refuse(start, Why.of("link", "is a link or junction"));
        }
        Path folder = start.getParent();
        while (folder != null) {
            Info info = probe.info(folder);
            if (info.kind() != Kind.FOLDER) {
                return refuse(folder, info.kind() == Kind.MISSING ? Why.of("missing", "is missing")
                        : Why.of("link", "is a link or junction"));
            }
            Optional<Why> why = above(info, childInfo);
            if (why.isPresent()) {
                return refuse(folder, why);
            }
            child = folder;
            childInfo = info;
            folder = folder.getParent();
        }
        return Optional.empty();
    }

    /** Every entry in the top folder, without following links. */
    Optional<Refusal> checkTree(Path top) throws IOException {
        Path realTop = top;
        Deque<Path> pending = new ArrayDeque<>();
        pending.push(top);
        int count = 0;
        while (!pending.isEmpty()) {
            Path path = pending.pop();
            if (++count > MAX_ENTRIES) {
                return refuse(top, Why.of("tooManyFiles", "has too many files"));
            }
            Info info = probe.info(path);
            switch (info.kind()) {
                case MISSING -> {
                    return refuse(path, Why.of("missing", "is missing"));
                }
                case OTHER -> {
                    return refuse(path, Why.of("specialFile", "is a junction or special file"));
                }
                case LINK -> {
                    Path target = info.linkTarget();
                    if (target == null || !target.startsWith(realTop) || target.equals(path)) {
                        return refuse(path, Why.of("linkLeaves", "is a link that leaves the installation"));
                    }
                    continue; // the target is checked as an entry of the installation itself
                }
                default -> {
                    // checked below
                }
            }
            Optional<Why> why = installed(info);
            if (why.isPresent()) {
                return refuse(path, why);
            }
            if (info.kind() == Kind.FOLDER) {
                for (Path child : probe.children(path)) {
                    pending.push(child);
                }
            }
        }
        return Optional.empty();
    }

    // ---- decisions (pure) ----

    /** An entry of the installation: why others could change it, if they can. */
    Optional<Why> installed(Info info) {
        if (os == Installation.Os.WINDOWS) {
            return windowsInstalled(info.descriptor(), userSid);
        }
        if (!trustedOwner(info.owner())) {
            return Why.of("owner", "is owned by " + info.owner(), "owner", info.owner());
        }
        if ((info.mode() & OTHERS_WRITE) != 0) {
            return Why.of("everyoneWrites", "is writable by everyone");
        }
        if ((info.mode() & GROUP_WRITE) != 0 && !trustedGroup(info.group())) {
            return Why.of("groupWrites", "is writable by the group " + info.group(), "groupName", info.group());
        }
        if ((info.mode() & GROUP_WRITE) != 0 && info.accessControlList()) {
            return Why.of("acl", "has an access control list (setfacl) that may let others write");
        }
        return Optional.empty();
    }

    /** A folder above the installation, with the next path down: why it allows replacing that path, if it does. */
    Optional<Why> above(Info folder, Info child) {
        if (os == Installation.Os.WINDOWS) {
            return windowsAbove(folder.descriptor(), child.descriptor(), userSid);
        }
        if (!trustedOwner(folder.owner())) {
            return Why.of("owner", "is owned by " + folder.owner(), "owner", folder.owner());
        }
        boolean othersMayWrite = (folder.mode() & OTHERS_WRITE) != 0
                || (folder.mode() & GROUP_WRITE) != 0
                && (!trustedGroup(folder.group()) || folder.accessControlList());
        if (othersMayWrite && (folder.mode() & STICKY) == 0) {
            return Why.of("othersRename", "lets others rename what it contains");
        }
        return Optional.empty();
    }

    private boolean trustedOwner(String owner) {
        return owner != null && (owner.equals(user) || owner.equals("root"));
    }

    /**
     * The user's private group (named as the user, review N1: no other group counts on Linux, not even root's) and
     * on macOS {@code admin}.
     */
    private boolean trustedGroup(String group) {
        if (group == null) {
            return false;
        }
        return group.equals(user) || os == Installation.Os.MAC && group.equals("admin");
    }

    static boolean trustedSid(byte[] sid, byte[] user) {
        return sid != null && (Arrays.equals(sid, user) || Arrays.equals(sid, WindowsSecurity.SYSTEM)
                || Arrays.equals(sid, WindowsSecurity.ADMINISTRATORS) || Arrays.equals(sid, TRUSTED_INSTALLER));
    }

    /** Windows: an entry of the installation. */
    static Optional<Why> windowsInstalled(WindowsSecurity.Descriptor descriptor, byte[] user) {
        if (descriptor == null) {
            return Why.of("noSecurityInfo", "has no security information");
        }
        if (!trustedSid(descriptor.owner(), user)) {
            return Why.of("otherAccount", "is owned by another account");
        }
        return untrustedRights(descriptor, user, INSTALLATION_WRITE, "othersChange", "lets others change it");
    }

    /** Windows: a folder above the installation and the next path down. */
    static Optional<Why> windowsAbove(WindowsSecurity.Descriptor folder, WindowsSecurity.Descriptor child,
                                         byte[] user) {
        if (folder == null || child == null) {
            return Why.of("noSecurityInfo", "has no security information");
        }
        if (!trustedSid(folder.owner(), user)) {
            return Why.of("otherAccount", "is owned by another account");
        }
        Optional<Why> self = untrustedRights(folder, user, FOLDER_REPLACE, "othersReplace",
                "lets others rename it or change its permissions");
        if (self.isPresent()) {
            return self;
        }
        return untrustedRights(folder, user, PARENT_REPLACE, "othersRemove", "lets others remove what it contains");
    }

    /**
     * Whether an allow entry for an untrusted principal grants any of {@code rights}. Entries that apply only to
     * children ({@code INHERIT_ONLY}) do not apply to the entry itself; deny entries only take rights away; an
     * allow entry of a type that is not understood is a refusal, as is a NULL DACL.
     */
    static Optional<Why> untrustedRights(WindowsSecurity.Descriptor descriptor, byte[] user, int rights,
                                         String problem, String reason) {
        if (descriptor.aces() == null) {
            return Why.of("noAccessList", "lets everyone change it (no access list)");
        }
        for (WindowsSecurity.Ace ace : descriptor.aces()) {
            if ((ace.flags() & WindowsSecurity.INHERIT_ONLY_ACE) != 0) {
                continue;
            }
            switch (ace.type()) {
                case WindowsSecurity.ACCESS_DENIED_ACE_TYPE, WindowsSecurity.ACCESS_DENIED_OBJECT_ACE_TYPE,
                     WindowsSecurity.ACCESS_DENIED_CALLBACK_ACE_TYPE,
                     WindowsSecurity.ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE -> {
                    // takes rights away
                }
                case WindowsSecurity.ACCESS_ALLOWED_ACE_TYPE -> {
                    if (!trustedSid(ace.sid(), user) && (ace.mask() & rights) != 0) {
                        return Why.of(problem, reason);
                    }
                }
                default -> {
                    return Why.of("unknownAccessEntry", "has an access entry that cannot be checked");
                }
            }
        }
        return Optional.empty();
    }

    private static Optional<Refusal> refuse(Path path, Optional<Why> why) {
        return Optional.of(new Refusal(path, why.orElseThrow()));
    }

    /** A check that failed with an exception: its class name, never its message. */
    static Optional<Why> cannotCheck(Exception e) {
        return Why.of("cannotCheck", "cannot be checked: " + e.getClass().getSimpleName(), "exception",
                e.getClass().getSimpleName());
    }

    // ---- reading the file system ----

    /** Linux and macOS: owner and group names and the mode ({@code unix:mode}, which has the sticky bit). */
    static final class PosixProbe implements Probe {
        /** Whether an entry has a POSIX ACL; asked only on Linux, for entries with the group write bit. */
        private final java.util.function.Predicate<Path> accessControlList;

        PosixProbe(java.util.function.Predicate<Path> accessControlList) {
            this.accessControlList = accessControlList;
        }

        /** For this system: Linux reads ACLs ({@link LinuxAcl}); macOS ACLs are not visible (class comment). */
        static PosixProbe forThisSystem() {
            return new PosixProbe(Installation.Os.current() == Installation.Os.LINUX ? LinuxAcl::present : path -> false);
        }

        @Override
        public Info info(Path path) throws IOException {
            Map<String, Object> attributes;
            try {
                // one call: the relay runs this at every start
                attributes = Files.readAttributes(path, "unix:mode,owner,group,isSymbolicLink,isDirectory,isRegularFile",
                        LinkOption.NOFOLLOW_LINKS);
            } catch (NoSuchFileException e) {
                return Info.posix(Kind.MISSING, null, null, 0);
            }
            Kind kind = (Boolean) attributes.get("isSymbolicLink") ? Kind.LINK
                    : (Boolean) attributes.get("isDirectory") ? Kind.FOLDER
                    : (Boolean) attributes.get("isRegularFile") ? Kind.FILE : Kind.OTHER;
            Info info = Info.posix(kind, ((UserPrincipal) attributes.get("owner")).getName(),
                    ((GroupPrincipal) attributes.get("group")).getName(), (Integer) attributes.get("mode"));
            if (kind == Kind.LINK) {
                Path target;
                try {
                    target = path.toRealPath();
                } catch (IOException e) {
                    target = null;
                }
                return info.withLinkTarget(target);
            }
            if ((info.mode() & GROUP_WRITE) != 0) {
                return info.withAccessControlList(accessControlList.test(path));
            }
            return info;
        }

        @Override
        public List<Path> children(Path folder) throws IOException {
            List<Path> children = new ArrayList<>();
            try (DirectoryStream<Path> stream = Files.newDirectoryStream(folder)) {
                stream.forEach(children::add);
            }
            return children;
        }
    }

    /** Windows: owner and DACL through {@link WindowsSecurity}; junctions and other reparse points are OTHER. */
    static final class WindowsProbe implements Probe {
        @Override
        public Info info(Path path) throws IOException {
            if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
                return Info.windows(Kind.MISSING, null);
            }
            BasicFileAttributes basic = Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            if (basic.isSymbolicLink() || basic.isOther()) {
                return Info.windows(Kind.OTHER, null); // links are not expected in a Windows installation
            }
            Kind kind = basic.isDirectory() ? Kind.FOLDER : Kind.FILE;
            return Info.windows(kind, WindowsSecurity.read(path));
        }

        @Override
        public List<Path> children(Path folder) throws IOException {
            List<Path> children = new ArrayList<>();
            try (DirectoryStream<Path> stream = Files.newDirectoryStream(folder)) {
                stream.forEach(children::add);
            }
            return children;
        }
    }
}
