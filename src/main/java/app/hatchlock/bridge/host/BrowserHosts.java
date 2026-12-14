package app.hatchlock.bridge.host;

import app.hatchlock.message.Code;
import app.hatchlock.message.Coded;
import app.hatchlock.message.Notice;
import app.hatchlock.web.WindowsSecurity;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Function;

/**
 * Registers the relay as the native messaging host of the user's browsers, on the user's request
 * (docs/concepts/browser-extension.md 10.2): {@code hatch browser setup}, {@code remove}, {@code status} and the
 * Browsers dialog of the web app.
 * <ul>
 *   <li><b>Setup</b> works only from an installed package ({@link Installation#current}) and only after the
 *       installation check ({@link InstallationCheck}) passed. It writes the manifest of each browser whose profile
 *       folder exists, owner-only and atomically, and on Windows sets the browser's key under
 *       {@code HKEY_CURRENT_USER} to it; then it checks each written manifest and its folders the same way, and
 *       takes back a registration that fails.</li>
 *   <li><b>Development setup</b> ({@link #setupDevelopment}, {@code hatch browser setup --dev} only) does the same
 *       with the development ids of the extension ({@link ExtensionIds}) and a description of its own, also while
 *       the store ids are placeholders.</li>
 *   <li><b>Remove</b> deletes every manifest of the host name and every key, wherever the browser is, of either
 *       kind.</li>
 *   <li><b>At every start</b> of the app ({@link #recheck}) every registration is checked again: one that is not
 *       exactly a manifest Hatchlock writes (store or development ids, for the relay it names), one with the store
 *       ids while they are placeholders, one whose relay is gone, whose installation others could now change, or
 *       whose manifest others could change, is removed, and the app says why.</li>
 * </ul>
 * Nothing needs administrator rights; nothing outside the user's own folders and registry hive is written.
 */
public final class BrowserHosts {

    /** The state of one browser. */
    public enum State {
        /** The browser has not run as this user, and nothing is registered for it. */
        NOT_FOUND,
        /** The browser is there, and the host is not registered. */
        NOT_SET_UP,
        /** The host is registered for this installation, with the store ids. */
        SET_UP,
        /** The host is registered for this installation with the development ids ({@code setup --dev}). */
        DEVELOPMENT,
        /** A registration of the host name that is not this installation's (another copy, a moved folder, old ids). */
        OTHER
    }

    /** One browser: whether it was found, its state, its manifest and the relay a registration names. */
    public record BrowserStatus(String browser, boolean found, State state, String manifest, String relay) {
    }

    /**
     * What the user sees: the installation (null if this is not one), why setup is refused (null if it is
     * possible), whether the extension ids are still placeholders, the browsers, what the last action changed and
     * any notice of the check at start. {@code refusal}, {@code changes} and {@code notice} are the English texts
     * (the command line); {@code refusalDetail}, {@code changeDetails} and {@code noticeDetails} the same with their
     * codes (docs/API.md, "Message codes"), one notice per browser the check at start removed.
     */
    public record Report(String installation, String refusal, boolean placeholderIds, List<BrowserStatus> browsers,
                         List<String> changes, String notice, Notice refusalDetail, List<Notice> changeDetails,
                         List<Notice> noticeDetails) {
        public Report {
            browsers = List.copyOf(browsers);
            changes = List.copyOf(changes);
            changeDetails = List.copyOf(changeDetails);
            noticeDetails = List.copyOf(noticeDetails);
        }
    }

    /** Writes and deletes manifest files owner-only; replaced in tests. */
    public interface ManifestFiles {
        void write(Path manifest, byte[] content) throws IOException;

        void delete(Path manifest) throws IOException;
    }

    static final int MAX_MANIFEST = 64 * 1024;

    private final Installation.Os os;
    private final List<HostManifests.Location> locations;
    private final Optional<Installation> installation;
    private final Function<Installation, Optional<InstallationCheck.Refusal>> installationCheck;
    private final Function<Path, Optional<InstallationCheck.Refusal>> manifestCheck;
    private final Registry registry;
    private final ManifestFiles files;
    private final boolean placeholderIds;
    private volatile String notice;
    private volatile List<Notice> noticeDetails = List.of();

    /**
     * @param placeholderIds whether the extension ids are still placeholders ({@link ExtensionIds#PLACEHOLDERS}):
     *                       then setup refuses, since an add-on id of Firefox is a free string that anyone could
     *                       claim, and its add-on would become the canonical caller
     */
    public BrowserHosts(Installation.Os os, Path home, Map<String, String> environment,
                        Optional<Installation> installation,
                        Function<Installation, Optional<InstallationCheck.Refusal>> installationCheck,
                        Function<Path, Optional<InstallationCheck.Refusal>> manifestCheck, Registry registry,
                        ManifestFiles files, boolean placeholderIds) {
        this.os = os;
        this.placeholderIds = placeholderIds;
        this.locations = HostManifests.locations(os, home, environment);
        this.installation = installation;
        this.installationCheck = installationCheck;
        this.manifestCheck = manifestCheck;
        this.registry = registry;
        this.files = files;
    }

    /** For the current user, the installation this process runs from and this system. */
    public static BrowserHosts forCurrentUser() {
        Installation.Os os = Installation.Os.current();
        Path home = Path.of(System.getProperty("user.home"));
        InstallationCheck check;
        try {
            check = InstallationCheck.forCurrentUser();
        } catch (IOException | RuntimeException e) {
            check = null;
        }
        InstallationCheck checker = check;
        Function<Installation, Optional<InstallationCheck.Refusal>> installationCheck = i -> checker == null
                ? Optional.of(new InstallationCheck.Refusal(i.top(), CANNOT_CHECK)) : checker.check(i);
        Function<Path, Optional<InstallationCheck.Refusal>> manifestCheck = m -> checker == null
                ? Optional.of(new InstallationCheck.Refusal(m, CANNOT_CHECK)) : checker.checkManifest(m);
        return new BrowserHosts(os, home, System.getenv(), Installation.current(), installationCheck, manifestCheck,
                os == Installation.Os.WINDOWS ? Registry.windows() : null,
                os == Installation.Os.WINDOWS ? new WindowsFiles() : new PosixFiles(), ExtensionIds.PLACEHOLDERS);
    }

    private static final InstallationCheck.Why CANNOT_CHECK = new InstallationCheck.Why("cannotCheck",
            "cannot be checked", Map.of());

    /** Why setup is refused while the extension ids are placeholders. */
    static final String NOT_PUBLISHED = "The Hatchlock browser extension is not published yet, so this version"
            + " registers no browser: its extension ids are still placeholders, and a placeholder add-on id could be"
            + " claimed by someone else's add-on.";

    /**
     * {@link #NOT_PUBLISHED} while a browser is set up for the development build: those registrations work, only the
     * normal setup is refused.
     */
    static final String NOT_PUBLISHED_DEVELOPMENT = "The Hatchlock browser extension is not published yet. The"
            + " browsers marked as such are set up for its development build (hatch browser setup --dev); the normal"
            + " setup registers no browser until the extension is published, because a placeholder add-on id could be"
            + " claimed by someone else's add-on.";

    /** What {@code hatch browser setup --dev} warns before it registers the development ids. */
    public static final String DEVELOPMENT_WARNING = "Development registration: this registers the development"
            + " build of the Hatchlock extension (the unpacked extension), not the published one. Anyone who loads"
            + " an unpacked extension with the public development key, or claims its Firefox add-on id on AMO before"
            + " the extension is published there, is the same caller and can ask to pair. Use it only on a"
            + " development machine; hatch browser remove takes it back.";

    /** The state of every browser. */
    public synchronized Report status() {
        return report(statusRefusal(), List.of());
    }

    private static Notice notice(Code code, String message) {
        return Notice.of(code, message, Map.of());
    }

    private static Notice ofBrowser(Code code, String browser, String message) {
        return Notice.of(code, browser + ": " + message, Map.of("browser", browser));
    }

    /** What failed, for the user: the exception's message, else its class name. */
    private static String detail(Exception e) {
        return e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
    }

    /**
     * Registers the host with the store ids for every browser found; refuses as a whole while the store ids are
     * placeholders or if the installation fails its check.
     */
    public synchronized Report setup() {
        if (placeholderIds) {
            return report(notice(Code.HOSTS_NOT_PUBLISHED, NOT_PUBLISHED), List.of());
        }
        return register(HostManifests.Ids.STORE);
    }

    /**
     * Registers the host with the development ids for every browser found ({@code hatch browser setup --dev}):
     * also while the store ids are placeholders, otherwise under the same rules as {@link #setup}. Replaces a
     * registration of the store ids.
     */
    public synchronized Report setupDevelopment() {
        return register(HostManifests.Ids.DEVELOPMENT);
    }

    private Report register(HostManifests.Ids ids) {
        if (installation.isEmpty()) {
            return report(notInstalled(), List.of());
        }
        Optional<InstallationCheck.Refusal> refusal = installationCheck.apply(installation.get());
        if (refusal.isPresent()) {
            return report(advice(refusal.get()), List.of());
        }
        List<Notice> changes = new ArrayList<>();
        Path relay = installation.get().relay();
        for (HostManifests.Location location : locations) {
            if (!Files.isDirectory(location.profile())) {
                continue;
            }
            String name = location.browser().label();
            try {
                files.write(location.manifest(), HostManifests.manifest(location.browser(), relay, ids));
                if (location.registryKey() != null) {
                    registry.setDefaultValue(location.registryKey(), location.manifest().toString());
                }
                Optional<InstallationCheck.Refusal> written = manifestCheck.apply(location.manifest());
                if (written.isPresent()) {
                    unregister(location);
                    changes.add(Notice.of(Code.HOST_NOT_SET_UP, name + ": not set up. " + written.get().message(),
                            Map.of("browser", name, "cause", Coded.nested(written.get()))));
                } else {
                    boolean development = ids == HostManifests.Ids.DEVELOPMENT;
                    changes.add(Notice.of(development ? Code.HOST_SET_UP_DEVELOPMENT : Code.HOST_SET_UP,
                            name + (development ? ": set up for the development build (" : ": set up (")
                                    + location.manifest() + ")",
                            Map.of("browser", name, "manifest", location.manifest().toString())));
                }
            } catch (IOException | RuntimeException e) {
                try {
                    unregister(location);
                } catch (IOException | RuntimeException ignored) {
                    // reported below
                }
                changes.add(Notice.of(Code.HOST_SETUP_FAILED, name + ": could not be set up (" + e.getMessage() + ")",
                        Map.of("browser", name, "detail", detail(e))));
            }
        }
        if (changes.isEmpty()) {
            changes.add(notice(Code.HOSTS_NO_BROWSER, "No supported browser was found for this user (Chrome, Edge,"
                    + " Brave, Chromium, Firefox). Start the browser once, then set up again."));
        }
        return report(null, changes);
    }

    private Notice statusRefusal() {
        return placeholderIds ? notice(Code.HOSTS_NOT_PUBLISHED, NOT_PUBLISHED)
                : installation.flatMap(installationCheck).map(this::advice).orElse(null);
    }

    /** Removes every registration of the host, for every browser. */
    public synchronized Report remove() {
        List<Notice> changes = new ArrayList<>();
        for (HostManifests.Location location : locations) {
            String name = location.browser().label();
            try {
                if (registered(location)) {
                    unregister(location);
                    changes.add(ofBrowser(Code.HOST_REMOVED, name, "removed"));
                }
            } catch (IOException | RuntimeException e) {
                changes.add(Notice.of(Code.HOST_REMOVE_FAILED, name + ": could not be removed (" + e.getMessage() + ")",
                        Map.of("browser", name, "detail", detail(e))));
            }
        }
        if (changes.isEmpty()) {
            changes.add(notice(Code.HOSTS_NOTHING_REGISTERED, "Nothing was registered."));
        }
        return report(statusRefusal(), changes);
    }

    /**
     * The check at every start of the app: removes each registration that is not exactly a manifest Hatchlock
     * writes (a manifest written by hand, other extension ids, other fields), that has the store ids while they are
     * placeholders, whose relay is gone or not part of an installation, whose installation others could change, or
     * whose manifest others could change. A development registration that passes all of this is kept.
     *
     * @return what was removed and why; empty if nothing was
     */
    public synchronized Optional<String> recheck() {
        List<Notice> removed = new ArrayList<>();
        for (HostManifests.Location location : locations) {
            String name = location.browser().label();
            try {
                Optional<byte[]> content = registeredContent(location);
                if (content.isEmpty()) {
                    continue;
                }
                Optional<Distrust> why = whyNotTrusted(location, content.get());
                if (why.isPresent()) {
                    unregister(location);
                    Map<String, Object> data = new LinkedHashMap<>(why.get().data());
                    data.put("browser", name);
                    removed.add(Notice.of(Code.HOST_REMOVED_AT_START, name + ": " + why.get().text(), data));
                }
            } catch (IOException | RuntimeException e) {
                removed.add(Notice.of(Code.HOST_REMOVED_AT_START,
                        name + ": could not be checked or removed (" + e.getMessage() + ")",
                        Map.of("browser", name, "problem", "checkFailed", "detail", detail(e))));
            }
        }
        if (removed.isEmpty()) {
            notice = null;
            noticeDetails = List.of();
            return Optional.empty();
        }
        noticeDetails = List.copyOf(removed);
        notice = "Hatchlock removed its browser registration: "
                + String.join("; ", removed.stream().map(Notice::message).toList())
                + ". Set up browsers again; if others could change a path, move Hatchlock to a private location first.";
        return Optional.of(notice);
    }

    /**
     * Every {@code problem} of {@link Code#HOST_REMOVED_AT_START}, as docs/API.md and the web app list them; a test
     * checks all three agree.
     */
    public static final List<String> REMOVAL_PROBLEMS = List.of("unreadable", "notRelay", "foreignManifest",
            "placeholderIds", "refused", "checkFailed");

    /** Why a registration is not trusted: the English text and the values of {@link Code#HOST_REMOVED_AT_START}. */
    private record Distrust(String text, Map<String, Object> data) {
        Distrust {
            if (!REMOVAL_PROBLEMS.contains(data.get("problem"))) {
                throw new IllegalArgumentException("Unknown problem: " + data.get("problem"));
            }
        }

        static Optional<Distrust> of(String problem, String text) {
            return Optional.of(new Distrust(text, Map.of("problem", problem)));
        }
    }

    private Optional<Distrust> whyNotTrusted(HostManifests.Location location, byte[] content) {
        Optional<Path> relay = HostManifests.relayOf(content);
        if (relay.isEmpty()) {
            return Distrust.of("unreadable", "its manifest cannot be read");
        }
        Optional<Installation> named = Installation.ofLauncher(os, relay.get())
                .filter(i -> i.relay().equals(relay.get()));
        if (named.isEmpty()) {
            return Optional.of(new Distrust(relay.get() + " is not the relay of a Hatchlock installation",
                    Map.of("problem", "notRelay", "relay", relay.get().toString())));
        }
        Optional<HostManifests.Ids> ids = HostManifests.idsOf(content, location.browser(), relay.get());
        if (ids.isEmpty()) {
            return Distrust.of("foreignManifest",
                    "its manifest is not one that Hatchlock writes (other extension ids or other fields)");
        }
        if (ids.get() == HostManifests.Ids.STORE && placeholderIds) {
            return Distrust.of("placeholderIds", "its manifest allows the placeholder extension ids");
        }
        Optional<InstallationCheck.Refusal> refusal = installationCheck.apply(named.get());
        if (refusal.isEmpty()) {
            refusal = manifestCheck.apply(manifestPath(location));
        }
        return refusal.map(r -> new Distrust(r.message(), Map.of("problem", "refused", "cause", Coded.nested(r))));
    }

    private Report report(Notice refusal, List<Notice> changes) {
        List<BrowserStatus> browsers = new ArrayList<>();
        Path relay = installation.map(Installation::relay).orElse(null);
        for (HostManifests.Location location : locations) {
            boolean found = Files.isDirectory(location.profile());
            Optional<byte[]> content;
            try {
                content = registeredContent(location);
            } catch (IOException | RuntimeException e) {
                content = Optional.empty();
            }
            State state;
            String named = null;
            if (content.isPresent()) {
                named = HostManifests.relayOf(content.get()).map(Path::toString).orElse(null);
                Optional<HostManifests.Ids> ids = relay == null ? Optional.empty()
                        : HostManifests.idsOf(content.get(), location.browser(), relay);
                state = ids.isEmpty() ? State.OTHER
                        : ids.get() == HostManifests.Ids.DEVELOPMENT ? State.DEVELOPMENT
                        : placeholderIds ? State.OTHER : State.SET_UP;
            } else {
                state = found ? State.NOT_SET_UP : State.NOT_FOUND;
            }
            browsers.add(new BrowserStatus(location.browser().label(), found, state,
                    manifestPath(location).toString(), named));
        }
        if (refusal != null && refusal.code() == Code.HOSTS_NOT_PUBLISHED
                && browsers.stream().anyMatch(b -> b.state() == State.DEVELOPMENT)) {
            refusal = notice(Code.HOSTS_NOT_PUBLISHED_DEVELOPMENT, NOT_PUBLISHED_DEVELOPMENT);
        }
        Notice shown = placeholderIds || installation.isPresent() ? refusal : notInstalled();
        return new Report(installation.map(i -> i.top().toString()).orElse(null),
                shown == null ? null : shown.message(), placeholderIds, browsers,
                changes.stream().map(Notice::message).toList(), notice, shown, changes, noticeDetails);
    }

    private static Notice notInstalled() {
        return notice(Code.HOSTS_NOT_INSTALLED, "Browsers can be set up only from an installed Hatchlock (the .dmg,"
                + " .msi, .zip, .deb or .tar.gz package), not from the jar or a development build.");
    }

    /** The refusal with what to do about it ({@code os}: which advice). */
    private Notice advice(InstallationCheck.Refusal refusal) {
        String what = switch (os) {
            case MAC -> "Move Hatchlock to Applications first, then set up again.";
            case WINDOWS -> "Move Hatchlock to %LOCALAPPDATA%\\Programs\\Hatchlock (or install it with the .msi),"
                    + " then set up again.";
            case LINUX -> "Install the .deb, or unpack the .tar.gz into ~/.local/opt/hatchlock, then set up again.";
        };
        return Notice.of(Code.HOSTS_INSTALLATION_REFUSED, refusal.message() + " " + what,
                Map.of("os", os.name().toLowerCase(Locale.ROOT), "cause", Coded.nested(refusal)));
    }

    /** The manifest a registration names: the key's value on Windows, the fixed file elsewhere. */
    private Path manifestPath(HostManifests.Location location) {
        if (location.registryKey() == null) {
            return location.manifest();
        }
        try {
            Optional<String> value = registry.defaultValue(location.registryKey());
            if (value.isPresent() && Path.of(value.get()).isAbsolute()) {
                return Path.of(value.get());
            }
        } catch (IOException | RuntimeException e) {
            // the fixed file
        }
        return location.manifest();
    }

    private boolean registered(HostManifests.Location location) throws IOException {
        if (location.registryKey() != null && registry.defaultValue(location.registryKey()).isPresent()) {
            return true;
        }
        return Files.exists(location.manifest(), LinkOption.NOFOLLOW_LINKS);
    }

    /** The content of the manifest a browser would read; empty if there is no registration. */
    private Optional<byte[]> registeredContent(HostManifests.Location location) throws IOException {
        if (location.registryKey() != null && registry.defaultValue(location.registryKey()).isEmpty()) {
            return Optional.empty();
        }
        Path manifest = manifestPath(location);
        if (!Files.exists(manifest, LinkOption.NOFOLLOW_LINKS)) {
            return location.registryKey() != null ? Optional.of(new byte[0]) : Optional.empty();
        }
        BasicFileAttributes attributes = Files.readAttributes(manifest, BasicFileAttributes.class,
                LinkOption.NOFOLLOW_LINKS);
        if (!attributes.isRegularFile() || attributes.size() > MAX_MANIFEST) {
            return Optional.of(new byte[0]); // a registration that is not ours: removed by recheck, shown as OTHER
        }
        return Optional.of(Files.readAllBytes(manifest));
    }

    private void unregister(HostManifests.Location location) throws IOException {
        if (location.registryKey() != null) {
            Path named = manifestPath(location);
            registry.delete(location.registryKey());
            if (named.equals(location.manifest())) {
                files.delete(named);
            }
        }
        files.delete(location.manifest());
    }

    // ---- writing manifests ----

    /** Linux and macOS: missing folders 700, the manifest 600, written to a temporary file and moved. */
    public static final class PosixFiles implements ManifestFiles {
        @Override
        public void write(Path manifest, byte[] content) throws IOException {
            Path folder = manifest.getParent();
            createFolders(folder);
            Path temporary = folder.resolve("." + manifest.getFileName() + "-" + UUID.randomUUID() + ".tmp");
            try {
                Files.createFile(temporary, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
                Files.setPosixFilePermissions(temporary, PosixFilePermissions.fromString("rw-------"));
                Files.write(temporary, content, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING);
                Files.move(temporary, manifest, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } finally {
                Files.deleteIfExists(temporary);
            }
        }

        private static void createFolders(Path folder) throws IOException {
            if (Files.isDirectory(folder, LinkOption.NOFOLLOW_LINKS)) {
                return;
            }
            Path parent = folder.getParent();
            if (parent != null) {
                createFolders(parent);
            }
            Files.createDirectory(folder, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
            Files.setPosixFilePermissions(folder, PosixFilePermissions.fromString("rwx------"));
        }

        @Override
        public void delete(Path manifest) throws IOException {
            Files.deleteIfExists(manifest); // a link is deleted, never followed
        }
    }

    /**
     * Windows: the folder {@code %LOCALAPPDATA%\Hatchlock\NativeMessagingHosts} gets a protected DACL for the user
     * only, which its files inherit; each manifest gets one of its own as well.
     */
    /**
     * Refuses a path that is not a real folder: a symbolic link, a junction (which the JDK reports as "other"), a
     * file or nothing.
     */
    static void requireRealFolder(Path folder) throws IOException {
        BasicFileAttributes attributes = Files.readAttributes(folder, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!attributes.isDirectory() || attributes.isOther() || attributes.isSymbolicLink()) {
            throw new IOException(folder + " is not a real folder (a link or junction)");
        }
    }

    public static final class WindowsFiles implements ManifestFiles {
        @Override
        public void write(Path manifest, byte[] content) throws IOException {
            Path folder = manifest.getParent();
            byte[] user = WindowsSecurity.currentUser();
            if (!Files.exists(folder, LinkOption.NOFOLLOW_LINKS)) {
                Files.createDirectories(folder);
            }
            // SetNamedSecurityInfoW follows junctions: the folder and the one that holds it must be real folders
            // before a DACL is set, or it would land on whatever a junction points to
            requireRealFolder(folder.getParent());
            requireRealFolder(folder);
            WindowsSecurity.setPrivate(folder, true, List.of(user));
            requireRealFolder(folder);
            Path temporary = folder.resolve(manifest.getFileName() + "-" + UUID.randomUUID() + ".tmp");
            try {
                Files.write(temporary, content, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
                WindowsSecurity.setPrivate(temporary, false, List.of(user));
                Files.move(temporary, manifest, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } finally {
                Files.deleteIfExists(temporary);
            }
        }

        @Override
        public void delete(Path manifest) throws IOException {
            Files.deleteIfExists(manifest);
        }
    }
}
