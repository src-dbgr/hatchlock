package app.hatchlock.web;

import java.io.IOException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * The per-user, local folder that holds the instance files of running web apps (DESIGN.md,
 * section 9.4), outside every vault folder, so that a synced vault folder never carries a
 * session token to other devices or other users:
 * <ul>
 *   <li>Linux (and other systems): {@code ~/.local/state/hatchlock/instances}, always this one
 *       (not {@code $XDG_RUNTIME_DIR}, which is often unset under ssh or cron, so two starts
 *       could look in two places);</li>
 *   <li>macOS: {@code ~/Library/Application Support/Hatchlock/instances};</li>
 *   <li>Windows: {@code %LOCALAPPDATA%\Hatchlock\instances}.</li>
 * </ul>
 * {@code ~} is the {@code user.home} system property, so tests (and a {@code -Duser.home}) move
 * it as a whole; on Windows {@code %LOCALAPPDATA%}, or {@code <user.home>\AppData\Local} without it.
 * <p>
 * <b>Private.</b> Each missing folder below the base is created owner-only (POSIX: mode 700
 * given at creation, not left to the umask; Windows: an owner-only ACL). An existing one must be
 * a real folder (not a symbolic link or a junction) owned by the user; otherwise web mode does
 * not start. This also refuses a dotfiles setup that links {@code ~/.local/state} into a synced
 * folder. On Linux and macOS every folder below the home folder is checked, on Windows the
 * folders below {@code %LOCALAPPDATA%}. On Linux and macOS the home folder and every folder
 * above {@code instances} must not be writable by others, nor by a group other than the user's
 * private group ({@link PrivateFiles.Posix#nobodyElseMayWrite}), and may belong to root as
 * well as to the user; on Windows those above it may belong to SYSTEM or Administrators (the
 * installer creates {@code Hatchlock}). The last folder, {@code instances}, must belong to the
 * user and is made owner-only again at every start of the web app (Windows: a protected DACL
 * that its files inherit); a starter refuses it if it is not owner-only.
 */
final class InstanceDirectory {

    /** The instance folder (or one above it) is a link, or owned by someone else. */
    static final class NotPrivateException extends IOException {
        NotPrivateException(Path folder) {
            super("The folder " + folder + " is not private (it is a link, it belongs to another user, or others may change it)."
                    + " Hatchlock does not start the browser app; the hatch commands work.");
        }
    }

    private final Path base;
    private final List<String> components;
    private final PrivateFiles files;

    InstanceDirectory(Path base, List<String> components, PrivateFiles files) {
        if (components.isEmpty()) {
            throw new IllegalArgumentException("no folder below the base");
        }
        this.base = base;
        this.components = List.copyOf(components);
        this.files = files;
    }

    /** The folder of the current user on this system. */
    static InstanceDirectory forCurrentUser() throws IOException {
        Location location = location(System.getProperty("os.name", ""), System.getProperty("user.home"), System.getenv());
        return new InstanceDirectory(location.base(), location.components(), PrivateFiles.forCurrentUser());
    }

    /** Base folder (trusted as it is) and the folders below it that are checked or created. */
    record Location(Path base, List<String> components) {
    }

    static Location location(String osName, String userHome, Map<String, String> environment) {
        String os = osName.toLowerCase(Locale.ROOT);
        Path home = Path.of(userHome);
        if (os.startsWith("windows")) {
            String localAppData = environment.get("LOCALAPPDATA");
            Path base = localAppData != null && !localAppData.isBlank() && Path.of(localAppData).isAbsolute()
                    ? Path.of(localAppData) : home.resolve("AppData").resolve("Local");
            return new Location(base, List.of("Hatchlock", "instances"));
        }
        if (os.startsWith("mac")) {
            return new Location(home, List.of("Library", "Application Support", "Hatchlock", "instances"));
        }
        return new Location(home, List.of(".local", "state", "hatchlock", "instances"));
    }

    /** The folder, whether it exists or not. */
    Path path() {
        Path path = base;
        for (String component : components) {
            path = path.resolve(component);
        }
        return path;
    }

    PrivateFiles files() {
        return files;
    }

    /**
     * Creates what is missing and checks what exists.
     *
     * @return the folder
     * @throws NotPrivateException if a folder on the way is a link or someone else's, or
     *                             (Linux, macOS) writable by group or others
     */
    Path create() throws IOException {
        if (!Files.isDirectory(base)) {
            Files.createDirectories(base); // the home folder or %LOCALAPPDATA%: exists but for unusual setups
        }
        if (!files.isSafeBase(base)) {
            throw new NotPrivateException(base);
        }
        Path path = base;
        for (int i = 0; i < components.size(); i++) {
            // "instances" is this app's alone (on Windows "Hatchlock" is also the installation folder)
            boolean own = i == components.size() - 1;
            path = path.resolve(components.get(i));
            if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
                try {
                    files.createPrivateFolder(path);
                } catch (FileAlreadyExistsException e) {
                    // created at the same moment by another start: checked below like any existing folder
                }
            }
            if (!files.isPrivateFolder(path, own)) {
                throw new NotPrivateException(path);
            }
            if (own) {
                files.restrict(path);
            }
        }
        return path;
    }

    /**
     * The folder if it exists and is private; never creates or changes anything. Here the app's
     * own folder must already be owner-only.
     *
     * @return empty if it does not exist (no instance of this version has run)
     * @throws NotPrivateException if a folder on the way is not private
     */
    Optional<Path> existing() throws IOException {
        if (!Files.isDirectory(base)) {
            return Optional.empty();
        }
        if (!files.isSafeBase(base)) {
            throw new NotPrivateException(base);
        }
        Path path = base;
        for (int i = 0; i < components.size(); i++) {
            boolean own = i == components.size() - 1;
            path = path.resolve(components.get(i));
            if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
                return Optional.empty();
            }
            if (!files.isPrivateFolder(path, own) || own && !files.isRestricted(path)) {
                throw new NotPrivateException(path);
            }
        }
        return Optional.of(path);
    }
}
