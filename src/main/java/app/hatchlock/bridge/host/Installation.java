package app.hatchlock.bridge.host;

import java.nio.file.Path;
import java.util.Locale;
import java.util.Optional;

/**
 * A packaged Hatchlock (the app image of jpackage: {@code .dmg}, {@code .msi}, {@code .zip}, {@code .deb},
 * {@code .tar.gz}) as the browser bridge needs it: the top folder that the installation check covers, the relay
 * launcher {@code hatchlock-bridge} that a host manifest names, and the app's own launcher that the relay starts.
 * <pre>
 *   macOS     Hatchlock.app/Contents/MacOS/{Hatchlock, hatch, hatchlock-bridge}       top: Hatchlock.app
 *   Linux     &lt;top&gt;/bin/{Hatchlock, hatch, hatchlock-bridge}                             top: /opt/hatchlock or the unpacked folder
 *   Windows   &lt;top&gt;\{Hatchlock.exe, hatch.exe, hatchlock-bridge.exe}                     top: the install or unpacked folder
 * </pre>
 * A jpackage launcher sets the system property {@code jpackage.app-path} to its own path; without it (the jar run
 * by {@code java}, a development build) there is no installation, and the bridge cannot be registered.
 */
public record Installation(Os os, Path top, Path relay, Path app) {

    /** The systems the packages exist for. */
    public enum Os {
        MAC, LINUX, WINDOWS;

        public static Os of(String osName) {
            String name = osName.toLowerCase(Locale.ROOT);
            return name.startsWith("mac") ? MAC : name.startsWith("windows") ? WINDOWS : LINUX;
        }

        public static Os current() {
            return of(System.getProperty("os.name", ""));
        }
    }

    public static final String RELAY_NAME = "hatchlock-bridge";
    public static final String APP_NAME = "Hatchlock";

    /** The installation this process runs from, if it was started by a launcher of one. */
    public static Optional<Installation> current() {
        String launcher = System.getProperty("jpackage.app-path");
        if (launcher == null || launcher.isBlank()) {
            return Optional.empty();
        }
        try {
            return ofLauncher(Os.current(), Path.of(launcher));
        } catch (RuntimeException e) {
            return Optional.empty();
        }
    }

    /** The installation that a launcher (any of the three) belongs to; empty if the path has another form. */
    public static Optional<Installation> ofLauncher(Os os, Path launcher) {
        if (!launcher.isAbsolute()) {
            return Optional.empty();
        }
        Path folder = launcher.normalize().getParent();
        if (folder == null) {
            return Optional.empty();
        }
        return switch (os) {
            case MAC -> {
                Path contents = folder.getParent();
                Path top = contents == null ? null : contents.getParent();
                if (top == null || !folder.getFileName().toString().equals("MacOS")
                        || !contents.getFileName().toString().equals("Contents")
                        || top.getFileName() == null || !top.getFileName().toString().endsWith(".app")) {
                    yield Optional.empty();
                }
                yield Optional.of(new Installation(os, top, folder.resolve(RELAY_NAME), folder.resolve(APP_NAME)));
            }
            case LINUX -> {
                Path top = folder.getParent();
                if (top == null || !folder.getFileName().toString().equals("bin")) {
                    yield Optional.empty();
                }
                yield Optional.of(new Installation(os, top, folder.resolve(RELAY_NAME), folder.resolve(APP_NAME)));
            }
            case WINDOWS -> {
                if (!launcher.getFileName().toString().toLowerCase(Locale.ROOT).endsWith(".exe")) {
                    yield Optional.empty();
                }
                yield Optional.of(new Installation(os, folder, folder.resolve(RELAY_NAME + ".exe"),
                        folder.resolve(APP_NAME + ".exe")));
            }
        };
    }
}
