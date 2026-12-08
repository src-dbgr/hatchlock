package app.hatchlock.vault;

import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Hatchlock's per-user, local folder on this computer, outside every vault folder (which may be
 * synced to other devices and other people):
 * <ul>
 *   <li>Linux (and other systems): {@code ~/.local/state/hatchlock};</li>
 *   <li>macOS: {@code ~/Library/Application Support/Hatchlock};</li>
 *   <li>Windows: {@code %LOCALAPPDATA%\Hatchlock}, or {@code <user.home>\AppData\Local\Hatchlock}
 *       without it.</li>
 * </ul>
 * {@code ~} is the {@code user.home} system property, so tests move it as a whole. The instance
 * files of the web app and the local vault locks ({@link VaultLock}) live in folders below it.
 */
public final class LocalState {

    private LocalState() {
    }

    /** Base folder (exists on a normal system) and the folders below it, up to Hatchlock's own. */
    public record Location(Path base, List<String> components) {

        public Location {
            components = List.copyOf(components);
        }

        /** This location with one more folder below it. */
        public Location below(String folder) {
            List<String> more = new java.util.ArrayList<>(components);
            more.add(folder);
            return new Location(base, more);
        }

        public Path path() {
            Path path = base;
            for (String component : components) {
                path = path.resolve(component);
            }
            return path;
        }
    }

    /** For the current user on this system. */
    public static Location forCurrentUser() {
        return location(System.getProperty("os.name", ""), System.getProperty("user.home"), System.getenv());
    }

    public static Location location(String osName, String userHome, Map<String, String> environment) {
        String os = osName.toLowerCase(Locale.ROOT);
        Path home = Path.of(userHome);
        if (os.startsWith("windows")) {
            String localAppData = environment.get("LOCALAPPDATA");
            Path base = localAppData != null && !localAppData.isBlank() && Path.of(localAppData).isAbsolute()
                    ? Path.of(localAppData) : home.resolve("AppData").resolve("Local");
            return new Location(base, List.of("Hatchlock"));
        }
        if (os.startsWith("mac")) {
            return new Location(home, List.of("Library", "Application Support", "Hatchlock"));
        }
        // always this one, not $XDG_RUNTIME_DIR or $XDG_STATE_HOME: they are often unset under ssh
        // or cron, so two starts could look in two places
        return new Location(home, List.of(".local", "state", "hatchlock"));
    }
}
