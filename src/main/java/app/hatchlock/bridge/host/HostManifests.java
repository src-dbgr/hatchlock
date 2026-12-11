package app.hatchlock.bridge.host;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * Where each browser looks for the native messaging host of a user, and what the host manifest says
 * (docs/concepts/browser-extension.md 10.2). Pure functions of the system, the home folder and the environment, so
 * that they are tested on every system.
 * <pre>
 * macOS (~/Library/Application Support/...)
 *   Chrome    Google/Chrome/NativeMessagingHosts/app.hatchlock.bridge.json
 *   Edge      Microsoft Edge/NativeMessagingHosts/app.hatchlock.bridge.json
 *   Brave     BraveSoftware/Brave-Browser/NativeMessagingHosts/app.hatchlock.bridge.json
 *   Chromium  Chromium/NativeMessagingHosts/app.hatchlock.bridge.json
 *   Firefox   Mozilla/NativeMessagingHosts/app.hatchlock.bridge.json
 * Linux ($XDG_CONFIG_HOME, else ~/.config)
 *   Chrome    google-chrome/NativeMessagingHosts/app.hatchlock.bridge.json
 *   Edge      microsoft-edge/NativeMessagingHosts/app.hatchlock.bridge.json
 *   Brave     BraveSoftware/Brave-Browser/NativeMessagingHosts/app.hatchlock.bridge.json
 *   Chromium  chromium/NativeMessagingHosts/app.hatchlock.bridge.json
 *   Firefox   ~/.mozilla/native-messaging-hosts/app.hatchlock.bridge.json
 * Windows: a manifest per browser in %LOCALAPPDATA%\Hatchlock\NativeMessagingHosts\app.hatchlock.bridge.&lt;browser&gt;.json,
 * named by the default value of a key under HKEY_CURRENT_USER:
 *   Chrome    Software\Google\Chrome\NativeMessagingHosts\app.hatchlock.bridge
 *   Edge      Software\Microsoft\Edge\NativeMessagingHosts\app.hatchlock.bridge
 *   Brave     Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\app.hatchlock.bridge
 *   Chromium  Software\Chromium\NativeMessagingHosts\app.hatchlock.bridge
 *   Firefox   Software\Mozilla\NativeMessagingHosts\app.hatchlock.bridge
 * </pre>
 * A browser counts as installed for the user when its profile folder exists (it has run as this user).
 */
public final class HostManifests {

    public static final String HOST_NAME = "app.hatchlock.bridge";
    static final String DESCRIPTION = "Hatchlock browser bridge";
    /** The description of a development registration: what tells it apart from a registration of the store ids. */
    static final String DEVELOPMENT_DESCRIPTION = "Hatchlock browser bridge (development build of the extension)";
    private static final ObjectMapper JSON = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);

    /** The browsers the app registers the host for. */
    public enum Browser {
        CHROME("Chrome"), EDGE("Edge"), BRAVE("Brave"), CHROMIUM("Chromium"), FIREFOX("Firefox");

        private final String label;

        Browser(String label) {
            this.label = label;
        }

        public String label() {
            return label;
        }

        public boolean gecko() {
            return this == FIREFOX;
        }
    }

    /** Which extension ids a manifest allows ({@link ExtensionIds}). */
    public enum Ids {
        /** The ids of the store listings: {@code hatch browser setup}, the Browsers dialog. */
        STORE,
        /** The ids of the unpacked development build: {@code hatch browser setup --dev} only. */
        DEVELOPMENT
    }

    /**
     * Where one browser of the user looks: its profile folder (to detect it), the manifest file, and on Windows the
     * registry key under {@code HKEY_CURRENT_USER} (null elsewhere).
     */
    public record Location(Browser browser, Path profile, Path manifest, String registryKey) {
    }

    private HostManifests() {
    }

    public static List<Location> locations(Installation.Os os, Path home, Map<String, String> environment) {
        List<Location> locations = new ArrayList<>();
        String file = HOST_NAME + ".json";
        switch (os) {
            case MAC -> {
                Path support = home.resolve("Library").resolve("Application Support");
                for (Browser browser : Browser.values()) {
                    Path profile = switch (browser) {
                        case CHROME -> support.resolve("Google").resolve("Chrome");
                        case EDGE -> support.resolve("Microsoft Edge");
                        case BRAVE -> support.resolve("BraveSoftware").resolve("Brave-Browser");
                        case CHROMIUM -> support.resolve("Chromium");
                        case FIREFOX -> support.resolve("Firefox");
                    };
                    Path hosts = browser.gecko() ? support.resolve("Mozilla").resolve("NativeMessagingHosts")
                            : profile.resolve("NativeMessagingHosts");
                    locations.add(new Location(browser, profile, hosts.resolve(file), null));
                }
            }
            case LINUX -> {
                String xdg = environment.get("XDG_CONFIG_HOME");
                Path config = xdg != null && !xdg.isBlank() && Path.of(xdg).isAbsolute() ? Path.of(xdg)
                        : home.resolve(".config");
                for (Browser browser : Browser.values()) {
                    Path profile = switch (browser) {
                        case CHROME -> config.resolve("google-chrome");
                        case EDGE -> config.resolve("microsoft-edge");
                        case BRAVE -> config.resolve("BraveSoftware").resolve("Brave-Browser");
                        case CHROMIUM -> config.resolve("chromium");
                        case FIREFOX -> home.resolve(".mozilla").resolve("firefox");
                    };
                    Path hosts = browser.gecko() ? home.resolve(".mozilla").resolve("native-messaging-hosts")
                            : profile.resolve("NativeMessagingHosts");
                    locations.add(new Location(browser, profile, hosts.resolve(file), null));
                }
            }
            case WINDOWS -> {
                Path local = folder(environment.get("LOCALAPPDATA"), home.resolve("AppData").resolve("Local"));
                Path roaming = folder(environment.get("APPDATA"), home.resolve("AppData").resolve("Roaming"));
                Path hosts = windowsManifestFolder(home, environment);
                for (Browser browser : Browser.values()) {
                    Path profile = switch (browser) {
                        case CHROME -> local.resolve("Google").resolve("Chrome").resolve("User Data");
                        case EDGE -> local.resolve("Microsoft").resolve("Edge").resolve("User Data");
                        case BRAVE -> local.resolve("BraveSoftware").resolve("Brave-Browser").resolve("User Data");
                        case CHROMIUM -> local.resolve("Chromium").resolve("User Data");
                        case FIREFOX -> roaming.resolve("Mozilla").resolve("Firefox");
                    };
                    String vendor = switch (browser) {
                        case CHROME -> "Software\\Google\\Chrome";
                        case EDGE -> "Software\\Microsoft\\Edge";
                        case BRAVE -> "Software\\BraveSoftware\\Brave-Browser";
                        case CHROMIUM -> "Software\\Chromium";
                        case FIREFOX -> "Software\\Mozilla";
                    };
                    locations.add(new Location(browser, profile,
                            hosts.resolve(HOST_NAME + "." + browser.name().toLowerCase(java.util.Locale.ROOT) + ".json"),
                            vendor + "\\NativeMessagingHosts\\" + HOST_NAME));
                }
            }
        }
        return List.copyOf(locations);
    }

    /** Windows: the folder of the manifests, {@code %LOCALAPPDATA%\Hatchlock\NativeMessagingHosts}. */
    public static Path windowsManifestFolder(Path home, Map<String, String> environment) {
        return folder(environment.get("LOCALAPPDATA"), home.resolve("AppData").resolve("Local"))
                .resolve("Hatchlock").resolve("NativeMessagingHosts");
    }

    private static Path folder(String value, Path fallback) {
        return value != null && !value.isBlank() && Path.of(value).isAbsolute() ? Path.of(value) : fallback;
    }

    /** The manifest of the store ids for one browser and a relay. */
    public static byte[] manifest(Browser browser, Path relay) {
        return manifest(browser, relay, Ids.STORE);
    }

    /** The manifest for one browser, a relay and a set of extension ids. */
    public static byte[] manifest(Browser browser, Path relay, Ids ids) {
        boolean development = ids == Ids.DEVELOPMENT;
        Map<String, Object> manifest = new LinkedHashMap<>();
        manifest.put("name", HOST_NAME);
        manifest.put("description", development ? DEVELOPMENT_DESCRIPTION : DESCRIPTION);
        manifest.put("path", relay.toString());
        manifest.put("type", "stdio");
        if (browser.gecko()) {
            manifest.put("allowed_extensions", development ? ExtensionIds.developmentFirefoxExtensions()
                    : ExtensionIds.firefoxExtensions());
        } else {
            manifest.put("allowed_origins", development ? ExtensionIds.developmentChromiumOrigins()
                    : ExtensionIds.chromiumOrigins());
        }
        try {
            return (JSON.writeValueAsString(manifest) + "\n").getBytes(UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /** The relay that a manifest of ours names; empty if it is not one (another name, not JSON, no path). */
    public static Optional<Path> relayOf(byte[] content) {
        try {
            JsonNode node = JSON.readTree(content);
            if (node == null || !node.isObject() || !HOST_NAME.equals(node.path("name").asText())
                    || !node.path("path").isTextual()) {
                return Optional.empty();
            }
            Path path = Path.of(node.path("path").asText());
            return path.isAbsolute() ? Optional.of(path) : Optional.empty();
        } catch (IOException | RuntimeException e) {
            return Optional.empty();
        }
    }

    /** Whether a manifest is exactly what {@link #manifest} writes for this browser and relay (store ids). */
    public static boolean isCurrent(byte[] content, Browser browser, Path relay) {
        return idsOf(content, browser, relay).equals(Optional.of(Ids.STORE));
    }

    /**
     * Which manifest of ours this is for the browser and relay: the ids whose {@link #manifest} it equals as JSON
     * (every field and every allowed id); empty if it equals none, for example a manifest written by hand that
     * allows other extensions or says something else.
     */
    public static Optional<Ids> idsOf(byte[] content, Browser browser, Path relay) {
        try {
            JsonNode node = JSON.readTree(content);
            if (node == null) {
                return Optional.empty();
            }
            for (Ids ids : Ids.values()) {
                if (node.equals(JSON.readTree(manifest(browser, relay, ids)))) {
                    return Optional.of(ids);
                }
            }
            return Optional.empty();
        } catch (IOException | RuntimeException e) {
            return Optional.empty();
        }
    }
}
