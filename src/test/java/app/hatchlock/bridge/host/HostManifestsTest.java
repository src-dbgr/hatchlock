package app.hatchlock.bridge.host;

import app.hatchlock.bridge.Caller;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/** Where each browser looks for the host, per system, and what the manifests say (pure, on every system). */
class HostManifestsTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    /** A made-up absolute path below the root of the file system the test runs on (a drive on Windows). */
    static Path p(String path) {
        return Path.of("/").toAbsolutePath().resolve(path.substring(1));
    }

    private static Map<HostManifests.Browser, HostManifests.Location> byBrowser(List<HostManifests.Location> list) {
        Map<HostManifests.Browser, HostManifests.Location> map = new java.util.EnumMap<>(HostManifests.Browser.class);
        for (HostManifests.Location location : list) {
            map.put(location.browser(), location);
        }
        assertEquals(5, map.size());
        return map;
    }

    @Test
    void macOsPaths() {
        Path home = p("/Users/me");
        var l = byBrowser(HostManifests.locations(Installation.Os.MAC, home, Map.of()));
        String s = "/Users/me/Library/Application Support/";
        assertEquals(p(s + "Google/Chrome/NativeMessagingHosts/app.hatchlock.bridge.json"),
                l.get(HostManifests.Browser.CHROME).manifest());
        assertEquals(p(s + "Microsoft Edge/NativeMessagingHosts/app.hatchlock.bridge.json"),
                l.get(HostManifests.Browser.EDGE).manifest());
        assertEquals(p(s + "BraveSoftware/Brave-Browser/NativeMessagingHosts/app.hatchlock.bridge.json"),
                l.get(HostManifests.Browser.BRAVE).manifest());
        assertEquals(p(s + "Chromium/NativeMessagingHosts/app.hatchlock.bridge.json"),
                l.get(HostManifests.Browser.CHROMIUM).manifest());
        assertEquals(p(s + "Mozilla/NativeMessagingHosts/app.hatchlock.bridge.json"),
                l.get(HostManifests.Browser.FIREFOX).manifest());
        assertEquals(p(s + "Google/Chrome"), l.get(HostManifests.Browser.CHROME).profile());
        assertEquals(p(s + "Firefox"), l.get(HostManifests.Browser.FIREFOX).profile());
        l.values().forEach(location -> assertNull(location.registryKey()));
    }

    @Test
    void linuxPaths() {
        Path home = p("/home/me");
        var l = byBrowser(HostManifests.locations(Installation.Os.LINUX, home, Map.of()));
        assertEquals(p("/home/me/.config/google-chrome/NativeMessagingHosts/app.hatchlock.bridge.json"),
                l.get(HostManifests.Browser.CHROME).manifest());
        assertEquals(p("/home/me/.config/microsoft-edge/NativeMessagingHosts/app.hatchlock.bridge.json"),
                l.get(HostManifests.Browser.EDGE).manifest());
        assertEquals(p("/home/me/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts/app.hatchlock.bridge.json"),
                l.get(HostManifests.Browser.BRAVE).manifest());
        assertEquals(p("/home/me/.config/chromium/NativeMessagingHosts/app.hatchlock.bridge.json"),
                l.get(HostManifests.Browser.CHROMIUM).manifest());
        assertEquals(p("/home/me/.mozilla/native-messaging-hosts/app.hatchlock.bridge.json"),
                l.get(HostManifests.Browser.FIREFOX).manifest());
        assertEquals(p("/home/me/.mozilla/firefox"), l.get(HostManifests.Browser.FIREFOX).profile());

        var xdg = byBrowser(HostManifests.locations(Installation.Os.LINUX, home, Map.of("XDG_CONFIG_HOME", p("/data/cfg").toString())));
        assertEquals(p("/data/cfg/google-chrome/NativeMessagingHosts/app.hatchlock.bridge.json"),
                xdg.get(HostManifests.Browser.CHROME).manifest());
        assertEquals(p("/home/me/.mozilla/native-messaging-hosts/app.hatchlock.bridge.json"),
                xdg.get(HostManifests.Browser.FIREFOX).manifest(), "Firefox does not follow XDG_CONFIG_HOME");
        var relative = byBrowser(HostManifests.locations(Installation.Os.LINUX, home, Map.of("XDG_CONFIG_HOME", "cfg")));
        assertEquals(p("/home/me/.config/google-chrome/NativeMessagingHosts/app.hatchlock.bridge.json"),
                relative.get(HostManifests.Browser.CHROME).manifest(), "a relative XDG_CONFIG_HOME is ignored");
    }

    @Test
    void windowsManifestsAndRegistryKeys() {
        // the home path is only joined; the separators are those of the system the test runs on
        Path home = p("/Users/me");
        Path local = p("/Users/me/AppData/Local");
        var l = byBrowser(HostManifests.locations(Installation.Os.WINDOWS, home, Map.of("LOCALAPPDATA", local.toAbsolutePath().toString())));
        Path hosts = local.toAbsolutePath().resolve("Hatchlock").resolve("NativeMessagingHosts");
        assertEquals(hosts.resolve("app.hatchlock.bridge.chrome.json"), l.get(HostManifests.Browser.CHROME).manifest());
        assertEquals(hosts.resolve("app.hatchlock.bridge.firefox.json"), l.get(HostManifests.Browser.FIREFOX).manifest());
        assertEquals("Software\\Google\\Chrome\\NativeMessagingHosts\\app.hatchlock.bridge",
                l.get(HostManifests.Browser.CHROME).registryKey());
        assertEquals("Software\\Microsoft\\Edge\\NativeMessagingHosts\\app.hatchlock.bridge",
                l.get(HostManifests.Browser.EDGE).registryKey());
        assertEquals("Software\\BraveSoftware\\Brave-Browser\\NativeMessagingHosts\\app.hatchlock.bridge",
                l.get(HostManifests.Browser.BRAVE).registryKey());
        assertEquals("Software\\Chromium\\NativeMessagingHosts\\app.hatchlock.bridge",
                l.get(HostManifests.Browser.CHROMIUM).registryKey());
        assertEquals("Software\\Mozilla\\NativeMessagingHosts\\app.hatchlock.bridge",
                l.get(HostManifests.Browser.FIREFOX).registryKey());
        assertEquals(local.toAbsolutePath().resolve("Google").resolve("Chrome").resolve("User Data"),
                l.get(HostManifests.Browser.CHROME).profile());
        var fallback = byBrowser(HostManifests.locations(Installation.Os.WINDOWS, home, Map.of()));
        assertEquals(home.resolve("AppData").resolve("Roaming").resolve("Mozilla").resolve("Firefox"),
                fallback.get(HostManifests.Browser.FIREFOX).profile(), "without APPDATA: below the home folder");
    }

    @Test
    void chromiumManifestAllowsBothStoreOrigins() throws Exception {
        Path relay = p("/Applications/Hatchlock.app/Contents/MacOS/hatchlock-bridge");
        JsonNode m = JSON.readTree(HostManifests.manifest(HostManifests.Browser.CHROME, relay));
        assertEquals("app.hatchlock.bridge", m.path("name").asText());
        assertEquals(relay.toString(), m.path("path").asText());
        assertEquals("stdio", m.path("type").asText());
        assertEquals(List.of("chrome-extension://" + ExtensionIds.CHROME_WEB_STORE + "/",
                        "chrome-extension://" + ExtensionIds.EDGE_ADD_ONS + "/"),
                JSON.convertValue(m.path("allowed_origins"), List.class));
        assertTrue(m.path("allowed_extensions").isMissingNode());
        assertEquals(5, m.size());
    }

    @Test
    void firefoxManifestAllowsTheAddOnId() throws Exception {
        Path relay = Path.of("C:\\Program Files\\Hatchlock\\hatchlock-bridge.exe");
        byte[] content = HostManifests.manifest(HostManifests.Browser.FIREFOX, relay);
        JsonNode m = JSON.readTree(content);
        assertEquals(List.of(ExtensionIds.FIREFOX), JSON.convertValue(m.path("allowed_extensions"), List.class));
        assertTrue(m.path("allowed_origins").isMissingNode());
        assertEquals(relay.toString(), m.path("path").asText(), "backslashes survive JSON");
        assertTrue(new String(content, UTF_8).endsWith("}\n"));
    }

    @Test
    void readsBackTheRelayOfOurManifestsOnly() {
        Path relay = p("/opt/hatchlock/bin/hatchlock-bridge");
        byte[] ours = HostManifests.manifest(HostManifests.Browser.CHROME, relay);
        assertEquals(relay, HostManifests.relayOf(ours).orElseThrow());
        assertTrue(HostManifests.isCurrent(ours, HostManifests.Browser.CHROME, relay));
        assertFalse(HostManifests.isCurrent(ours, HostManifests.Browser.FIREFOX, relay));
        assertFalse(HostManifests.isCurrent(ours, HostManifests.Browser.CHROME, p("/elsewhere/hatchlock-bridge")));
        assertTrue(HostManifests.relayOf("{\"name\":\"other.host\",\"path\":\"/x\"}".getBytes(UTF_8)).isEmpty());
        assertTrue(HostManifests.relayOf("{\"name\":\"app.hatchlock.bridge\",\"path\":\"rel\"}".getBytes(UTF_8)).isEmpty());
        assertTrue(HostManifests.relayOf("not json".getBytes(UTF_8)).isEmpty());
    }

    @Test
    void theExtensionIdsHaveTheSyntaxTheRelayAccepts() {
        assertTrue(Caller.parse("chromium:" + ExtensionIds.CHROME_WEB_STORE).isPresent());
        assertTrue(Caller.parse("chromium:" + ExtensionIds.EDGE_ADD_ONS).isPresent());
        assertTrue(Caller.parse("gecko:" + ExtensionIds.FIREFOX).isPresent());
        assertEquals("chromium:mhcopiloajlhhfohjljlihddjfkhhnij",
                Caller.parse("chromium:" + ExtensionIds.DEVELOPMENT_CHROMIUM).orElseThrow().value());
        assertEquals("gecko:{886c2afe-c3e4-4e42-aef0-1959e5d81be4}",
                Caller.parse("gecko:" + ExtensionIds.DEVELOPMENT_FIREFOX).orElseThrow().value());
    }

    @Test
    void developmentManifestsAllowTheDevelopmentIdsOnly() throws Exception {
        Path relay = p("/opt/hatchlock/bin/hatchlock-bridge");
        JsonNode chrome = JSON.readTree(HostManifests.manifest(HostManifests.Browser.CHROME, relay,
                HostManifests.Ids.DEVELOPMENT));
        assertEquals("app.hatchlock.bridge", chrome.path("name").asText());
        assertEquals("Hatchlock browser bridge (development build of the extension)", chrome.path("description").asText());
        assertEquals(relay.toString(), chrome.path("path").asText());
        assertEquals(List.of("chrome-extension://mhcopiloajlhhfohjljlihddjfkhhnij/"),
                JSON.convertValue(chrome.path("allowed_origins"), List.class));
        assertEquals(5, chrome.size());
        JsonNode firefox = JSON.readTree(HostManifests.manifest(HostManifests.Browser.FIREFOX, relay,
                HostManifests.Ids.DEVELOPMENT));
        assertEquals(List.of("{886c2afe-c3e4-4e42-aef0-1959e5d81be4}"),
                JSON.convertValue(firefox.path("allowed_extensions"), List.class));
        assertTrue(firefox.path("allowed_origins").isMissingNode());
    }

    @Test
    void tellsWhichManifestOfOursItIs() {
        Path relay = p("/opt/hatchlock/bin/hatchlock-bridge");
        byte[] store = HostManifests.manifest(HostManifests.Browser.EDGE, relay);
        byte[] development = HostManifests.manifest(HostManifests.Browser.EDGE, relay, HostManifests.Ids.DEVELOPMENT);
        assertEquals(java.util.Optional.of(HostManifests.Ids.STORE), HostManifests.idsOf(store, HostManifests.Browser.EDGE, relay));
        assertEquals(java.util.Optional.of(HostManifests.Ids.DEVELOPMENT),
                HostManifests.idsOf(development, HostManifests.Browser.EDGE, relay));
        assertFalse(HostManifests.isCurrent(development, HostManifests.Browser.EDGE, relay), "not the store ids");
        assertTrue(HostManifests.idsOf(development, HostManifests.Browser.FIREFOX, relay).isEmpty());
        // written by hand: the development id and this relay, but another description
        String byHand = "{\"name\":\"app.hatchlock.bridge\",\"description\":\"Hatchlock\",\"path\":"
                + JSON.valueToTree(relay.toString()) + ",\"type\":\"stdio\",\"allowed_origins\":"
                + "[\"chrome-extension://mhcopiloajlhhfohjljlihddjfkhhnij/\"]}";
        assertTrue(HostManifests.idsOf(byHand.getBytes(UTF_8), HostManifests.Browser.EDGE, relay).isEmpty());
        assertTrue(HostManifests.idsOf("[]".getBytes(UTF_8), HostManifests.Browser.EDGE, relay).isEmpty());
        assertTrue(HostManifests.idsOf(new byte[0], HostManifests.Browser.EDGE, relay).isEmpty());
    }
}
