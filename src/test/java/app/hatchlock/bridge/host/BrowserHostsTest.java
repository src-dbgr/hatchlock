package app.hatchlock.bridge.host;

import app.hatchlock.message.Code;
import app.hatchlock.message.Notice;
import app.hatchlock.cli.BrowserCli;
import app.hatchlock.cli.VaultCli;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Setting up, removing and re-checking the host registrations in a temporary home folder (never the real one), with
 * the installation check replaced so that each decision can be chosen; the registry of Windows in memory, and on
 * Windows for real under a key of its own.
 */
class BrowserHostsTest {

    @TempDir
    Path home;

    /** HKEY_CURRENT_USER in memory. */
    static final class MemoryRegistry implements Registry {
        final Map<String, String> keys = new HashMap<>();

        @Override
        public Optional<String> defaultValue(String key) {
            return Optional.ofNullable(keys.get(key));
        }

        @Override
        public void setDefaultValue(String key, String value) {
            keys.put(key, value);
        }

        @Override
        public void delete(String key) {
            keys.remove(key);
        }
    }

    /** Plain files: the owner-only writing is tested separately ({@link #posixManifestsAreOwnerOnly}). */
    static final class PlainFiles implements BrowserHosts.ManifestFiles {
        @Override
        public void write(Path manifest, byte[] content) throws IOException {
            Files.createDirectories(manifest.getParent());
            Files.write(manifest, content);
        }

        @Override
        public void delete(Path manifest) throws IOException {
            Files.deleteIfExists(manifest);
        }
    }

    private final Map<Path, String> refusedInstallations = new HashMap<>();
    private final Map<Path, String> refusedManifests = new HashMap<>();

    private Function<Installation, Optional<InstallationCheck.Refusal>> installationCheck() {
        return i -> Optional.ofNullable(refusedInstallations.get(i.top()))
                .map(reason -> new InstallationCheck.Refusal(i.top(), why(reason)));
    }

    /** What the real check says for these texts: its problem and values. */
    private static InstallationCheck.Why why(String reason) {
        return switch (reason) {
            case "lets others rename what it contains" -> new InstallationCheck.Why("othersRename", reason, Map.of());
            case "is writable by everyone" -> new InstallationCheck.Why("everyoneWrites", reason, Map.of());
            case "is writable by the group users" -> new InstallationCheck.Why("groupWrites", reason,
                    Map.of("groupName", "users"));
            default -> throw new IllegalArgumentException(reason);
        };
    }

    private Function<Path, Optional<InstallationCheck.Refusal>> manifestCheck() {
        return m -> Optional.ofNullable(refusedManifests.get(m)).map(reason -> new InstallationCheck.Refusal(m, why(reason)));
    }

    private Installation linuxInstallation(String top) {
        return Installation.ofLauncher(Installation.Os.LINUX, home.resolve(top).resolve("bin")
                .resolve("hatchlock-bridge")).orElseThrow();
    }

    private BrowserHosts hosts(Installation.Os os, Optional<Installation> installation, Registry registry,
                               BrowserHosts.ManifestFiles files) {
        return new BrowserHosts(os, home, Map.of("LOCALAPPDATA", home.resolve("AppData").resolve("Local").toString()),
                installation, installationCheck(), manifestCheck(), registry, files, false);
    }

    private BrowserHosts linux(Installation installation) {
        return hosts(Installation.Os.LINUX, Optional.of(installation), null, new PlainFiles());
    }

    record CliResult(int exit, String out, String err) {
    }

    private static CliResult cli(List<String> arguments, BrowserHosts hosts) {
        return cli(arguments, false, hosts);
    }

    private static CliResult cli(List<String> arguments, boolean development, BrowserHosts hosts) {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        java.io.ByteArrayOutputStream err = new java.io.ByteArrayOutputStream();
        int exit = BrowserCli.run(arguments, development, hosts, new java.io.PrintStream(out, true, java.nio.charset.StandardCharsets.UTF_8),
                new java.io.PrintStream(err, true, java.nio.charset.StandardCharsets.UTF_8));
        return new CliResult(exit, out.toString(java.nio.charset.StandardCharsets.UTF_8),
                err.toString(java.nio.charset.StandardCharsets.UTF_8));
    }

    private static BrowserHosts.BrowserStatus status(BrowserHosts.Report report, String browser) {
        return report.browsers().stream().filter(b -> b.browser().equals(browser)).findFirst().orElseThrow();
    }

    @Test
    void setupWritesTheManifestOfEveryBrowserFoundAndNothingElse() throws IOException {
        Files.createDirectories(home.resolve(".config").resolve("google-chrome"));
        Files.createDirectories(home.resolve(".mozilla").resolve("firefox"));
        Installation installation = linuxInstallation("hatchlock");
        BrowserHosts hosts = linux(installation);

        BrowserHosts.Report before = hosts.status();
        assertEquals(BrowserHosts.State.NOT_SET_UP, status(before, "Chrome").state());
        assertEquals(BrowserHosts.State.NOT_FOUND, status(before, "Edge").state());
        assertNull(before.refusal());
        assertFalse(before.placeholderIds());

        BrowserHosts.Report after = hosts.setup();
        assertNull(after.refusal());
        assertEquals(2, after.changes().size(), after.changes().toString());
        assertEquals(BrowserHosts.State.SET_UP, status(after, "Chrome").state());
        assertEquals(BrowserHosts.State.SET_UP, status(after, "Firefox").state());
        assertEquals(BrowserHosts.State.NOT_FOUND, status(after, "Brave").state());
        Path chrome = home.resolve(".config/google-chrome/NativeMessagingHosts/app.hatchlock.bridge.json");
        assertArrayEquals(HostManifests.manifest(HostManifests.Browser.CHROME, installation.relay()), Files.readAllBytes(chrome));
        Path firefox = home.resolve(".mozilla/native-messaging-hosts/app.hatchlock.bridge.json");
        assertArrayEquals(HostManifests.manifest(HostManifests.Browser.FIREFOX, installation.relay()),
                Files.readAllBytes(firefox));
        assertFalse(Files.exists(home.resolve(".config/microsoft-edge")), "nothing for a browser that is not there");

        assertEquals(Code.HOST_SET_UP, after.changeDetails().getFirst().code(), "the same with its code");
        assertEquals(Map.of("browser", "Chrome", "manifest", chrome.toString()), after.changeDetails().getFirst().data());
        assertEquals(after.changes(), after.changeDetails().stream().map(Notice::message).toList());

        BrowserHosts.Report removed = hosts.remove();
        assertEquals(List.of("Chrome: removed", "Firefox: removed"), removed.changes());
        assertEquals(List.of(Code.HOST_REMOVED, Code.HOST_REMOVED), removed.changeDetails().stream().map(Notice::code).toList());
        assertEquals(Map.of("browser", "Firefox"), removed.changeDetails().get(1).data());
        assertFalse(Files.exists(chrome));
        assertFalse(Files.exists(firefox));
        BrowserHosts.Report nothing = hosts.remove();
        assertEquals(List.of("Nothing was registered."), nothing.changes());
        assertEquals(Code.HOSTS_NOTHING_REGISTERED, nothing.changeDetails().getFirst().code());
        assertNull(nothing.refusalDetail());
    }

    @Test
    void whileTheExtensionIdsArePlaceholdersSetupRegistersNothing() throws IOException {
        Files.createDirectories(home.resolve(".config").resolve("google-chrome"));
        Files.createDirectories(home.resolve(".mozilla").resolve("firefox"));
        BrowserHosts hosts = new BrowserHosts(Installation.Os.LINUX, home, Map.of(),
                Optional.of(linuxInstallation("hatchlock")), installationCheck(), manifestCheck(), null, new PlainFiles(),
                true);
        BrowserHosts.Report report = hosts.setup();
        assertEquals(BrowserHosts.NOT_PUBLISHED, report.refusal());
        assertEquals(Code.HOSTS_NOT_PUBLISHED, report.refusalDetail().code());
        assertEquals(BrowserHosts.NOT_PUBLISHED, report.refusalDetail().message());
        assertTrue(report.placeholderIds());
        assertEquals(List.of(), report.changes());
        assertFalse(Files.exists(home.resolve(".config/google-chrome/NativeMessagingHosts")));
        assertFalse(Files.exists(home.resolve(".mozilla/native-messaging-hosts")));
        assertEquals(BrowserHosts.NOT_PUBLISHED, hosts.status().refusal(), "the status says so");
        assertEquals(BrowserHosts.State.NOT_SET_UP, status(hosts.status(), "Firefox").state());
        CliResult cli = cli(List.of("setup"), hosts);
        assertEquals(1, cli.exit());
        assertTrue(cli.err().contains("not published yet"), cli.err());
        assertTrue(ExtensionIds.PLACEHOLDERS, "this version ships placeholders: setup must refuse (see above)");
    }

    @Test
    void setupIsRefusedOutsideAnInstallationAndForAnInstallationOthersCouldChange() throws IOException {
        Files.createDirectories(home.resolve(".config").resolve("google-chrome"));
        BrowserHosts none = hosts(Installation.Os.LINUX, Optional.empty(), null, new PlainFiles());
        BrowserHosts.Report report = none.setup();
        assertTrue(report.refusal().contains("only from an installed Hatchlock"), report.refusal());
        assertEquals(Code.HOSTS_NOT_INSTALLED, report.refusalDetail().code());
        assertNull(report.installation());

        Installation installation = linuxInstallation("shared");
        refusedInstallations.put(installation.top(), "lets others rename what it contains");
        BrowserHosts.Report refused = linux(installation).setup();
        assertTrue(refused.refusal().startsWith(installation.top() + " lets others rename what it contains."),
                refused.refusal());
        assertTrue(refused.refusal().contains("~/.local/opt/hatchlock"), "says where to put it");
        assertEquals(Code.HOSTS_INSTALLATION_REFUSED, refused.refusalDetail().code());
        assertEquals(Map.of("os", "linux", "cause", Map.of("reason", "INSTALLATION_PATH",
                "path", installation.top().toString(), "problem", "othersRename")), refused.refusalDetail().data());
        assertEquals(refused.refusal(), refused.refusalDetail().message());
        assertFalse(Files.exists(home.resolve(".config/google-chrome/NativeMessagingHosts")), "nothing written");
        assertNotNull(linux(installation).status().refusal(), "the status says it as well");
    }

    @Test
    void aManifestOthersCouldChangeIsTakenBack() throws IOException {
        Files.createDirectories(home.resolve(".config").resolve("google-chrome"));
        Path chrome = home.resolve(".config/google-chrome/NativeMessagingHosts/app.hatchlock.bridge.json");
        refusedManifests.put(chrome, "is writable by the group users");
        BrowserHosts.Report report = linux(linuxInstallation("hatchlock")).setup();
        assertTrue(report.changes().getFirst().startsWith("Chrome: not set up. "), report.changes().toString());
        assertEquals(Code.HOST_NOT_SET_UP, report.changeDetails().getFirst().code());
        assertEquals(Map.of("browser", "Chrome", "cause", Map.of("reason", "INSTALLATION_PATH", "path", chrome.toString(),
                "problem", "groupWrites", "groupName", "users")), report.changeDetails().getFirst().data());
        assertFalse(Files.exists(chrome));
    }

    @Test
    void aRegistrationOfAnotherCopyIsShownAndReplacedBySetup() throws IOException {
        Files.createDirectories(home.resolve(".config").resolve("chromium"));
        Installation old = linuxInstallation("old");
        linux(old).setup();
        Installation current = linuxInstallation("hatchlock");
        BrowserHosts hosts = linux(current);
        BrowserHosts.BrowserStatus other = status(hosts.status(), "Chromium");
        assertEquals(BrowserHosts.State.OTHER, other.state());
        assertEquals(old.relay().toString(), other.relay());
        assertEquals(BrowserHosts.State.SET_UP, status(hosts.setup(), "Chromium").state());
    }

    @Test
    void theCheckAtStartRemovesWhatHasBecomeChangeableAndKeepsTheRest() throws IOException {
        Files.createDirectories(home.resolve(".config").resolve("google-chrome"));
        Files.createDirectories(home.resolve(".mozilla").resolve("firefox"));
        Installation installation = linuxInstallation("hatchlock");
        BrowserHosts hosts = linux(installation);
        hosts.setup();
        assertEquals(Optional.empty(), hosts.recheck());
        assertNull(hosts.status().notice());
        assertEquals(List.of(), hosts.status().noticeDetails());

        refusedInstallations.put(installation.top(), "is writable by everyone");
        Optional<String> notice = hosts.recheck();
        assertTrue(notice.orElseThrow().contains("is writable by everyone"), notice.get());
        assertEquals(notice.get(), hosts.status().notice(), "the Browsers dialog shows it");
        List<Notice> details = hosts.status().noticeDetails();
        assertEquals(List.of(Code.HOST_REMOVED_AT_START, Code.HOST_REMOVED_AT_START),
                details.stream().map(Notice::code).toList(), "one per browser, with its code");
        assertEquals("Chrome", details.getFirst().data().get("browser"));
        assertEquals("refused", details.getFirst().data().get("problem"));
        assertEquals(Map.of("reason", "INSTALLATION_PATH", "path", installation.top().toString(),
                "problem", "everyoneWrites"), details.getFirst().data().get("cause"));
        assertEquals(BrowserHosts.State.NOT_SET_UP, status(hosts.status(), "Chrome").state());
        assertEquals(BrowserHosts.State.NOT_SET_UP, status(hosts.status(), "Firefox").state());
    }

    @Test
    void theCheckAtStartRemovesARegistrationThatNamesNoInstallation() throws IOException {
        Path manifest = home.resolve(".mozilla/native-messaging-hosts/app.hatchlock.bridge.json");
        Files.createDirectories(manifest.getParent());
        Files.write(manifest, HostManifests.manifest(HostManifests.Browser.FIREFOX, home.resolve("tmp").resolve("hatchlock-bridge")));
        BrowserHosts hosts = linux(linuxInstallation("hatchlock"));
        assertTrue(hosts.recheck().orElseThrow().contains("is not the relay of a Hatchlock installation"));
        assertFalse(Files.exists(manifest));

        Files.writeString(manifest, "{ not json");
        assertTrue(hosts.recheck().orElseThrow().contains("cannot be read"));
        assertFalse(Files.exists(manifest));
    }

    @Test
    void windowsRegistersEachManifestUnderTheBrowsersKey() throws IOException {
        Path local = home.resolve("AppData").resolve("Local");
        Files.createDirectories(local.resolve("Google").resolve("Chrome").resolve("User Data"));
        Files.createDirectories(home.resolve("AppData").resolve("Roaming").resolve("Mozilla").resolve("Firefox"));
        MemoryRegistry registry = new MemoryRegistry();
        Path top = home.resolve("Programs").resolve("Hatchlock");
        Installation installation = new Installation(Installation.Os.WINDOWS, top, top.resolve("hatchlock-bridge.exe"),
                top.resolve("Hatchlock.exe"));
        BrowserHosts hosts = new BrowserHosts(Installation.Os.WINDOWS, home, Map.of("LOCALAPPDATA", local.toString(),
                "APPDATA", home.resolve("AppData").resolve("Roaming").toString()), Optional.of(installation),
                installationCheck(), manifestCheck(), registry, new PlainFiles(), false);

        BrowserHosts.Report report = hosts.setup();
        assertEquals(BrowserHosts.State.SET_UP, status(report, "Chrome").state());
        assertEquals(BrowserHosts.State.SET_UP, status(report, "Firefox").state());
        Path hostsFolder = local.resolve("Hatchlock").resolve("NativeMessagingHosts");
        assertEquals(Map.of(
                        "Software\\Google\\Chrome\\NativeMessagingHosts\\app.hatchlock.bridge",
                        hostsFolder.resolve("app.hatchlock.bridge.chrome.json").toString(),
                        "Software\\Mozilla\\NativeMessagingHosts\\app.hatchlock.bridge",
                        hostsFolder.resolve("app.hatchlock.bridge.firefox.json").toString()),
                registry.keys);

        // a key without its file is a registration that is not ours: shown as another copy, removed by remove
        Files.delete(hostsFolder.resolve("app.hatchlock.bridge.chrome.json"));
        assertEquals(BrowserHosts.State.OTHER, status(hosts.status(), "Chrome").state());
        hosts.remove();
        assertTrue(registry.keys.isEmpty());
        assertFalse(Files.exists(hostsFolder.resolve("app.hatchlock.bridge.firefox.json")));

        // a key set by someone else to a manifest elsewhere is removed, that file is left alone
        Path foreign = Files.writeString(home.resolve("foreign.json"), "{}");
        registry.keys.put("Software\\Google\\Chrome\\NativeMessagingHosts\\app.hatchlock.bridge", foreign.toString());
        assertTrue(hosts.recheck().isPresent());
        assertTrue(registry.keys.isEmpty());
        assertTrue(Files.exists(foreign));
    }

    @Test
    void theCommandLinePrintsTheStateAndFailsWhenSetupIsRefused() throws IOException {
        Files.createDirectories(home.resolve(".config").resolve("google-chrome"));
        Installation installation = linuxInstallation("hatchlock");
        CliResult status = cli(List.of(), linux(installation));
        assertEquals(0, status.exit());
        assertTrue(status.out().contains("Chrome    not set up"), status.out());
        assertTrue(status.out().contains("Edge      not found"), status.out());
        CliResult setup = cli(List.of("setup"), linux(installation));
        assertEquals(0, setup.exit());
        assertTrue(setup.out().contains("Chrome: set up ("), setup.out());
        assertTrue(setup.out().contains("Chrome    set up"), setup.out());

        refusedInstallations.put(installation.top(), "is writable by everyone");
        CliResult refused = cli(List.of("setup"), linux(installation));
        assertEquals(1, refused.exit());
        assertTrue(refused.err().contains("Not set up: " + installation.top() + " is writable by everyone."), refused.err());
        assertNotEquals(0, cli(List.of("install"), linux(installation)).exit());
        assertNotEquals(0, cli(List.of("setup", "now"), linux(installation)).exit());
    }

    /** As this version ships: the store ids are placeholders. */
    private BrowserHosts linuxWithPlaceholders(Installation installation) {
        return new BrowserHosts(Installation.Os.LINUX, home, Map.of(), Optional.of(installation), installationCheck(),
                manifestCheck(), null, new PlainFiles(), true);
    }

    private static final Path CHROME_MANIFEST = Path.of(".config/google-chrome/NativeMessagingHosts/app.hatchlock.bridge.json");
    private static final Path EDGE_MANIFEST = Path.of(".config/microsoft-edge/NativeMessagingHosts/app.hatchlock.bridge.json");
    private static final Path FIREFOX_MANIFEST = Path.of(".mozilla/native-messaging-hosts/app.hatchlock.bridge.json");

    private void linuxBrowsers() throws IOException {
        Files.createDirectories(home.resolve(".config").resolve("google-chrome"));
        Files.createDirectories(home.resolve(".config").resolve("microsoft-edge"));
        Files.createDirectories(home.resolve(".mozilla").resolve("firefox"));
    }

    @Test
    void developmentSetupWritesExactlyTheDevelopmentIdsWhileNormalSetupStillRefuses() throws IOException {
        linuxBrowsers();
        Installation installation = linuxInstallation("hatchlock");
        BrowserHosts hosts = linuxWithPlaceholders(installation);
        assertEquals(BrowserHosts.NOT_PUBLISHED, hosts.setup().refusal());
        assertFalse(Files.exists(home.resolve(CHROME_MANIFEST)), "normal setup writes nothing");

        BrowserHosts.Report report = hosts.setupDevelopment();
        assertNull(report.refusal());
        assertEquals(3, report.changes().size(), report.changes().toString());
        assertTrue(report.changes().getFirst().startsWith("Chrome: set up for the development build ("), report.changes().toString());
        ObjectMapper json = new ObjectMapper();
        for (Path chromium : List.of(CHROME_MANIFEST, EDGE_MANIFEST)) {
            JsonNode manifest = json.readTree(home.resolve(chromium).toFile());
            assertEquals(List.of("chrome-extension://mhcopiloajlhhfohjljlihddjfkhhnij/"),
                    json.convertValue(manifest.path("allowed_origins"), List.class), chromium.toString());
            assertTrue(manifest.path("allowed_extensions").isMissingNode());
            assertEquals(installation.relay().toString(), manifest.path("path").asText());
            assertEquals("Hatchlock browser bridge (development build of the extension)", manifest.path("description").asText());
        }
        JsonNode firefox = json.readTree(home.resolve(FIREFOX_MANIFEST).toFile());
        assertEquals(List.of("{886c2afe-c3e4-4e42-aef0-1959e5d81be4}"),
                json.convertValue(firefox.path("allowed_extensions"), List.class));
        assertTrue(firefox.path("allowed_origins").isMissingNode());

        BrowserHosts.Report status = hosts.status();
        assertEquals(BrowserHosts.State.DEVELOPMENT, status(status, "Chrome").state());
        assertEquals(BrowserHosts.State.DEVELOPMENT, status(status, "Firefox").state());
        assertEquals(BrowserHosts.State.NOT_FOUND, status(status, "Brave").state());
        assertEquals(BrowserHosts.NOT_PUBLISHED_DEVELOPMENT, status.refusal(),
                "normal setup is still refused, and the notice says that the development registrations work");
        assertEquals(BrowserHosts.NOT_PUBLISHED_DEVELOPMENT, hosts.setup().refusal());
        assertEquals(BrowserHosts.State.DEVELOPMENT, status(hosts.status(), "Edge").state(), "and leaves them alone");

        assertEquals(Optional.empty(), hosts.recheck(), "the check at start keeps them");
        assertTrue(Files.exists(home.resolve(FIREFOX_MANIFEST)));

        assertEquals(List.of("Chrome: removed", "Edge: removed", "Firefox: removed"), hosts.remove().changes());
        assertFalse(Files.exists(home.resolve(CHROME_MANIFEST)));
        assertFalse(Files.exists(home.resolve(FIREFOX_MANIFEST)));
    }

    @Test
    void developmentSetupFollowsTheRulesOfTheInstallation() throws IOException {
        linuxBrowsers();
        BrowserHosts none = new BrowserHosts(Installation.Os.LINUX, home, Map.of(), Optional.empty(),
                installationCheck(), manifestCheck(), null, new PlainFiles(), true);
        assertTrue(none.setupDevelopment().refusal().contains("only from an installed Hatchlock"));
        Installation installation = linuxInstallation("shared");
        refusedInstallations.put(installation.top(), "is writable by everyone");
        assertTrue(linuxWithPlaceholders(installation).setupDevelopment().refusal().contains("is writable by everyone"));
        assertFalse(Files.exists(home.resolve(CHROME_MANIFEST)), "nothing written");
        refusedInstallations.clear();
        refusedManifests.put(home.resolve(FIREFOX_MANIFEST), "is writable by the group users");
        BrowserHosts.Report report = linuxWithPlaceholders(installation).setupDevelopment();
        assertTrue(report.changes().contains("Firefox: not set up. " + home.resolve(FIREFOX_MANIFEST)
                + " is writable by the group users."), report.changes().toString());
        assertFalse(Files.exists(home.resolve(FIREFOX_MANIFEST)));
    }

    @Test
    void theCheckAtStartAppliesEveryCheckToADevelopmentRegistration() throws IOException {
        linuxBrowsers();
        Installation installation = linuxInstallation("hatchlock");
        BrowserHosts hosts = linuxWithPlaceholders(installation);
        hosts.setupDevelopment();
        refusedManifests.put(home.resolve(EDGE_MANIFEST), "is writable by the group users");
        String notice = hosts.recheck().orElseThrow();
        assertTrue(notice.contains("Edge: " + home.resolve(EDGE_MANIFEST) + " is writable by the group users"), notice);
        assertFalse(Files.exists(home.resolve(EDGE_MANIFEST)));
        assertTrue(Files.exists(home.resolve(CHROME_MANIFEST)), "the others stay");

        refusedInstallations.put(installation.top(), "is writable by everyone");
        assertTrue(hosts.recheck().orElseThrow().contains("is writable by everyone"));
        assertFalse(Files.exists(home.resolve(CHROME_MANIFEST)));
        assertFalse(Files.exists(home.resolve(FIREFOX_MANIFEST)));

        // a development manifest that names no installation (a relay of a build folder) is removed as well
        refusedInstallations.clear();
        Path firefox = home.resolve(FIREFOX_MANIFEST);
        Files.write(firefox, HostManifests.manifest(HostManifests.Browser.FIREFOX,
                home.resolve("build").resolve("hatchlock-bridge"), HostManifests.Ids.DEVELOPMENT));
        assertTrue(hosts.recheck().orElseThrow().contains("is not the relay of a Hatchlock installation"));
        assertFalse(Files.exists(firefox));
    }

    @Test
    void theCheckAtStartRemovesManifestsThatAreNotExactlyOurs() throws IOException {
        linuxBrowsers();
        Installation installation = linuxInstallation("hatchlock");
        BrowserHosts hosts = linuxWithPlaceholders(installation);
        hosts.setupDevelopment();
        String relay = new ObjectMapper().writeValueAsString(installation.relay().toString());

        // tampered: another extension added next to the development id
        Path chrome = home.resolve(CHROME_MANIFEST);
        Files.writeString(chrome, Files.readString(chrome).replace("\"chrome-extension://mhcopiloajlhhfohjljlihddjfkhhnij/\"",
                "\"chrome-extension://mhcopiloajlhhfohjljlihddjfkhhnij/\", \"chrome-extension://abcdefghijklmnopabcdefghijklmnop/\""));
        // written by hand as an extension's README would: the development id, this relay, another description
        Path firefox = home.resolve(FIREFOX_MANIFEST);
        Files.writeString(firefox, "{\"name\":\"app.hatchlock.bridge\",\"description\":\"Hatchlock bridge (dev)\","
                + "\"path\":" + relay + ",\"type\":\"stdio\","
                + "\"allowed_extensions\":[\"{886c2afe-c3e4-4e42-aef0-1959e5d81be4}\"]}");
        // the placeholder store ids, which setup never writes while they are placeholders
        Path edge = home.resolve(EDGE_MANIFEST);
        Files.write(edge, HostManifests.manifest(HostManifests.Browser.EDGE, installation.relay()));
        assertEquals(BrowserHosts.State.OTHER, status(hosts.status(), "Chrome").state());
        assertEquals(BrowserHosts.State.OTHER, status(hosts.status(), "Edge").state());
        assertEquals(BrowserHosts.State.OTHER, status(hosts.status(), "Firefox").state());

        String notice = hosts.recheck().orElseThrow();
        assertTrue(notice.contains("Chrome: its manifest is not one that Hatchlock writes"), notice);
        assertTrue(notice.contains("Firefox: its manifest is not one that Hatchlock writes"), notice);
        assertTrue(notice.contains("Edge: its manifest allows the placeholder extension ids"), notice);
        assertFalse(Files.exists(chrome));
        assertFalse(Files.exists(edge));
        assertFalse(Files.exists(firefox));

        // once the store ids are final, a manifest of them is ours again
        BrowserHosts released = linux(installation);
        released.setup();
        assertEquals(Optional.empty(), released.recheck());
        assertEquals(BrowserHosts.State.SET_UP, status(released.status(), "Edge").state());
    }

    @Test
    void removeTakesBackBothKindsAndEachSetupReplacesTheOther() throws IOException {
        linuxBrowsers();
        Installation installation = linuxInstallation("hatchlock");
        BrowserHosts released = linux(installation);
        released.setup();
        released.setupDevelopment();
        assertEquals(BrowserHosts.State.DEVELOPMENT, status(released.status(), "Chrome").state());
        released.setup();
        assertEquals(BrowserHosts.State.SET_UP, status(released.status(), "Chrome").state());
        Files.write(home.resolve(EDGE_MANIFEST), HostManifests.manifest(HostManifests.Browser.EDGE,
                installation.relay(), HostManifests.Ids.DEVELOPMENT));
        assertEquals(BrowserHosts.State.DEVELOPMENT, status(released.status(), "Edge").state());
        assertEquals(Optional.empty(), released.recheck(), "both kinds are kept");
        assertEquals(List.of("Chrome: removed", "Edge: removed", "Firefox: removed"), released.remove().changes());
        assertFalse(Files.exists(home.resolve(EDGE_MANIFEST)));
        assertEquals(List.of("Nothing was registered."), released.remove().changes());
    }

    @Test
    void theCommandLineRegistersTheDevelopmentIdsOnlyWithDevAndAWarning() throws IOException {
        linuxBrowsers();
        Installation installation = linuxInstallation("hatchlock");
        CliResult refused = cli(List.of("setup"), linuxWithPlaceholders(installation));
        assertEquals(1, refused.exit());
        assertFalse(refused.err().contains("WARNING"), refused.err());
        assertFalse(Files.exists(home.resolve(CHROME_MANIFEST)));

        CliResult dev = cli(List.of("setup"), true, linuxWithPlaceholders(installation));
        assertEquals(0, dev.exit(), dev.err());
        assertTrue(dev.err().startsWith("WARNING: Development registration:"), dev.err());
        assertTrue(dev.err().contains("unpacked extension"), dev.err());
        assertTrue(dev.err().contains("public development key"), dev.err());
        assertTrue(dev.err().contains("claims its Firefox add-on id on AMO"), dev.err());
        assertTrue(dev.err().contains("only on a development machine"), dev.err());
        assertFalse(dev.err().contains("Not set up"), dev.err());
        assertTrue(dev.out().contains("Chrome: set up for the development build ("), dev.out());
        assertTrue(dev.out().contains("Firefox   set up for the development build of the extension"), dev.out());

        CliResult status = cli(List.of("status"), linuxWithPlaceholders(installation));
        assertEquals(0, status.exit());
        assertTrue(status.out().contains("Chrome    set up for the development build"), status.out());
        assertEquals(VaultCli.USAGE, cli(List.of("status"), true, linuxWithPlaceholders(installation)).exit());
        assertEquals(VaultCli.USAGE, cli(List.of("remove"), true, linuxWithPlaceholders(installation)).exit());
        assertEquals(VaultCli.USAGE, cli(List.of(), true, linuxWithPlaceholders(installation)).exit());
        assertTrue(Files.exists(home.resolve(CHROME_MANIFEST)), "a refused --dev changes nothing");

        CliResult removed = cli(List.of("remove"), linuxWithPlaceholders(installation));
        assertEquals(0, removed.exit());
        assertTrue(removed.out().contains("Chrome: removed"), removed.out());
        assertFalse(Files.exists(home.resolve(CHROME_MANIFEST)));

        BrowserHosts none = new BrowserHosts(Installation.Os.LINUX, home, Map.of(), Optional.empty(),
                installationCheck(), manifestCheck(), null, new PlainFiles(), true);
        CliResult outside = cli(List.of("setup"), true, none);
        assertEquals(1, outside.exit());
        assertTrue(outside.err().contains("Not set up: Browsers can be set up only from an installed Hatchlock"), outside.err());
    }

    @Test
    void windowsRegistersTheDevelopmentIdsUnderTheBrowsersKeyAndChecksThemAgain() throws IOException {
        Path local = home.resolve("AppData").resolve("Local");
        Files.createDirectories(local.resolve("Microsoft").resolve("Edge").resolve("User Data"));
        Files.createDirectories(home.resolve("AppData").resolve("Roaming").resolve("Mozilla").resolve("Firefox"));
        MemoryRegistry registry = new MemoryRegistry();
        Path top = home.resolve("Programs").resolve("Hatchlock");
        Installation installation = new Installation(Installation.Os.WINDOWS, top, top.resolve("hatchlock-bridge.exe"),
                top.resolve("Hatchlock.exe"));
        BrowserHosts hosts = new BrowserHosts(Installation.Os.WINDOWS, home, Map.of("LOCALAPPDATA", local.toString(),
                "APPDATA", home.resolve("AppData").resolve("Roaming").toString()), Optional.of(installation),
                installationCheck(), manifestCheck(), registry, new PlainFiles(), true);
        assertEquals(BrowserHosts.NOT_PUBLISHED, hosts.setup().refusal());
        assertTrue(registry.keys.isEmpty());

        BrowserHosts.Report report = hosts.setupDevelopment();
        assertEquals(BrowserHosts.State.DEVELOPMENT, status(report, "Edge").state());
        assertEquals(BrowserHosts.State.DEVELOPMENT, status(report, "Firefox").state());
        Path hostsFolder = local.resolve("Hatchlock").resolve("NativeMessagingHosts");
        Path edge = hostsFolder.resolve("app.hatchlock.bridge.edge.json");
        Path firefox = hostsFolder.resolve("app.hatchlock.bridge.firefox.json");
        String edgeKey = "Software\\Microsoft\\Edge\\NativeMessagingHosts\\app.hatchlock.bridge";
        String firefoxKey = "Software\\Mozilla\\NativeMessagingHosts\\app.hatchlock.bridge";
        assertEquals(Map.of(edgeKey, edge.toString(), firefoxKey, firefox.toString()), registry.keys);
        assertArrayEquals(HostManifests.manifest(HostManifests.Browser.EDGE, installation.relay(),
                HostManifests.Ids.DEVELOPMENT), Files.readAllBytes(edge));
        assertArrayEquals(HostManifests.manifest(HostManifests.Browser.FIREFOX, installation.relay(),
                HostManifests.Ids.DEVELOPMENT), Files.readAllBytes(firefox));
        assertEquals(Optional.empty(), hosts.recheck());

        // the key now names a manifest written by hand elsewhere: the key goes, that file is left alone
        Path byHand = Files.writeString(home.resolve("by-hand.json"), new String(HostManifests.manifest(
                HostManifests.Browser.FIREFOX, installation.relay(), HostManifests.Ids.DEVELOPMENT),
                StandardCharsets.UTF_8).replace("(development build of the extension)", "dev"));
        registry.keys.put(firefoxKey, byHand.toString());
        assertTrue(hosts.recheck().orElseThrow().contains("Firefox: its manifest is not one that Hatchlock writes"));
        assertEquals(Map.of(edgeKey, edge.toString()), registry.keys);
        assertTrue(Files.exists(byHand));

        assertEquals(List.of("Edge: removed"), hosts.remove().changes());
        assertTrue(registry.keys.isEmpty());
        assertFalse(Files.exists(edge));
        assertFalse(Files.exists(firefox));
    }

    @Test
    @DisabledOnOs(OS.WINDOWS) // a symbolic link needs a privilege on Windows; a junction is "other", refused the same way
    void aManifestFolderThatIsALinkIsRefusedBeforeItsPermissionsAreSet() throws IOException {
        Path target = Files.createDirectories(home.resolve("elsewhere"));
        Path link = Files.createSymbolicLink(home.resolve("NativeMessagingHosts"), target);
        IOException e = assertThrows(IOException.class, () -> BrowserHosts.requireRealFolder(link));
        assertTrue(e.getMessage().contains("not a real folder"));
        assertThrows(IOException.class, () -> BrowserHosts.requireRealFolder(home.resolve("missing")));
        Path file = Files.writeString(home.resolve("file"), "x");
        assertThrows(IOException.class, () -> BrowserHosts.requireRealFolder(file));
        BrowserHosts.requireRealFolder(target); // a real folder passes
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    void posixManifestsAreOwnerOnly() throws IOException {
        Path manifest = home.resolve("a").resolve("NativeMessagingHosts").resolve("app.hatchlock.bridge.json");
        new BrowserHosts.PosixFiles().write(manifest, "{}".getBytes());
        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(manifest)));
        assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(manifest.getParent())));
        assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(home.resolve("a"))));
        new BrowserHosts.PosixFiles().write(manifest, "{\"x\":1}".getBytes());
        assertEquals("{\"x\":1}", Files.readString(manifest));
        try (var files = Files.list(manifest.getParent())) {
            assertEquals(1, files.count(), "no temporary file left");
        }
        new BrowserHosts.PosixFiles().delete(manifest);
        assertFalse(Files.exists(manifest, LinkOption.NOFOLLOW_LINKS));
    }

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void theWindowsRegistryUnderAKeyOfItsOwn() throws IOException {
        Registry registry = Registry.windows();
        String key = "Software\\Hatchlock-test\\" + UUID.randomUUID();
        try {
            assertEquals(Optional.empty(), registry.defaultValue(key));
            registry.setDefaultValue(key, "C:\\Users\\me\\AppData\\Local\\Hatchlock\\x.json");
            assertEquals("C:\\Users\\me\\AppData\\Local\\Hatchlock\\x.json", registry.defaultValue(key).orElseThrow());
        } finally {
            registry.delete(key);
            registry.delete("Software\\Hatchlock-test");
        }
        assertEquals(Optional.empty(), registry.defaultValue(key));
    }

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void windowsManifestsArePrivate() throws IOException {
        Path manifest = home.resolve("Hatchlock").resolve("NativeMessagingHosts").resolve("app.hatchlock.bridge.chrome.json");
        new BrowserHosts.WindowsFiles().write(manifest, "{}".getBytes());
        byte[] user = app.hatchlock.web.WindowsSecurity.currentUser();
        assertEquals(Optional.empty(), InstallationCheck.windowsInstalled(app.hatchlock.web.WindowsSecurity.read(manifest), user));
        assertEquals(Optional.empty(), InstallationCheck.windowsInstalled(
                app.hatchlock.web.WindowsSecurity.read(manifest.getParent()), user));
    }
}
