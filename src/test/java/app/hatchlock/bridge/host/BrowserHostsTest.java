package app.hatchlock.bridge.host;

import app.hatchlock.cli.BrowserCli;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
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
                .map(reason -> new InstallationCheck.Refusal(i.top(), reason));
    }

    private Function<Path, Optional<InstallationCheck.Refusal>> manifestCheck() {
        return m -> Optional.ofNullable(refusedManifests.get(m)).map(reason -> new InstallationCheck.Refusal(m, reason));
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
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        java.io.ByteArrayOutputStream err = new java.io.ByteArrayOutputStream();
        int exit = BrowserCli.run(arguments, hosts, new java.io.PrintStream(out, true, java.nio.charset.StandardCharsets.UTF_8),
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

        BrowserHosts.Report removed = hosts.remove();
        assertEquals(List.of("Chrome: removed", "Firefox: removed"), removed.changes());
        assertFalse(Files.exists(chrome));
        assertFalse(Files.exists(firefox));
        assertEquals(List.of("Nothing was registered."), hosts.remove().changes());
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
        assertNull(report.installation());

        Installation installation = linuxInstallation("shared");
        refusedInstallations.put(installation.top(), "lets others rename what it contains");
        BrowserHosts.Report refused = linux(installation).setup();
        assertTrue(refused.refusal().startsWith(installation.top() + " lets others rename what it contains."),
                refused.refusal());
        assertTrue(refused.refusal().contains("~/.local/opt/hatchlock"), "says where to put it");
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

        refusedInstallations.put(installation.top(), "is writable by everyone");
        Optional<String> notice = hosts.recheck();
        assertTrue(notice.orElseThrow().contains("is writable by everyone"), notice.get());
        assertEquals(notice.get(), hosts.status().notice(), "the Browsers dialog shows it");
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
