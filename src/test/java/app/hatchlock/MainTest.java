package app.hatchlock;

import app.hatchlock.cli.Arguments;
import app.hatchlock.vault.VaultDirectory;
import app.hatchlock.web.BrowserLauncher.Outcome;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

class MainTest {

    @Test
    void vaultOptionTakesANameOrAPath() {
        VaultDirectory.Location defaults = Main.vaultLocation(null);
        assertEquals("vault", defaults.name());
        assertEquals(Main.DEFAULT_DIRECTORY.toAbsolutePath().normalize(), defaults.directory().path());

        VaultDirectory.Location byName = Main.vaultLocation("work");
        assertEquals("work", byName.name());
        assertEquals(Main.DEFAULT_DIRECTORY.toAbsolutePath().normalize(), byName.directory().path());

        VaultDirectory.Location byPath = Main.vaultLocation("/tmp/backup/old.db");
        assertEquals("old", byPath.name());
        // on Windows "/tmp/backup" is relative to the current drive, e.g. C:\tmp\backup
        assertEquals(Path.of("/tmp/backup").toAbsolutePath(), byPath.directory().path());

        assertThrows(IllegalArgumentException.class, () -> Main.vaultLocation("Work Vault"));
        assertThrows(IllegalArgumentException.class, () -> Main.vaultLocation("/tmp/x.sqlite"));
    }

    @Test
    void vaultOptionOpensAnyExistingVaultFileByItsPath(@TempDir Path dir) throws Exception {
        Path timestamped = Files.createDirectories(dir.resolve("backups")).resolve("vault-20261206T101500Z.db");
        Files.writeString(timestamped, "");
        Path conflict = Files.writeString(dir.resolve("backups").resolve("vault (conflicted copy).db"), "");
        for (Path file : java.util.List.of(timestamped, conflict)) {
            VaultDirectory.Location location = Main.vaultLocation(file.toString());
            assertEquals(file.toAbsolutePath().normalize(), location.file());
            assertEquals(file.toAbsolutePath().normalize(), location.explicitFile());
        }
        assertThrows(IllegalArgumentException.class, () -> Main.vaultLocation(dir.resolve("Missing Copy.db").toString()));
    }

    @Test
    void helpForAllCommandsOrOne() {
        assertEquals(java.util.Optional.of(Main.USAGE), Main.help(Arguments.parse(new String[]{"--help"})));
        assertEquals(java.util.Optional.of(Main.USAGE), Main.help(Arguments.parse(new String[]{"help"})));
        String get = Main.help(Arguments.parse(new String[]{"get", "--help"})).orElseThrow();
        assertTrue(get.startsWith("hatch get <search>") && get.contains("--copy"), get);
        assertEquals(get, Main.help(Arguments.parse(new String[]{"help", "get"})).orElseThrow());
        assertTrue(Main.help(Arguments.parse(new String[]{"get", "x"})).isEmpty(), "no help asked for");
        assertThrows(IllegalArgumentException.class, () -> Main.help(Arguments.parse(new String[]{"help", "nonsense"})));
        String passphrase = Main.help(Arguments.parse(new String[]{"passphrase", "--help"})).orElseThrow();
        assertTrue(passphrase.startsWith("hatch passphrase [--words <n>]") && passphrase.contains("5 to 10 words"), passphrase);
        assertTrue(Main.USAGE.contains("hatch passphrase            suggest a master passphrase"), "aligned in the overview");
    }

    @Test
    void handOffNoteSaysPlainlyWhatToDo(@org.junit.jupiter.api.io.TempDir Path dir) throws Exception {
        VaultDirectory directory = new VaultDirectory(dir);
        java.nio.file.Files.createFile(directory.fileOf("work"));
        VaultDirectory.Location work = new VaultDirectory.Location(directory, "work");
        VaultDirectory.Location missing = new VaultDirectory.Location(directory, "job");

        assertTrue(Main.handOffNote("work", work, true).isEmpty(), "the wanted vault is open");
        assertTrue(Main.handOffNote("vault", work, false).isEmpty(), "no vault asked for");
        assertEquals("It has the vault \"vault\" open. To use \"work\", choose it in the vault menu at the top of the app.",
                Main.handOffNote("vault", work, true).orElseThrow());
        assertEquals("It has the vault \"vault\" open. There is no vault \"job\" yet; to create it, choose \"New vault\""
                + " in the vault menu at the top of the app.", Main.handOffNote("vault", missing, true).orElseThrow());
        assertTrue(Main.handOffNote(null, work, true).orElseThrow().startsWith("It may have another vault open."));
    }

    /**
     * Two starts for the same folder race: the one that loses the instance lock must not run
     * as well (it stops and hands off), while any other failure to write the file only costs
     * the hand-off of later starts.
     */
    @Test
    void theLoserOfARaceForTheFolderDoesNotRun(@org.junit.jupiter.api.io.TempDir Path dir) throws Exception {
        try (var first = new app.hatchlock.vault.SwitchableVault(new VaultDirectory(dir), "vault", new FastTestKdf(),
                new java.security.SecureRandom());
             var second = new app.hatchlock.vault.SwitchableVault(new VaultDirectory(dir), "work", new FastTestKdf(),
                     new java.security.SecureRandom());
             var winner = app.hatchlock.web.WebServer.start(first, new java.security.SecureRandom(), 600, null);
             var loser = app.hatchlock.web.WebServer.start(second, new java.security.SecureRandom(), 600, null);
             var instance = Main.publish(dir, winner)) {
            assertNotNull(instance);
            assertThrows(app.hatchlock.web.InstanceFile.AlreadyRunningException.class, () -> Main.publish(dir, loser));
            assertNull(Main.publish(dir.resolve("missing"), loser), "cannot be written: runs without the file");
        }
    }

    /**
     * Two starts for the same vault race: the loser finds the vault open (before it could even
     * try the folder) and hands off to the winner, as if that one had run before. Only if none
     * shows up (a hatch command holds the vault) does it say so.
     */
    @Test
    void aStartThatFindsItsVaultInUseHandsOff(@org.junit.jupiter.api.io.TempDir Path dir) throws Exception {
        VaultDirectory.Location location = new VaultDirectory.Location(new VaultDirectory(dir), "vault");
        try (var winner = new app.hatchlock.vault.SwitchableVault(location.directory(), "vault", new FastTestKdf(),
                new java.security.SecureRandom())) {
            assertThrows(app.hatchlock.vault.VaultInUseException.class, () -> new app.hatchlock.vault.SwitchableVault(
                    location.directory(), "vault", new FastTestKdf(), new java.security.SecureRandom()),
                    "what the loser runs into");
        }

        var err = new java.io.ByteArrayOutputStream();
        var errors = new java.io.PrintStream(err, true, java.nio.charset.StandardCharsets.UTF_8);
        int[] attempts = {0};
        assertEquals(0, Main.vaultInUseAtStart(location, () -> {
            attempts[0]++;
            return java.util.OptionalInt.of(0);
        }, errors));
        assertEquals(1, attempts[0], "it looked for the running instance");
        assertEquals("", err.toString(java.nio.charset.StandardCharsets.UTF_8), "handed off: no complaint");

        assertEquals(1, Main.vaultInUseAtStart(location, java.util.OptionalInt::empty, errors));
        assertEquals("The vault \"vault\" is open in another instance (the browser app or a hatch command). Quit it first.",
                err.toString(java.nio.charset.StandardCharsets.UTF_8).strip());
    }

    /** A running instance that this start cannot use ends the start with a plain reason; nothing is opened. */
    @Test
    void aNewerOrUntrustedInstanceIsExplained() {
        assertEquals(java.util.Optional.of("A newer Hatchlock is running; update this one or quit the running one."),
                Main.handOffRefusal(app.hatchlock.web.InstanceFile.Status.NEWER));
        assertTrue(Main.handOffRefusal(app.hatchlock.web.InstanceFile.Status.UNTRUSTED).orElseThrow()
                .startsWith("Hatchlock is running but cannot be reached safely"));
        assertTrue(Main.handOffRefusal(app.hatchlock.web.InstanceFile.Status.ALARM).orElseThrow()
                .startsWith("Another program is listening on this app's address, or Hatchlock is overloaded."));
        assertTrue(Main.handOffRefusal(app.hatchlock.web.InstanceFile.Status.LOCALHOST_UNEXPECTED).orElseThrow()
                .contains("\"localhost\" is not set up as expected"));
        assertTrue(Main.handOffRefusal(app.hatchlock.web.InstanceFile.Status.RESTART).orElseThrow()
                .contains("quit Hatchlock and start it again"));
        for (var status : java.util.List.of(app.hatchlock.web.InstanceFile.Status.NONE, app.hatchlock.web.InstanceFile.Status.RUNNING,
                app.hatchlock.web.InstanceFile.Status.NO_ANSWER)) {
            assertTrue(Main.handOffRefusal(status).isEmpty(), status.toString());
        }
    }

    @Test
    void theVersionComesFromTheBuild() {
        assertTrue(Main.version().matches("\\d+\\.\\d+\\.\\d+.*"), Main.version());
        assertEquals(Version.current().orElseThrow(), Main.version());
    }

    @Test
    void anUnfilteredOrMalformedVersionIsUnknown() throws Exception {
        assertEquals(java.util.Optional.of("1.2.3"), Version.parse(properties("version=1.2.3")));
        assertEquals(java.util.Optional.of("1.2.0-SNAPSHOT"), Version.parse(properties("version=1.2.0-SNAPSHOT")));
        for (String content : new String[]{"version=${project.version}", "", "version=", "version=1.2",
                "version=1.2.3/../../x", "version=1.2.3 <script>"}) {
            assertEquals(java.util.Optional.empty(), Version.parse(properties(content)), content);
        }
    }

    private static java.io.InputStream properties(String content) {
        return new java.io.ByteArrayInputStream(content.getBytes(java.nio.charset.StandardCharsets.ISO_8859_1));
    }

    @Test
    void theOverviewMentionsEveryOption() {
        for (String option : java.util.List.of("--no-browser", "--show", "--copy", "--previous", "--user", "--url", "--notes",
                "--length", "--classes", "--stored", "--yes", "--dry-run", "--duplicates", "--keyfile", "--vault", "--words")) {
            assertTrue(Main.USAGE.contains(option), option);
        }
        assertFalse(Main.USAGE.contains("--cli"));
    }

    @Test
    void browserAppRefusesWindowsWithoutExclusiveBinding() {
        for (String off : java.util.List.of("false", "FALSE", "False", "no", "0")) {
            String refusal = Main.exclusiveBindRefusal("Windows 11", off).orElseThrow(() -> new AssertionError(off));
            assertTrue(refusal.contains("sun.net.useExclusiveBind=" + off), refusal);
            assertTrue(refusal.contains("_JAVA_OPTIONS"), refusal);
        }
        // the JDK reads absent, empty and true as on
        for (String on : java.util.Arrays.asList(null, "", "true", "TRUE")) {
            assertTrue(Main.exclusiveBindRefusal("Windows Server 2025", on).isEmpty(), String.valueOf(on));
        }
    }

    @Test
    void exclusiveBindingOptionHasNoEffectOnOtherSystems() {
        for (String os : java.util.Arrays.asList("Mac OS X", "Linux", "FreeBSD", null)) {
            assertTrue(Main.exclusiveBindRefusal(os, "false").isEmpty(), String.valueOf(os));
            assertTrue(Main.exclusiveBindRefusal(os, null).isEmpty(), String.valueOf(os));
        }
    }

    /**
     * The address holds the session token: it is printed when no browser opened it (or none was asked for), and
     * then exactly the two lines of a start without a browser. While the opener still runs, only a terminal gets
     * it: the output of a start from the desktop goes to the session's log.
     */
    @Test
    void theAddressIsPrintedUnlessTheBrowserOpenedIt() {
        String url = "http://localhost:4711/#token=abc";
        String address = "Open this address in your browser (it contains your session key, keep it private):\n  " + url + "\n";
        for (String message : java.util.Arrays.asList(null, "Opened it.")) {
            assertEquals(address, opened(true, Outcome.UNKNOWN, url, message, true), "no browser may have appeared");
            assertEquals("If no browser window opened, start with --no-browser to see the address.\n",
                    opened(true, Outcome.UNKNOWN, url, message, false), "nobody sees it: no address in the log");
            for (boolean terminal : new boolean[]{true, false}) {
                assertEquals(message == null ? "" : "Opened it.\n", opened(true, Outcome.OPENED, url, message, terminal));
                assertEquals(address, opened(true, Outcome.FAILED, url, message, terminal));
                assertEquals(address, opened(false, null, url, message, terminal), "--no-browser asks no browser");
            }
        }
    }

    private static String opened(boolean openBrowser, Outcome outcome, String url, String message,
                                 boolean terminal) {
        var out = new java.io.ByteArrayOutputStream();
        Main.openOrPrintAddress(openBrowser, asked -> {
            assertTrue(openBrowser, "no browser was asked for");
            assertEquals(url, asked);
            return outcome;
        }, url, message, () -> terminal, new java.io.PrintStream(out, true, java.nio.charset.StandardCharsets.UTF_8));
        return out.toString(java.nio.charset.StandardCharsets.UTF_8).replace("\r\n", "\n");
    }

    /** Only the browser app started by the app's own launcher (from the desktop) shows a refusal in the browser. */
    @Test
    void onlyTheAppLauncherShowsTheRefusalInTheBrowser() {
        Arguments app = Arguments.parse(new String[0]);
        assertTrue(Main.showsRefusalPage(app, "/Applications/Hatchlock.app/Contents/MacOS/Hatchlock"));
        assertTrue(Main.showsRefusalPage(app, "C:\\Program Files\\Hatchlock\\Hatchlock.exe"));
        assertTrue(Main.showsRefusalPage(app, "/opt/hatchlock/bin/Hatchlock"));
        assertTrue(Main.showsRefusalPage(Arguments.parse(new String[]{"--vault", "work"}), "/opt/hatchlock/bin/Hatchlock"));

        assertFalse(Main.showsRefusalPage(app, null), "the jar or a relaunch: standard error is seen");
        assertFalse(Main.showsRefusalPage(app, "/Applications/Hatchlock.app/Contents/MacOS/hatch"), "hatch in a terminal");
        assertFalse(Main.showsRefusalPage(app, "C:\\Program Files\\Hatchlock\\hatch.exe"));
        assertFalse(Main.showsRefusalPage(app, "/opt/hatchlock/bin/hatchlock-bridge"));
        assertFalse(Main.showsRefusalPage(app, ""));
        assertFalse(Main.showsRefusalPage(Arguments.parse(new String[]{"--no-browser"}), "/opt/hatchlock/bin/Hatchlock"));
        assertFalse(Main.showsRefusalPage(Arguments.parse(new String[]{"list"}), "/opt/hatchlock/bin/Hatchlock"),
                "a command, even through the app's launcher");
    }
}
